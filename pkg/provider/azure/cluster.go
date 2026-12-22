package azure

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerservice/armcontainerservice/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	// bootstrapPool is the agent pool an AKS cluster is created with. AKS
	// won't create a cluster without a system pool, and crucible's own
	// NodePools come later, so it is deleted once one of them can take
	// over.
	bootstrapPool = "bootstrap"
	// bootstrapVMSize is the smallest size AKS allows for a system pool.
	bootstrapVMSize = "Standard_D2s_v5"
	roleBootstrap   = "bootstrap"

	// AKS provisioning states. Any other state is an operation in
	// progress.
	stateSucceeded = "Succeeded"
	stateFailed    = "Failed"
	stateCanceled  = "Canceled"
	stateDeleting  = "Deleting"

	// kubeletIdentity is the identity profile key of the managed identity
	// kubelets run as.
	kubeletIdentity = "kubeletidentity"
)

// clusters manages a Cluster as an AKS cluster and the managed identity
// its control plane runs as.
//
// The cluster has Azure CNI Overlay with Cilium, Entra ID authentication
// with Azure RBAC and no local accounts, the OIDC issuer and workload
// identity, and a NAT gateway for outbound traffic. Its upgrade channel is
// none: spec.version is the only thing that changes Kubernetes. Node
// images are patched by AKS (NodeImage channel), which never changes the
// Kubernetes version.
//
// With spec.azure.nodeAutoProvisioning, AKS's Node Auto Provisioning
// (Karpenter, run by AKS) makes the cluster's workload nodes. Its nodes
// follow the control plane's version, as NodePools do.
type clusters struct{ p *Provider }

type clusterState struct {
	mc      *armcontainerservice.ManagedCluster
	cp      *armmsi.Identity
	cpRoles []assignment
}

func (c *clusters) Observe(ctx context.Context, cl *v1alpha1.Cluster) (provider.Observation, error) {
	st, err := c.load(ctx, cl)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.mc == nil && st.cp == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	if st.mc == nil {
		obs.Message = "AKS cluster missing"
		return obs, nil
	}
	mc := st.mc
	props := mc.Properties
	obs.ExternalID = deref(mc.ID)
	cl.Status.Endpoint = ""
	if fqdn := endpointFQDN(mc); fqdn != "" {
		cl.Status.Endpoint = "https://" + fqdn
	}
	cl.Status.Version = deref(props.CurrentKubernetesVersion)
	cl.Status.Azure = &v1alpha1.AzureClusterStatus{NodeResourceGroup: deref(props.NodeResourceGroup)}
	if o := props.OidcIssuerProfile; o != nil {
		cl.Status.Azure.OIDCIssuerURL = deref(o.IssuerURL)
	}
	if k := props.IdentityProfile[kubeletIdentity]; k != nil {
		cl.Status.Azure.KubeletIdentityClientID = deref(k.ClientID)
	}

	switch state := deref(props.ProvisioningState); state {
	case stateSucceeded:
	case stateFailed, stateCanceled:
		// Putting the cluster again makes AKS retry what failed.
		obs.Message = "AKS cluster's last operation is " + state
		return obs, nil
	default:
		// AKS runs one operation at a time, and nothing can change until
		// the current one is done, so this isn't drift for Update to fix.
		obs.UpToDate = true
		obs.Message = "AKS cluster is " + state
		return obs, nil
	}
	if ps := props.PowerState; ps != nil && deref(ps.Code) == armcontainerservice.CodeStopped {
		obs.UpToDate = true
		obs.Message = "AKS cluster is stopped"
		return obs, nil
	}
	drift := c.drift(cl, st)
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

// drift lists what differs from the spec on a cluster that has finished
// its last operation.
func (c *clusters) drift(cl *v1alpha1.Cluster, st *clusterState) []string {
	var d []string
	props := st.mc.Properties
	switch {
	case st.cp == nil:
		d = append(d, "control plane identity missing")
	case !sameGrants(st.cpRoles, c.cpGrants(cl)):
		d = append(d, "control plane identity's roles")
	}
	if v := minorOf(deref(props.CurrentKubernetesVersion)); v != cl.Spec.Version {
		d = append(d, fmt.Sprintf("version %s, want %s", v, cl.Spec.Version))
	}
	if privateCluster(st.mc) != (cl.Spec.EndpointAccess == v1alpha1.EndpointPrivate) {
		d = append(d, "endpoint access")
	}
	if !rangesMatch(st.mc, cl) {
		d = append(d, "pod or Service range")
	}
	if !workloadIdentityOn(st.mc) {
		d = append(d, "OIDC issuer or workload identity off")
	}
	if !napMatches(st.mc, cl) {
		d = append(d, "node auto-provisioning")
	}
	if bootstrapRemovable(st.mc, cl) {
		d = append(d, "bootstrap agent pool not removed yet")
	}
	return d
}

func (c *clusters) Create(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

func (c *clusters) Update(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

// ensure creates what's missing and makes one change at a time to a
// cluster that isn't busy: AKS refuses an operation while another runs.
func (c *clusters) ensure(ctx context.Context, cl *v1alpha1.Cluster) error {
	if err := checkName("Cluster", cl.Name); err != nil {
		return err
	}
	region := c.p.regionOf(cl)
	netRef := &v1alpha1.Network{}
	netRef.Name = cl.Spec.NetworkRef.Name
	vnet, err := c.p.vnet(ctx, netRef)
	if err != nil {
		return err
	}
	if vnet == nil {
		return fmt.Errorf("virtual network of Network %s does not exist", netRef.Name)
	}
	if err := checkRanges(cl, addressSpace(vnet)); err != nil {
		return err
	}
	cp, err := c.p.ensureIdentity(ctx, controlPlaneIdentityName(cl.Name), region, cl, cl.Name)
	if err != nil {
		return err
	}
	if err := c.p.setRoles(ctx, deref(cp.Properties.PrincipalID), c.cpGrants(cl)); err != nil {
		return err
	}

	rg := c.p.resourceGroup
	mc, err := c.p.clusterFor(ctx, cl.Name)
	if err != nil {
		return err
	}
	if mc == nil {
		return c.create(ctx, cl, region, deref(cp.ID), vnetName(netRef.Name))
	}
	props := mc.Properties
	state := deref(props.ProvisioningState)
	switch state {
	case stateSucceeded:
	case stateFailed, stateCanceled:
		if err := c.p.aks.PutCluster(ctx, rg, cl.Name, *mc); err != nil {
			return fmt.Errorf("retry AKS cluster %s after its %s operation: %w", cl.Name, strings.ToLower(state), err)
		}
		return nil
	default:
		return nil
	}
	if privateCluster(mc) != (cl.Spec.EndpointAccess == v1alpha1.EndpointPrivate) {
		return fmt.Errorf("AKS cluster %s can't change between a private and a public API server: set endpointAccess back, or create a new Cluster", cl.Name)
	}
	if !rangesMatch(mc, cl) {
		np := props.NetworkProfile
		return fmt.Errorf("AKS cluster %s has pod range %s and Service range %s, and they can't change: set spec.azure back, or create a new Cluster",
			cl.Name, deref(np.PodCidr), deref(np.ServiceCidr))
	}
	switch cmp := compareMinor(minorOf(deref(props.CurrentKubernetesVersion)), cl.Spec.Version); {
	case cmp > 0:
		return fmt.Errorf("AKS cluster %s runs %s, newer than spec.version %s, and Kubernetes can't be downgraded: set spec.version to %s",
			cl.Name, deref(props.CurrentKubernetesVersion), cl.Spec.Version, minorOf(deref(props.CurrentKubernetesVersion)))
	case cmp < 0:
		// Putting the cluster with a new version and its agent pools as
		// they are upgrades the control plane only; each NodePool follows
		// it. AKS refuses to skip a minor version, and says so.
		props.KubernetesVersion = new(cl.Spec.Version)
		if err := c.p.aks.PutCluster(ctx, rg, cl.Name, *mc); err != nil {
			return fmt.Errorf("upgrade AKS cluster %s from %s to %s: %w", cl.Name, deref(props.CurrentKubernetesVersion), cl.Spec.Version, err)
		}
		return nil
	}
	if !workloadIdentityOn(mc) {
		props.OidcIssuerProfile = &armcontainerservice.ManagedClusterOIDCIssuerProfile{Enabled: new(true)}
		props.SecurityProfile = withWorkloadIdentity(props.SecurityProfile)
		if err := c.p.aks.PutCluster(ctx, rg, cl.Name, *mc); err != nil {
			return fmt.Errorf("enable workload identity on AKS cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	if !napMatches(mc, cl) {
		props.NodeProvisioningProfile = napProfile(cl)
		if err := c.p.aks.PutCluster(ctx, rg, cl.Name, *mc); err != nil {
			if cl.Spec.Azure.NodeAutoProvisioningOf() == nil {
				// AKS refuses while Karpenter's nodes remain.
				return fmt.Errorf("turn off node auto-provisioning on AKS cluster %s (set every Karpenter NodePool's limits.cpu to 0 and remove its nodes first): %w", cl.Name, err)
			}
			return fmt.Errorf("node auto-provisioning on AKS cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	if bootstrapRemovable(mc, cl) {
		if err := c.p.aks.DeleteAgentPool(ctx, rg, cl.Name, bootstrapPool); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete bootstrap agent pool of AKS cluster %s: %w", cl.Name, err)
		}
	}
	return nil
}

// cpGrants are the control plane identity's roles: Network Contributor on
// the Network's virtual network, so AKS can put nodes and load balancers
// in its subnet and use its NAT gateway.
func (c *clusters) cpGrants(cl *v1alpha1.Cluster) []grant {
	return []grant{{scope: c.p.vnetID(vnetName(cl.Spec.NetworkRef.Name)), role: roleNetworkContributor}}
}

func (c *clusters) create(ctx context.Context, cl *v1alpha1.Cluster, region, cpID, vnet string) error {
	dnsIP, err := dnsServiceIP(cl.Spec.Azure.ServiceRange())
	if err != nil {
		return err
	}
	mc := armcontainerservice.ManagedCluster{
		Location: &region,
		Tags:     tags(cl, cl.Name),
		Identity: &armcontainerservice.ManagedClusterIdentity{
			Type: new(armcontainerservice.ResourceIdentityTypeUserAssigned),
			UserAssignedIdentities: map[string]*armcontainerservice.ManagedServiceIdentityUserAssignedIdentitiesValue{
				cpID: {},
			},
		},
		SKU: &armcontainerservice.ManagedClusterSKU{
			Name: new(armcontainerservice.ManagedClusterSKUNameBase),
			Tier: new(armcontainerservice.ManagedClusterSKUTierStandard),
		},
		Properties: &armcontainerservice.ManagedClusterProperties{
			KubernetesVersion: new(cl.Spec.Version),
			DNSPrefix:         new(cl.Name),
			EnableRBAC:        new(true),
			// Entra ID is the only way in, and Azure RBAC decides what a
			// caller may do: there is no admin certificate to leak.
			DisableLocalAccounts: new(true),
			AADProfile: &armcontainerservice.ManagedClusterAADProfile{
				Managed: new(true), EnableAzureRBAC: new(true), TenantID: new(c.p.tenant),
			},
			OidcIssuerProfile:       &armcontainerservice.ManagedClusterOIDCIssuerProfile{Enabled: new(true)},
			SecurityProfile:         withWorkloadIdentity(nil),
			NodeProvisioningProfile: napProfile(cl),
			AutoUpgradeProfile: &armcontainerservice.ManagedClusterAutoUpgradeProfile{
				UpgradeChannel:       new(armcontainerservice.UpgradeChannelNone),
				NodeOSUpgradeChannel: new(armcontainerservice.NodeOSUpgradeChannelNodeImage),
			},
			APIServerAccessProfile: &armcontainerservice.ManagedClusterAPIServerAccessProfile{
				EnablePrivateCluster: new(cl.Spec.EndpointAccess == v1alpha1.EndpointPrivate),
			},
			NetworkProfile: &armcontainerservice.NetworkProfile{
				NetworkPlugin:     new(armcontainerservice.NetworkPluginAzure),
				NetworkPluginMode: new(armcontainerservice.NetworkPluginModeOverlay),
				NetworkDataplane:  new(armcontainerservice.NetworkDataplaneCilium),
				NetworkPolicy:     new(armcontainerservice.NetworkPolicyCilium),
				PodCidr:           new(cl.Spec.Azure.PodRange()),
				ServiceCidr:       new(cl.Spec.Azure.ServiceRange()),
				DNSServiceIP:      new(dnsIP),
				OutboundType:      new(armcontainerservice.OutboundTypeUserAssignedNATGateway),
				LoadBalancerSKU:   new(armcontainerservice.LoadBalancerSKUStandard),
			},
			AgentPoolProfiles: []*armcontainerservice.ManagedClusterAgentPoolProfile{{
				Name:                new(bootstrapPool),
				Mode:                new(armcontainerservice.AgentPoolModeSystem),
				Type:                new(armcontainerservice.AgentPoolTypeVirtualMachineScaleSets),
				OSType:              new(armcontainerservice.OSTypeLinux),
				VMSize:              new(bootstrapVMSize),
				Count:               new(int32(1)),
				OrchestratorVersion: new(cl.Spec.Version),
				VnetSubnetID:        new(c.p.subnetID(vnet)),
				Tags:                tags(cl, cl.Name, tagRole, roleBootstrap),
				// Only cluster add-ons run here, so nothing of the user's is
				// evicted when the pool goes away.
				NodeTaints: []*string{new("CriticalAddonsOnly=true:NoSchedule")},
			}},
		},
	}
	return retryPropagation(ctx, func() error {
		err := c.p.aks.PutCluster(ctx, c.p.resourceGroup, cl.Name, mc)
		if err != nil {
			return fmt.Errorf("create AKS cluster %s: %w", cl.Name, err)
		}
		return nil
	})
}

// Delete deletes the AKS cluster, agent pools and all, then its control
// plane identity and that identity's roles once the cluster is gone.
func (c *clusters) Delete(ctx context.Context, cl *v1alpha1.Cluster) error {
	st, err := c.load(ctx, cl)
	if err != nil {
		return err
	}
	if st.mc != nil {
		if deref(st.mc.Properties.ProvisioningState) == stateDeleting {
			return nil
		}
		if err := c.p.aks.DeleteCluster(ctx, c.p.resourceGroup, cl.Name); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete AKS cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	return c.p.deleteIdentity(ctx, st.cp, scopes(c.cpGrants(cl))...)
}

func (c *clusters) load(ctx context.Context, cl *v1alpha1.Cluster) (*clusterState, error) {
	st := &clusterState{}
	rg := c.p.resourceGroup
	mc, err := c.p.aks.GetCluster(ctx, rg, cl.Name)
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("AKS cluster %s: %w", cl.Name, err)
	case !owns(mc.Tags, cl):
		return nil, errNotOurs("AKS cluster", cl.Name, cl)
	default:
		if mc.Properties == nil {
			mc.Properties = &armcontainerservice.ManagedClusterProperties{}
		}
		st.mc = mc
	}
	if st.cp, err = c.p.observeIdentity(ctx, controlPlaneIdentityName(cl.Name), cl); err != nil {
		return nil, err
	}
	if st.cp != nil {
		if st.cpRoles, err = c.p.assignments(ctx, deref(st.cp.Properties.PrincipalID), scopes(c.cpGrants(cl))...); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// clusterFor returns the AKS cluster a NodePool or Identity belongs to, or
// nil, refusing one crucible didn't make for that Cluster.
func (p *Provider) clusterFor(ctx context.Context, name string) (*armcontainerservice.ManagedCluster, error) {
	mc, err := p.aks.GetCluster(ctx, p.resourceGroup, name)
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("AKS cluster %s: %w", name, err)
	}
	ref := &v1alpha1.Cluster{}
	ref.Name = name
	if !owns(mc.Tags, ref) {
		return nil, fmt.Errorf("AKS cluster %s was not made by crucible for Cluster %s", name, name)
	}
	if mc.Properties == nil {
		mc.Properties = &armcontainerservice.ManagedClusterProperties{}
	}
	return mc, nil
}

// bootstrapRemovable reports whether the cluster still has its bootstrap
// pool and another system pool of crucible's that can take its place.
// Until a NodePool is ready the bootstrap pool stays: AKS won't delete a
// cluster's last system pool, and the cluster's add-ons need somewhere to
// run. A pool named bootstrap that crucible didn't tag as the bootstrap
// pool is someone else's, and is left alone.
func bootstrapRemovable(mc *armcontainerservice.ManagedCluster, cl *v1alpha1.Cluster) bool {
	var boot, other bool
	for _, ap := range mc.Properties.AgentPoolProfiles {
		if ap == nil {
			continue
		}
		switch {
		case deref(ap.Name) == bootstrapPool:
			boot = owns(ap.Tags, cl) && tag(ap.Tags, tagRole) == roleBootstrap
		case deref(ap.Mode) == armcontainerservice.AgentPoolModeSystem &&
			tag(ap.Tags, tagManagedBy) == managedBy && tag(ap.Tags, tagCluster) == cl.Name &&
			deref(ap.ProvisioningState) == stateSucceeded && deref(ap.Count) > 0:
			other = true
		}
	}
	return boot && other
}

// napProfile is the node provisioning profile the spec wants: Auto, with
// AKS's default Karpenter NodePools or none, or Manual, which is AKS's
// default and means no Node Auto Provisioning.
func napProfile(cl *v1alpha1.Cluster) *armcontainerservice.ManagedClusterNodeProvisioningProfile {
	nap := cl.Spec.Azure.NodeAutoProvisioningOf()
	if nap == nil {
		return &armcontainerservice.ManagedClusterNodeProvisioningProfile{Mode: new(armcontainerservice.NodeProvisioningModeManual)}
	}
	return &armcontainerservice.ManagedClusterNodeProvisioningProfile{
		Mode:             new(armcontainerservice.NodeProvisioningModeAuto),
		DefaultNodePools: new(armcontainerservice.NodeProvisioningDefaultNodePools(nap.DefaultPools())),
	}
}

// napMatches reports whether the cluster's Node Auto Provisioning is the
// spec's. AKS leaves the profile out, or the default pools out, when they
// are its defaults: Manual, and Auto.
func napMatches(mc *armcontainerservice.ManagedCluster, cl *v1alpha1.Cluster) bool {
	mode := armcontainerservice.NodeProvisioningModeManual
	pools := armcontainerservice.NodeProvisioningDefaultNodePoolsAuto
	if np := mc.Properties.NodeProvisioningProfile; np != nil {
		if np.Mode != nil {
			mode = *np.Mode
		}
		if np.DefaultNodePools != nil {
			pools = *np.DefaultNodePools
		}
	}
	nap := cl.Spec.Azure.NodeAutoProvisioningOf()
	if nap == nil {
		return mode == armcontainerservice.NodeProvisioningModeManual
	}
	return mode == armcontainerservice.NodeProvisioningModeAuto &&
		pools == armcontainerservice.NodeProvisioningDefaultNodePools(nap.DefaultPools())
}

// rangesMatch reports whether the cluster's pod and Service ranges are the
// spec's. A cluster without a network profile has nothing to compare.
func rangesMatch(mc *armcontainerservice.ManagedCluster, cl *v1alpha1.Cluster) bool {
	np := mc.Properties.NetworkProfile
	return np == nil ||
		(deref(np.PodCidr) == cl.Spec.Azure.PodRange() && deref(np.ServiceCidr) == cl.Spec.Azure.ServiceRange())
}

func privateCluster(mc *armcontainerservice.ManagedCluster) bool {
	a := mc.Properties.APIServerAccessProfile
	return a != nil && deref(a.EnablePrivateCluster)
}

// endpointFQDN is the API server's name: the private one for a private
// cluster, which has no public one.
func endpointFQDN(mc *armcontainerservice.ManagedCluster) string {
	if privateCluster(mc) {
		return deref(mc.Properties.PrivateFQDN)
	}
	return deref(mc.Properties.Fqdn)
}

func workloadIdentityOn(mc *armcontainerservice.ManagedCluster) bool {
	props := mc.Properties
	oidc := props.OidcIssuerProfile != nil && deref(props.OidcIssuerProfile.Enabled)
	wi := props.SecurityProfile != nil && props.SecurityProfile.WorkloadIdentity != nil &&
		deref(props.SecurityProfile.WorkloadIdentity.Enabled)
	return oidc && wi
}

func withWorkloadIdentity(sp *armcontainerservice.ManagedClusterSecurityProfile) *armcontainerservice.ManagedClusterSecurityProfile {
	if sp == nil {
		sp = &armcontainerservice.ManagedClusterSecurityProfile{}
	}
	sp.WorkloadIdentity = &armcontainerservice.ManagedClusterSecurityProfileWorkloadIdentity{Enabled: new(true)}
	return sp
}

// checkRanges refuses pod and Service ranges that overlap each other or
// the Network. Azure CNI Overlay routes neither range through the virtual
// network, so an overlap would hide nodes or Services from pods.
func checkRanges(cl *v1alpha1.Cluster, network []string) error {
	pods, svcs := cl.Spec.Azure.PodRange(), cl.Spec.Azure.ServiceRange()
	o, err := overlaps(pods, svcs)
	if err != nil {
		return err
	}
	if o {
		return fmt.Errorf("cluster %s: pod range %s overlaps Service range %s", cl.Name, pods, svcs)
	}
	for _, n := range network {
		for _, r := range []struct{ what, cidr, field string }{
			{"pod", pods, "podCIDR"}, {"Service", svcs, "serviceCIDR"},
		} {
			o, err := overlaps(r.cidr, n)
			if err != nil {
				return err
			}
			if o {
				return fmt.Errorf("cluster %s: %s range %s overlaps Network %s's %s; set spec.azure.%s to a range outside it",
					cl.Name, r.what, r.cidr, cl.Spec.NetworkRef.Name, n, r.field)
			}
		}
	}
	return nil
}

// dnsServiceIP is the cluster DNS Service's address: the tenth in the
// Service range, as AKS chooses by default.
func dnsServiceIP(serviceCIDR string) (string, error) {
	pfx, err := netip.ParsePrefix(serviceCIDR)
	if err != nil {
		return "", fmt.Errorf("service range %q: %w", serviceCIDR, err)
	}
	if !pfx.Addr().Is4() || pfx.Bits() > 28 {
		return "", fmt.Errorf("service range %s must be an IPv4 /28 or larger", serviceCIDR)
	}
	a := pfx.Masked().Addr()
	for range 10 {
		a = a.Next()
	}
	return a.String(), nil
}

// minorOf is a version's minor version: "1.37" for "1.37.2".
func minorOf(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + strings.TrimFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' })
}

// compareMinor compares two "1.N" versions numerically.
func compareMinor(a, b string) int {
	an, _ := strconv.Atoi(strings.TrimPrefix(a, "1."))
	bn, _ := strconv.Atoi(strings.TrimPrefix(b, "1."))
	return an - bn
}
