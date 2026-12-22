package gcp

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"google.golang.org/api/container/v1"
	"google.golang.org/api/iam/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	// bootstrapPool is the node pool a GKE cluster is created with. GKE
	// won't create a Standard cluster without one, and crucible's own
	// NodePools come later, so it is deleted as soon as the cluster runs.
	bootstrapPool = "crucible-bootstrap"
	// bootstrapMachineType is small: the pool runs nothing and lives
	// minutes.
	bootstrapMachineType = "e2-small"
	roleBootstrap        = "bootstrap"

	// GKE's status values for clusters and node pools.
	statusRunning  = "RUNNING"
	statusStopping = "STOPPING"
)

// nodeRoles are what a Cluster's nodes may do: write logs and metrics, and
// pull images from Artifact Registry. It is the least GKE nodes need,
// unlike the Compute Engine default service account, which is Editor.
var nodeRoles = []string{
	"roles/artifactregistry.reader",
	"roles/container.defaultNodeServiceAccount",
}

// clusters manages a Cluster as a regional GKE Standard cluster and the
// service account its nodes run as.
//
// The cluster has private nodes, Dataplane V2 and Workload Identity, and
// is enrolled in no release channel: spec.version is the only thing that
// upgrades it. GKE installs its own CNI, DNS and metadata server; unlike
// EKS, these aren't optional.
type clusters struct{ p *Provider }

type clusterState struct {
	gke     *container.Cluster
	sa      *iam.ServiceAccount
	saRoles []string
}

func (c *clusters) Observe(ctx context.Context, cl *v1alpha1.Cluster) (provider.Observation, error) {
	region := c.p.regionOf(cl)
	st, err := c.load(ctx, cl, region)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.gke == nil && st.sa == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	cl.Status.GCP = &v1alpha1.GCPClusterStatus{}
	if st.sa != nil {
		cl.Status.GCP.NodeServiceAccount = st.sa.Email
	}
	if st.gke == nil {
		obs.Message = "GKE cluster missing"
		return obs, nil
	}
	gke := st.gke
	obs.ExternalID = c.p.clusterPath(region, gke.Name)
	cl.Status.Endpoint = ""
	if gke.Endpoint != "" {
		cl.Status.Endpoint = "https://" + gke.Endpoint
	}
	cl.Status.Version = gke.CurrentMasterVersion
	if wi := gke.WorkloadIdentityConfig; wi != nil {
		cl.Status.GCP.WorkloadPool = wi.WorkloadPool
	}
	if dns := dnsEndpoint(gke); dns != nil && dns.Endpoint != "" {
		cl.Status.GCP.DNSEndpoint = "https://" + dns.Endpoint
	}

	if gke.Status != statusRunning {
		// GKE takes one operation at a time, and nothing can change until
		// the current one is done, so this isn't drift for Update to fix.
		obs.UpToDate = true
		obs.Message = "GKE cluster is " + gke.Status
		if gke.StatusMessage != "" {
			obs.Message += ": " + gke.StatusMessage
		}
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

// drift lists what differs from the spec on a RUNNING cluster.
func (c *clusters) drift(cl *v1alpha1.Cluster, st *clusterState) []string {
	var d []string
	if st.sa == nil {
		d = append(d, "node service account missing")
	} else if !sameSet(st.saRoles, nodeRoles) {
		d = append(d, fmt.Sprintf("node service account has roles %v, want %v", st.saRoles, nodeRoles))
	}
	if v := minorOf(st.gke.CurrentMasterVersion); v != cl.Spec.Version {
		d = append(d, fmt.Sprintf("version %s, want %s", v, cl.Spec.Version))
	}
	if !endpointsMatch(st.gke, cl.Spec.EndpointAccess) {
		d = append(d, "endpoint access")
	}
	if wi := st.gke.WorkloadIdentityConfig; wi == nil || wi.WorkloadPool != c.p.workloadPool() {
		d = append(d, "Workload Identity off")
	}
	if st.sa != nil && !clusterAutoscalingMatches(st.gke.Autoscaling, cl, st.sa.Email) {
		d = append(d, "node auto-provisioning")
	}
	if bootstrapPoolOf(st.gke, cl) != nil {
		d = append(d, "bootstrap node pool not removed yet")
	}
	return d
}

func (c *clusters) Create(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

func (c *clusters) Update(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

// ensure creates what's missing and makes one change at a time to a
// RUNNING cluster: GKE runs one operation at a time on a cluster, and
// refuses another while one is in progress.
func (c *clusters) ensure(ctx context.Context, cl *v1alpha1.Cluster) error {
	if err := checkGKEName("Cluster", cl.Name); err != nil {
		return err
	}
	region := c.p.regionOf(cl)
	sa, err := c.p.ensureServiceAccount(ctx, nodeServiceAccountID(cl.Name),
		"Nodes of crucible Cluster "+cl.Name, cl, cl.Name)
	if err != nil {
		return err
	}
	if err := c.p.setRoles(ctx, "serviceAccount:"+sa.Email, nodeRoles); err != nil {
		return err
	}
	st, err := c.load(ctx, cl, region)
	if err != nil {
		return err
	}
	if st.gke == nil {
		return c.create(ctx, cl, region, sa.Email)
	}
	gke := st.gke
	if gke.Status != statusRunning {
		return nil
	}
	name := c.p.clusterPath(region, cl.Name)
	switch cmp := compareMinor(minorOf(gke.CurrentMasterVersion), cl.Spec.Version); {
	case cmp > 0:
		return fmt.Errorf("GKE cluster %s runs %s, newer than spec.version %s, and Kubernetes can't be downgraded: set spec.version to %s",
			cl.Name, gke.CurrentMasterVersion, cl.Spec.Version, minorOf(gke.CurrentMasterVersion))
	case cmp < 0:
		// GKE picks the newest patch of the minor version, and refuses to
		// skip a minor version, which it says.
		if err := c.p.container.UpdateCluster(ctx, name, &container.ClusterUpdate{DesiredMasterVersion: cl.Spec.Version}); err != nil {
			return fmt.Errorf("upgrade GKE cluster %s from %s to %s: %w", cl.Name, gke.CurrentMasterVersion, cl.Spec.Version, err)
		}
		return nil
	}
	if !endpointsMatch(gke, cl.Spec.EndpointAccess) {
		if err := c.p.container.UpdateCluster(ctx, name, &container.ClusterUpdate{
			DesiredControlPlaneEndpointsConfig: endpointsConfig(cl.Spec.EndpointAccess),
		}); err != nil {
			return fmt.Errorf("endpoint access of GKE cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	if wi := gke.WorkloadIdentityConfig; wi == nil || wi.WorkloadPool != c.p.workloadPool() {
		if err := c.p.container.UpdateCluster(ctx, name, &container.ClusterUpdate{
			DesiredWorkloadIdentityConfig: &container.WorkloadIdentityConfig{WorkloadPool: c.p.workloadPool()},
		}); err != nil {
			return fmt.Errorf("enable Workload Identity on GKE cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	if !clusterAutoscalingMatches(gke.Autoscaling, cl, sa.Email) {
		if err := c.p.container.UpdateCluster(ctx, name, &container.ClusterUpdate{
			DesiredClusterAutoscaling: clusterAutoscaling(cl, sa.Email),
		}); err != nil {
			return fmt.Errorf("node auto-provisioning of GKE cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	if bp := bootstrapPoolOf(gke, cl); bp != nil && bp.Status != statusStopping {
		if err := c.p.container.DeleteNodePool(ctx, c.p.nodePoolPath(region, cl.Name, bootstrapPool)); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete bootstrap node pool of GKE cluster %s: %w", cl.Name, err)
		}
	}
	return nil
}

func (c *clusters) create(ctx context.Context, cl *v1alpha1.Cluster, region, nodeSA string) error {
	netRef := &v1alpha1.Network{}
	netRef.Name = cl.Spec.NetworkRef.Name
	subnet, err := c.p.subnet(ctx, netRef, region)
	if err != nil {
		return err
	}
	if subnet == nil {
		return fmt.Errorf("network %s has no subnet in %s", cl.Spec.NetworkRef.Name, region)
	}
	gke := &container.Cluster{
		Name:                  cl.Name,
		Description:           "crucible Cluster " + cl.Name,
		ResourceLabels:        labels(cl, cl.Name),
		InitialClusterVersion: cl.Spec.Version,
		// No release channel: crucible upgrades the cluster when
		// spec.version changes, and GKE only when a version reaches its end
		// of life.
		ReleaseChannel: &container.ReleaseChannel{Channel: "UNSPECIFIED"},
		Network:        networkName(cl.Spec.NetworkRef.Name),
		Subnetwork:     subnet.Name,
		IpAllocationPolicy: &container.IPAllocationPolicy{
			UseIpAliases:               true,
			ClusterSecondaryRangeName:  podsRange,
			ServicesSecondaryRangeName: servicesRange,
		},
		NetworkConfig: &container.NetworkConfig{
			DatapathProvider:          "ADVANCED_DATAPATH",
			DefaultEnablePrivateNodes: true,
		},
		ControlPlaneEndpointsConfig: endpointsConfig(cl.Spec.EndpointAccess),
		WorkloadIdentityConfig:      &container.WorkloadIdentityConfig{WorkloadPool: c.p.workloadPool()},
		NodePools: []*container.NodePool{{
			Name:             bootstrapPool,
			InitialNodeCount: 1,
			Config: &container.NodeConfig{
				MachineType:    bootstrapMachineType,
				ServiceAccount: nodeSA,
				OauthScopes:    []string{cloudPlatformScope},
				ResourceLabels: labels(cl, cl.Name, labelRole, roleBootstrap),
			},
			Management: &container.NodeManagement{
				AutoRepair: false, AutoUpgrade: false,
				ForceSendFields: []string{"AutoRepair", "AutoUpgrade"},
			},
		}},
	}
	if napOf(cl) != nil {
		gke.Autoscaling = clusterAutoscaling(cl, nodeSA)
	}
	return retryPropagation(ctx, func() error {
		err := c.p.container.CreateCluster(ctx, c.p.locationPath(region), gke)
		if isConflict(err) {
			// Created by a concurrent or earlier run; Observe checks its
			// labels next time.
			return nil
		}
		if err != nil {
			return fmt.Errorf("create GKE cluster %s: %w", cl.Name, err)
		}
		return nil
	})
}

// Delete deletes the GKE cluster, node pools and all, then its node
// service account once the cluster is gone.
func (c *clusters) Delete(ctx context.Context, cl *v1alpha1.Cluster) error {
	region := c.p.regionOf(cl)
	st, err := c.load(ctx, cl, region)
	if err != nil {
		return err
	}
	if st.gke != nil {
		if st.gke.Status == statusStopping {
			return nil
		}
		if err := c.p.container.DeleteCluster(ctx, c.p.clusterPath(region, cl.Name)); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete GKE cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	return c.p.deleteServiceAccount(ctx, nodeServiceAccountID(cl.Name), cl)
}

func (c *clusters) load(ctx context.Context, cl *v1alpha1.Cluster, region string) (*clusterState, error) {
	st := &clusterState{}
	gke, err := c.p.container.GetCluster(ctx, c.p.clusterPath(region, cl.Name))
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("GKE cluster %s: %w", cl.Name, err)
	case !ownsLabels(gke.ResourceLabels, cl):
		return nil, errNotOurs("GKE cluster", cl.Name, cl)
	default:
		st.gke = gke
	}
	if st.sa, err = c.p.observeServiceAccount(ctx, nodeServiceAccountID(cl.Name), cl); err != nil {
		return nil, err
	}
	if st.sa != nil {
		if st.saRoles, err = c.p.grantedRoles(ctx, "serviceAccount:"+st.sa.Email); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// clusterFor returns the GKE cluster a NodePool or Identity belongs to, or
// nil, refusing one crucible didn't make for that Cluster.
func (p *Provider) clusterFor(ctx context.Context, region, name string) (*container.Cluster, error) {
	gke, err := p.container.GetCluster(ctx, p.clusterPath(region, name))
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("GKE cluster %s: %w", name, err)
	}
	ref := &v1alpha1.Cluster{}
	ref.Name = name
	if !ownsLabels(gke.ResourceLabels, ref) {
		return nil, fmt.Errorf("GKE cluster %s was not made by crucible for Cluster %s", name, name)
	}
	return gke, nil
}

// bootstrapPoolOf returns the cluster's bootstrap node pool, if it still
// has it. A pool by that name that crucible didn't label as the bootstrap
// pool is someone else's, and is left alone.
func bootstrapPoolOf(gke *container.Cluster, cl *v1alpha1.Cluster) *container.NodePool {
	for _, np := range gke.NodePools {
		if np.Name == bootstrapPool && np.Config != nil &&
			ownsLabels(np.Config.ResourceLabels, cl) && np.Config.ResourceLabels[labelRole] == roleBootstrap {
			return np
		}
	}
	return nil
}

// GKE's names for the resources node auto-provisioning is limited by.
const (
	resourceCPU    = "cpu"
	resourceMemory = "memory"
)

func napOf(cl *v1alpha1.Cluster) *v1alpha1.GCPNodeAutoprovisioning {
	if cl.Spec.GCP == nil {
		return nil
	}
	return cl.Spec.GCP.NodeAutoprovisioning
}

// clusterAutoscaling is the cluster autoscaler's settings: node
// auto-provisioning within the Cluster's limits, or none.
//
// Auto-provisioned node pools run as the Cluster's node service account,
// never the Compute Engine default. Unlike NodePools, they have
// auto-upgrade on: crucible doesn't manage them, so they would otherwise
// stay on the version they were made with while the control plane moves
// on. In a cluster with no release channel, auto-upgrade takes them to the
// control plane's version, which is spec.version.
func clusterAutoscaling(cl *v1alpha1.Cluster, nodeSA string) *container.ClusterAutoscaling {
	nap := napOf(cl)
	if nap == nil {
		return &container.ClusterAutoscaling{
			EnableNodeAutoprovisioning: false,
			ForceSendFields:            []string{"EnableNodeAutoprovisioning"},
		}
	}
	return &container.ClusterAutoscaling{
		EnableNodeAutoprovisioning: true,
		ResourceLimits: []*container.ResourceLimit{
			{ResourceType: resourceCPU, Maximum: nap.MaxCPU},
			{ResourceType: resourceMemory, Maximum: nap.MaxMemoryGB},
		},
		AutoprovisioningNodePoolDefaults: &container.AutoprovisioningNodePoolDefaults{
			ServiceAccount: nodeSA,
			OauthScopes:    []string{cloudPlatformScope},
			Management:     &container.NodeManagement{AutoRepair: true, AutoUpgrade: true},
		},
	}
}

// clusterAutoscalingMatches reports whether the cluster's autoscaler has node
// auto-provisioning as the Cluster wants it: off, or on within its limits
// with nodes running as nodeSA.
func clusterAutoscalingMatches(a *container.ClusterAutoscaling, cl *v1alpha1.Cluster, nodeSA string) bool {
	nap := napOf(cl)
	on := a != nil && a.EnableNodeAutoprovisioning
	if nap == nil || !on {
		return (nap == nil) == !on
	}
	limit := func(resource string) int64 {
		for _, l := range a.ResourceLimits {
			if l.ResourceType == resource {
				return l.Maximum
			}
		}
		return 0
	}
	d := a.AutoprovisioningNodePoolDefaults
	return limit(resourceCPU) == nap.MaxCPU && limit(resourceMemory) == nap.MaxMemoryGB &&
		d != nil && d.ServiceAccount == nodeSA &&
		d.Management != nil && d.Management.AutoRepair && d.Management.AutoUpgrade
}

// endpointsConfig is the control plane's endpoints. GKE clusters always
// have a private IP endpoint, so Public and PublicAndPrivate are the same.
//
// A Private cluster has no public IP endpoint, but its DNS-based endpoint
// takes traffic from outside the VPC. That is how a seed, which runs
// outside the cluster's network, reaches it: the DNS endpoint is served by
// Google's front end and lets in only requests carrying Google credentials
// that IAM allows to connect to the cluster, so it adds no address that
// answers to Kubernetes credentials alone.
func endpointsConfig(a v1alpha1.EndpointAccess) *container.ControlPlaneEndpointsConfig {
	c := &container.ControlPlaneEndpointsConfig{
		IpEndpointsConfig: &container.IPEndpointsConfig{
			Enabled:              true,
			EnablePublicEndpoint: wantPublicEndpoint(a),
			ForceSendFields:      []string{"Enabled", "EnablePublicEndpoint"},
		},
	}
	if a == v1alpha1.EndpointPrivate {
		c.DnsEndpointConfig = &container.DNSEndpointConfig{
			AllowExternalTraffic: true,
			ForceSendFields:      []string{"AllowExternalTraffic"},
		}
	}
	return c
}

// endpointsMatch reports whether the cluster's endpoints are as
// endpointsConfig would make them for a. A Public cluster's DNS endpoint
// is left as it is.
func endpointsMatch(gke *container.Cluster, a v1alpha1.EndpointAccess) bool {
	if publicEndpoint(gke) != wantPublicEndpoint(a) {
		return false
	}
	if a == v1alpha1.EndpointPrivate {
		dns := dnsEndpoint(gke)
		return dns != nil && dns.AllowExternalTraffic
	}
	return true
}

// dnsEndpoint is the cluster's DNS-based endpoint, or nil.
func dnsEndpoint(gke *container.Cluster) *container.DNSEndpointConfig {
	if c := gke.ControlPlaneEndpointsConfig; c != nil {
		return c.DnsEndpointConfig
	}
	return nil
}

func wantPublicEndpoint(a v1alpha1.EndpointAccess) bool { return a != v1alpha1.EndpointPrivate }

func publicEndpoint(gke *container.Cluster) bool {
	if c := gke.ControlPlaneEndpointsConfig; c != nil && c.IpEndpointsConfig != nil {
		return c.IpEndpointsConfig.EnablePublicEndpoint
	}
	if pc := gke.PrivateClusterConfig; pc != nil {
		return !pc.EnablePrivateEndpoint
	}
	return true
}

// minorOf is a GKE version's minor version: "1.37" for "1.37.2-gke.1100".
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
