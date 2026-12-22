package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerservice/armcontainerservice/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v3"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// In-memory stand-ins for Azure Resource Manager. AKS's long operations
// are modelled by provisioningState: a cluster or agent pool is Creating
// (or Updating, Upgrading, Deleting) the first time it's read after a
// change, and Succeeded (or gone) from then on.

const (
	testSubscription = "00000000-0000-0000-0000-000000000001"
	testTenant       = "00000000-0000-0000-0000-0000000000aa"
	testGroup        = "crucible"
	testRegion       = "eastus2"
	// testCaller is the object ID of whoever runs the seed.
	testCaller = "00000000-0000-0000-0000-0000000000ca"

	roleDNSZoneContributor     = "befefa01-2a29-4197-83a8-272ff33ce314"
	roleNameDNSZoneContributor = "DNS Zone Contributor"

	stateCreating  = "Creating"
	stateUpdating  = "Updating"
	stateUpgrading = "Upgrading"
)

func init() {
	propagationDelay = 0
	accessPoll = 0
}

func apiErr(status int, code string) error {
	return &azcore.ResponseError{StatusCode: status, ErrorCode: code}
}

func notFound() error { return apiErr(404, "NotFound") }

func clone[T any](v *T) *T {
	c := *v
	return &c
}

func cloneTags(t map[string]*string) map[string]*string {
	out := map[string]*string{}
	for k, v := range t {
		out[k] = new(deref(v))
	}
	return out
}

type fakeAzure struct {
	mu sync.Mutex

	groups map[string]*armresources.ResourceGroup
	// zones is each region's availability zones; a region not in it has
	// none.
	zones map[string][]string

	vnets map[string]*armnetwork.VirtualNetwork
	nats  map[string]*armnetwork.NatGateway
	ips   map[string]*armnetwork.PublicIPAddress
	// netCalls counts mutating network calls, to check that a second
	// Ensure is a no-op.
	netCalls int

	clusters map[string]*armcontainerservice.ManagedCluster
	pools    map[string]map[string]*armcontainerservice.AgentPool
	// created is the last cluster PutCluster created.
	created *armcontainerservice.ManagedCluster
	// hold keeps AKS operations in progress until it's cleared.
	hold     bool
	aksCalls int
	// napNodes is how many nodes Node Auto Provisioning runs in each
	// cluster; AKS won't turn it off while there are any.
	napNodes map[string]int

	identities map[string]*armmsi.Identity
	fics       map[string]*armmsi.FederatedIdentityCredential
	// fresh principals aren't known to Entra yet: the first call that
	// names one fails, as replication lag makes it.
	fresh map[string]bool
	seq   int

	assignments map[string]*armauthorization.RoleAssignment // by ID
	roleNames   map[string]string
	// granted is when the caller's AKS admin assignment was made; the API
	// server refuses the caller for probeDelay after that.
	probes int
}

func newFakeAzure() *fakeAzure {
	return &fakeAzure{
		groups: map[string]*armresources.ResourceGroup{},
		zones:  map[string][]string{testRegion: {"1", "2", "3"}},
		vnets:  map[string]*armnetwork.VirtualNetwork{}, nats: map[string]*armnetwork.NatGateway{},
		ips:      map[string]*armnetwork.PublicIPAddress{},
		clusters: map[string]*armcontainerservice.ManagedCluster{}, pools: map[string]map[string]*armcontainerservice.AgentPool{},
		napNodes:   map[string]int{},
		identities: map[string]*armmsi.Identity{}, fics: map[string]*armmsi.FederatedIdentityCredential{},
		fresh: map[string]bool{}, assignments: map[string]*armauthorization.RoleAssignment{},
		roleNames: map[string]string{
			roleNameDNSZoneContributor:                roleDNSZoneContributor,
			"Contributor":                             "b24988ac-6180-42a0-ab88-20f7382dd24c",
			"Role Based Access Control Administrator": "f58310d9-a9f6-439a-9e8d-f62e7b41a168",
		},
	}
}

// provider returns a fresh Provider on the same fake subscription, as a
// seed and then the cluster's own operator would each build.
func (f *fakeAzure) provider() *Provider {
	return &Provider{
		subscription: testSubscription, tenant: testTenant, resourceGroup: testGroup, region: testRegion,
		groups: f, network: f, aks: f, msi: f, authz: f, tokens: f, apiProbe: f.probe,
	}
}

func (f *fakeAzure) id(typ, name string) string {
	return "/subscriptions/" + testSubscription + "/resourceGroups/" + testGroup + "/providers/" + typ + "/" + name
}

func (f *fakeAzure) requireGroup(rg string) error {
	if _, ok := f.groups[rg]; !ok {
		return apiErr(404, "ResourceGroupNotFound")
	}
	return nil
}

// --- resource groups ---

func (f *fakeAzure) GetGroup(_ context.Context, name string) (*armresources.ResourceGroup, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.groups[name]
	if !ok {
		return nil, apiErr(404, "ResourceGroupNotFound")
	}
	return clone(g), nil
}

func (f *fakeAzure) CreateGroup(_ context.Context, name string, g armresources.ResourceGroup) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if g.Location == nil {
		return apiErr(400, "LocationRequired")
	}
	g.Name = new(name)
	f.groups[name] = &g
	return nil
}

func (f *fakeAzure) RegionZones(_ context.Context, region string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.zones[region]), nil
}

// --- networking ---

func (f *fakeAzure) GetVNet(_ context.Context, _, name string) (*armnetwork.VirtualNetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.vnets[name]
	if !ok {
		return nil, notFound()
	}
	out := clone(v)
	out.Properties = clone(v.Properties)
	return out, nil
}

func (f *fakeAzure) PutVNet(_ context.Context, rg, name string, v armnetwork.VirtualNetwork) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	if err := f.requireGroup(rg); err != nil {
		return err
	}
	id := f.id("Microsoft.Network/virtualNetworks", name)
	v.ID, v.Name = new(id), new(name)
	v.Tags = cloneTags(v.Tags)
	props := clone(v.Properties)
	props.Subnets = nil
	for _, s := range v.Properties.Subnets {
		s = clone(s)
		s.Properties = clone(s.Properties)
		s.ID = new(id + "/subnets/" + deref(s.Name))
		if err := f.checkSubnetNAT(s); err != nil {
			return err
		}
		props.Subnets = append(props.Subnets, s)
	}
	v.Properties = props
	f.vnets[name] = &v
	return nil
}

func (f *fakeAzure) checkSubnetNAT(s *armnetwork.Subnet) error {
	if g := s.Properties.NatGateway; g != nil {
		if _, ok := f.nats[lastSegment(deref(g.ID))]; !ok {
			return apiErr(400, "InvalidResourceReference")
		}
	}
	return nil
}

func (f *fakeAzure) DeleteVNet(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	v, ok := f.vnets[name]
	if !ok {
		return notFound()
	}
	for _, pools := range f.pools {
		for _, ap := range pools {
			if strings.HasPrefix(deref(ap.Properties.VnetSubnetID), deref(v.ID)+"/") {
				return apiErr(400, "InUseSubnetCannotBeDeleted")
			}
		}
	}
	delete(f.vnets, name)
	return nil
}

func (f *fakeAzure) GetSubnet(_ context.Context, _, vnet, name string) (*armnetwork.Subnet, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.vnets[vnet]
	if !ok {
		return nil, notFound()
	}
	for _, s := range v.Properties.Subnets {
		if deref(s.Name) == name {
			out := clone(s)
			out.Properties = clone(s.Properties)
			return out, nil
		}
	}
	return nil, notFound()
}

func (f *fakeAzure) PutSubnet(_ context.Context, _, vnet, name string, s armnetwork.Subnet) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	v, ok := f.vnets[vnet]
	if !ok {
		return notFound()
	}
	s.Name, s.ID = new(name), new(deref(v.ID)+"/subnets/"+name)
	s.Properties = clone(s.Properties)
	if err := f.checkSubnetNAT(&s); err != nil {
		return err
	}
	v.Properties.Subnets = slices.DeleteFunc(v.Properties.Subnets, func(o *armnetwork.Subnet) bool { return deref(o.Name) == name })
	v.Properties.Subnets = append(v.Properties.Subnets, &s)
	return nil
}

func (f *fakeAzure) GetNATGateway(_ context.Context, _, name string) (*armnetwork.NatGateway, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.nats[name]
	if !ok {
		return nil, notFound()
	}
	out := clone(g)
	out.Properties = clone(g.Properties)
	out.Properties.PublicIPAddresses = slices.Clone(g.Properties.PublicIPAddresses)
	return out, nil
}

func (f *fakeAzure) PutNATGateway(_ context.Context, rg, name string, g armnetwork.NatGateway) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	if err := f.requireGroup(rg); err != nil {
		return err
	}
	v2 := g.SKU != nil && deref(g.SKU.Name) == armnetwork.NatGatewaySKUNameStandardV2
	if v2 && len(g.Zones) > 0 {
		return apiErr(400, "StandardV2NatGatewayIsZoneRedundant")
	}
	if cur, ok := f.nats[name]; ok && deref(cur.SKU.Name) != deref(g.SKU.Name) {
		return apiErr(400, "NatGatewaySkuCannotBeChanged")
	}
	for _, ref := range g.Properties.PublicIPAddresses {
		ip, ok := f.ips[lastSegment(deref(ref.ID))]
		if !ok {
			return apiErr(400, "InvalidResourceReference")
		}
		if publicIPv2(ip) != v2 {
			return apiErr(400, "NatGatewayPublicIPSkuMismatch")
		}
	}
	g.ID, g.Name = new(f.id("Microsoft.Network/natGateways", name)), new(name)
	g.Tags = cloneTags(g.Tags)
	g.Properties = clone(g.Properties)
	f.nats[name] = &g
	return nil
}

func (f *fakeAzure) DeleteNATGateway(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	g, ok := f.nats[name]
	if !ok {
		return notFound()
	}
	for _, v := range f.vnets {
		for _, s := range v.Properties.Subnets {
			if subnetUses(s, deref(g.ID)) {
				return apiErr(400, "InUseNatGatewayCannotBeDeleted")
			}
		}
	}
	delete(f.nats, name)
	return nil
}

func (f *fakeAzure) GetPublicIP(_ context.Context, _, name string) (*armnetwork.PublicIPAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ip, ok := f.ips[name]
	if !ok {
		return nil, notFound()
	}
	return clone(ip), nil
}

func (f *fakeAzure) PutPublicIP(_ context.Context, rg, name string, ip armnetwork.PublicIPAddress) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	if err := f.requireGroup(rg); err != nil {
		return err
	}
	if cur, ok := f.ips[name]; ok && deref(cur.SKU.Name) != deref(ip.SKU.Name) {
		return apiErr(400, "PublicIPSkuCannotBeChanged")
	}
	for _, z := range ip.Zones {
		if !slices.Contains(f.zones[deref(ip.Location)], deref(z)) {
			return apiErr(400, "ZoneNotAvailableInRegion")
		}
	}
	ip.ID, ip.Name = new(f.id("Microsoft.Network/publicIPAddresses", name)), new(name)
	ip.Tags = cloneTags(ip.Tags)
	f.ips[name] = &ip
	return nil
}

func (f *fakeAzure) DeletePublicIP(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.netCalls++
	ip, ok := f.ips[name]
	if !ok {
		return notFound()
	}
	for _, g := range f.nats {
		if natUses(g, deref(ip.ID)) {
			return apiErr(400, "PublicIPAddressInUse")
		}
	}
	delete(f.ips, name)
	return nil
}

// --- AKS ---

// settle moves a cluster and its pools one step on, after a read: what
// was in progress is done.
func (f *fakeAzure) settle(name string) {
	if f.hold {
		return
	}
	mc := f.clusters[name]
	if deref(mc.Properties.ProvisioningState) == stateDeleting {
		delete(f.clusters, name)
		delete(f.pools, name)
		return
	}
	mc.Properties.ProvisioningState = new(stateSucceeded)
	for pn, ap := range f.pools[name] {
		if deref(ap.Properties.ProvisioningState) == stateDeleting {
			delete(f.pools[name], pn)
			continue
		}
		ap.Properties.ProvisioningState = new(stateSucceeded)
	}
}

// view is the cluster as GET returns it, with its agent pools.
func (f *fakeAzure) view(name string) *armcontainerservice.ManagedCluster {
	mc := f.clusters[name]
	out := clone(mc)
	out.Tags = cloneTags(mc.Tags)
	out.Properties = clone(mc.Properties)
	out.Properties.AgentPoolProfiles = nil
	for _, pn := range slices.Sorted(maps.Keys(f.pools[name])) {
		out.Properties.AgentPoolProfiles = append(out.Properties.AgentPoolProfiles, toProfile(f.pools[name][pn]))
	}
	return out
}

func toProfile(ap *armcontainerservice.AgentPool) *armcontainerservice.ManagedClusterAgentPoolProfile {
	p := ap.Properties
	return &armcontainerservice.ManagedClusterAgentPoolProfile{
		Name: ap.Name, Mode: p.Mode, Type: p.Type, OSType: p.OSType, VMSize: p.VMSize,
		Count: p.Count, MinCount: p.MinCount, MaxCount: p.MaxCount, EnableAutoScaling: p.EnableAutoScaling,
		OrchestratorVersion: p.OrchestratorVersion, CurrentOrchestratorVersion: p.CurrentOrchestratorVersion,
		VnetSubnetID: p.VnetSubnetID, Tags: cloneTags(p.Tags), NodeLabels: p.NodeLabels, NodeTaints: p.NodeTaints,
		ProvisioningState: p.ProvisioningState, AvailabilityZones: p.AvailabilityZones,
	}
}

func fromProfile(p *armcontainerservice.ManagedClusterAgentPoolProfile) *armcontainerservice.AgentPool {
	return &armcontainerservice.AgentPool{Name: p.Name, Properties: &armcontainerservice.ManagedClusterAgentPoolProfileProperties{
		Mode: p.Mode, Type: p.Type, OSType: p.OSType, VMSize: p.VMSize,
		Count: p.Count, MinCount: p.MinCount, MaxCount: p.MaxCount, EnableAutoScaling: p.EnableAutoScaling,
		OrchestratorVersion: p.OrchestratorVersion, VnetSubnetID: p.VnetSubnetID, Tags: cloneTags(p.Tags),
		NodeLabels: p.NodeLabels, NodeTaints: p.NodeTaints, AvailabilityZones: p.AvailabilityZones,
	}}
}

func busy(state string) bool {
	return state != stateSucceeded && state != stateFailed && state != stateCanceled
}

func (f *fakeAzure) GetCluster(_ context.Context, _, name string) (*armcontainerservice.ManagedCluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.clusters[name]; !ok {
		return nil, notFound()
	}
	out := f.view(name)
	f.settle(name)
	return out, nil
}

func (f *fakeAzure) PutCluster(_ context.Context, rg, name string, mc armcontainerservice.ManagedCluster) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aksCalls++
	if err := f.requireGroup(rg); err != nil {
		return err
	}
	if cur, ok := f.clusters[name]; ok {
		return f.updateCluster(name, cur, &mc)
	}
	return f.createCluster(name, &mc)
}

func (f *fakeAzure) createCluster(name string, mc *armcontainerservice.ManagedCluster) error {
	props := mc.Properties
	if mc.Identity == nil || len(mc.Identity.UserAssignedIdentities) != 1 {
		return apiErr(400, "InvalidIdentity")
	}
	for cpID := range mc.Identity.UserAssignedIdentities {
		mi, ok := f.identities[lastSegment(cpID)]
		if !ok {
			return apiErr(400, "InvalidIdentity")
		}
		principal := deref(mi.Properties.PrincipalID)
		if f.fresh[principal] {
			delete(f.fresh, principal)
			return apiErr(400, "InvalidPrincipalId")
		}
		subnet := deref(props.AgentPoolProfiles[0].VnetSubnetID)
		vnetID := subnet[:strings.Index(subnet, "/subnets/")]
		if !f.hasRole(principal, vnetID, roleNetworkContributor) {
			return apiErr(400, "LinkedAuthorizationFailed")
		}
	}
	if !slices.ContainsFunc(props.AgentPoolProfiles, func(p *armcontainerservice.ManagedClusterAgentPoolProfile) bool {
		return deref(p.Mode) == armcontainerservice.AgentPoolModeSystem
	}) {
		return apiErr(400, "MustDefineAtLeastOneSystemPool")
	}
	if deref(props.NetworkProfile.OutboundType) == armcontainerservice.OutboundTypeUserAssignedNATGateway {
		for _, p := range props.AgentPoolProfiles {
			s := f.subnetByID(deref(p.VnetSubnetID))
			if s == nil {
				return apiErr(400, "InvalidSubnet")
			}
			if s.Properties.NatGateway == nil {
				return apiErr(400, "NatGatewayNotAssociatedWithSubnet")
			}
		}
	}
	if err := checkNAP(props); err != nil {
		return err
	}
	f.created = clone(mc)
	f.created.Properties = clone(props)
	stored := clone(mc)
	stored.ID, stored.Name = new(f.id("Microsoft.ContainerService/managedClusters", name)), new(name)
	stored.Tags = cloneTags(mc.Tags)
	p := clone(props)
	p.ProvisioningState = new(stateCreating)
	p.CurrentKubernetesVersion = new(deref(props.KubernetesVersion) + ".3")
	p.NodeResourceGroup = new("MC_" + testGroup + "_" + name + "_" + testRegion)
	p.Fqdn = new(name + "-abc123.hcp." + testRegion + ".azmk8s.io")
	if deref(props.APIServerAccessProfile.EnablePrivateCluster) {
		p.PrivateFQDN = new(name + "-abc123.privatelink." + testRegion + ".azmk8s.io")
	}
	p.OidcIssuerProfile = clone(props.OidcIssuerProfile)
	if deref(p.OidcIssuerProfile.Enabled) {
		p.OidcIssuerProfile.IssuerURL = new("https://" + testRegion + ".oic.prod-aks.azure.com/" + testTenant + "/" + name + "/")
	}
	p.IdentityProfile = map[string]*armcontainerservice.UserAssignedIdentity{
		kubeletIdentity: {ClientID: new("kubelet-client-id")},
	}
	p.PowerState = &armcontainerservice.PowerState{Code: new(armcontainerservice.CodeRunning)}
	p.AgentPoolProfiles = nil
	stored.Properties = p
	f.clusters[name] = stored
	f.pools[name] = map[string]*armcontainerservice.AgentPool{}
	for _, prof := range props.AgentPoolProfiles {
		ap := fromProfile(prof)
		f.addPool(name, deref(prof.Name), ap)
	}
	return nil
}

func (f *fakeAzure) subnetByID(id string) *armnetwork.Subnet {
	for _, v := range f.vnets {
		for _, s := range v.Properties.Subnets {
			if strings.EqualFold(deref(s.ID), id) {
				return s
			}
		}
	}
	return nil
}

func (f *fakeAzure) updateCluster(name string, cur, mc *armcontainerservice.ManagedCluster) error {
	if busy(deref(cur.Properties.ProvisioningState)) {
		return apiErr(409, "OperationNotAllowed")
	}
	props := mc.Properties
	state := stateUpdating
	if v := deref(props.KubernetesVersion); minorOf(v) != minorOf(deref(cur.Properties.CurrentKubernetesVersion)) {
		switch d := compareMinor(minorOf(v), minorOf(deref(cur.Properties.CurrentKubernetesVersion))); {
		case d < 0:
			return apiErr(400, "NotAllowedDowngrade")
		case d > 1:
			return apiErr(400, "UpgradeNotAllowed")
		}
		cur.Properties.KubernetesVersion = new(v)
		cur.Properties.CurrentKubernetesVersion = new(v + ".1")
		state = stateUpgrading
	}
	// Agent pools put with the cluster keep their versions: only the
	// control plane moves.
	for _, prof := range props.AgentPoolProfiles {
		ap := f.pools[name][deref(prof.Name)]
		if ap != nil && deref(prof.OrchestratorVersion) != deref(ap.Properties.OrchestratorVersion) {
			return apiErr(400, "the test expects control-plane-only upgrades")
		}
	}
	if o := props.OidcIssuerProfile; o != nil && deref(o.Enabled) {
		cur.Properties.OidcIssuerProfile = &armcontainerservice.ManagedClusterOIDCIssuerProfile{
			Enabled: new(true), IssuerURL: new("https://" + testRegion + ".oic.prod-aks.azure.com/" + testTenant + "/" + name + "/"),
		}
	}
	if err := checkNAP(props); err != nil {
		return err
	}
	if napAuto(cur.Properties) && !napAuto(props) && f.napNodes[name] > 0 {
		return apiErr(400, "NodeAutoProvisioningNodesExist")
	}
	cur.Properties.NodeProvisioningProfile = props.NodeProvisioningProfile
	cur.Properties.SecurityProfile = props.SecurityProfile
	cur.Properties.ProvisioningState = new(state)
	return nil
}

func napAuto(props *armcontainerservice.ManagedClusterProperties) bool {
	np := props.NodeProvisioningProfile
	return np != nil && deref(np.Mode) == armcontainerservice.NodeProvisioningModeAuto
}

// checkNAP refuses Node Auto Provisioning without Azure CNI Overlay and
// Cilium, as AKS does.
func checkNAP(props *armcontainerservice.ManagedClusterProperties) error {
	if !napAuto(props) {
		return nil
	}
	n := props.NetworkProfile
	if n == nil || deref(n.NetworkPluginMode) != armcontainerservice.NetworkPluginModeOverlay ||
		deref(n.NetworkDataplane) != armcontainerservice.NetworkDataplaneCilium {
		return apiErr(400, "NodeAutoProvisioningNeedsOverlayAndCilium")
	}
	return nil
}

func (f *fakeAzure) DeleteCluster(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aksCalls++
	mc, ok := f.clusters[name]
	if !ok {
		return notFound()
	}
	mc.Properties.ProvisioningState = new(stateDeleting)
	return nil
}

func (f *fakeAzure) UserKubeconfig(_ context.Context, _, name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mc, ok := f.clusters[name]
	if !ok {
		return nil, notFound()
	}
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[name] = &clientcmdapi.Cluster{Server: "https://" + endpointFQDN(mc) + ":443", CertificateAuthorityData: []byte("ca")}
	cfg.AuthInfos["clusterUser"] = &clientcmdapi.AuthInfo{Exec: &clientcmdapi.ExecConfig{Command: "kubelogin", APIVersion: "client.authentication.k8s.io/v1beta1"}}
	cfg.Contexts[name] = &clientcmdapi.Context{Cluster: name, AuthInfo: "clusterUser"}
	cfg.CurrentContext = name
	return clientcmd.Write(*cfg)
}

func (f *fakeAzure) addPool(cluster, name string, ap *armcontainerservice.AgentPool) {
	mc := f.clusters[cluster]
	ap = clone(ap)
	ap.Name = new(name)
	ap.ID = new(deref(mc.ID) + "/agentPools/" + name)
	ap.Properties = clone(ap.Properties)
	ap.Properties.Tags = cloneTags(ap.Properties.Tags)
	ap.Properties.ProvisioningState = new(stateCreating)
	ap.Properties.CurrentOrchestratorVersion = mc.Properties.CurrentKubernetesVersion
	f.pools[cluster][name] = ap
}

func (f *fakeAzure) GetAgentPool(_ context.Context, _, cluster, name string) (*armcontainerservice.AgentPool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ap, ok := f.pools[cluster][name]
	if !ok {
		return nil, notFound()
	}
	out := clone(ap)
	out.Properties = clone(ap.Properties)
	out.Properties.Tags = cloneTags(ap.Properties.Tags)
	out.Properties.NodeLabels = maps.Clone(ap.Properties.NodeLabels)
	if deref(ap.Properties.ProvisioningState) == stateDeleting {
		delete(f.pools[cluster], name)
	} else if !f.hold {
		ap.Properties.ProvisioningState = new(stateSucceeded)
	}
	return out, nil
}

func (f *fakeAzure) ListAgentPools(ctx context.Context, rg, cluster string) ([]*armcontainerservice.AgentPool, error) {
	var out []*armcontainerservice.AgentPool
	f.mu.Lock()
	names := slices.Sorted(maps.Keys(f.pools[cluster]))
	f.mu.Unlock()
	for _, n := range names {
		ap, err := f.GetAgentPool(ctx, rg, cluster, n)
		if err != nil {
			return nil, err
		}
		out = append(out, ap)
	}
	return out, nil
}

func (f *fakeAzure) PutAgentPool(_ context.Context, _, cluster, name string, ap armcontainerservice.AgentPool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aksCalls++
	mc, ok := f.clusters[cluster]
	if !ok {
		return notFound()
	}
	if busy(deref(mc.Properties.ProvisioningState)) {
		return apiErr(409, "OperationNotAllowed")
	}
	props := ap.Properties
	if deref(props.EnableAutoScaling) {
		if c := deref(props.Count); c < deref(props.MinCount) || c > deref(props.MaxCount) {
			return apiErr(400, "InvalidParameter")
		}
	}
	cur, ok := f.pools[cluster][name]
	if !ok {
		if f.subnetByID(deref(props.VnetSubnetID)) == nil {
			return apiErr(400, "InvalidSubnet")
		}
		for _, z := range props.AvailabilityZones {
			if !slices.Contains(f.zones[deref(mc.Location)], deref(z)) {
				return apiErr(400, "AvailabilityZoneNotSupported")
			}
		}
		f.addPool(cluster, name, &ap)
		return nil
	}
	cp := cur.Properties
	if busy(deref(cp.ProvisioningState)) {
		return apiErr(409, "OperationNotAllowed")
	}
	if deref(props.VMSize) != deref(cp.VMSize) {
		return apiErr(400, "ChangingVMSizeNotAllowed")
	}
	if !slices.Equal(zoneStrings(props.AvailabilityZones), zoneStrings(cp.AvailabilityZones)) {
		return apiErr(400, "ChangingAvailabilityZonesNotAllowed")
	}
	if v := deref(props.OrchestratorVersion); v != deref(cp.OrchestratorVersion) {
		if deref(props.MinCount) != deref(cp.MinCount) || deref(props.MaxCount) != deref(cp.MaxCount) ||
			!maps.EqualFunc(props.NodeLabels, cp.NodeLabels, func(a, b *string) bool { return deref(a) == deref(b) }) {
			return apiErr(400, "UpgradeWithOtherChangesNotAllowed")
		}
		cp.OrchestratorVersion = new(v)
		cp.CurrentOrchestratorVersion = new(v)
		cp.ProvisioningState = new(stateUpgrading)
		return nil
	}
	cp.EnableAutoScaling, cp.MinCount, cp.MaxCount, cp.Count = props.EnableAutoScaling, props.MinCount, props.MaxCount, props.Count
	cp.NodeLabels = maps.Clone(props.NodeLabels)
	cp.ProvisioningState = new(stateUpdating)
	return nil
}

func (f *fakeAzure) DeleteAgentPool(_ context.Context, _, cluster, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.aksCalls++
	ap, ok := f.pools[cluster][name]
	if !ok {
		return notFound()
	}
	if deref(ap.Properties.Mode) == armcontainerservice.AgentPoolModeSystem {
		others := 0
		for n, o := range f.pools[cluster] {
			if n != name && deref(o.Properties.Mode) == armcontainerservice.AgentPoolModeSystem {
				others++
			}
		}
		if others == 0 {
			return apiErr(400, "OperationNotAllowed: the last system pool can't be deleted")
		}
	}
	ap.Properties.ProvisioningState = new(stateDeleting)
	return nil
}

// --- managed identities ---

func (f *fakeAzure) GetIdentity(_ context.Context, _, name string) (*armmsi.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	mi, ok := f.identities[name]
	if !ok {
		return nil, notFound()
	}
	out := clone(mi)
	out.Tags = cloneTags(mi.Tags)
	out.Properties = clone(mi.Properties)
	return out, nil
}

func (f *fakeAzure) PutIdentity(_ context.Context, rg, name string, mi armmsi.Identity) (*armmsi.Identity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.requireGroup(rg); err != nil {
		return nil, err
	}
	if len(name) < 3 || len(name) > 128 {
		return nil, apiErr(400, "InvalidResourceName")
	}
	if cur, ok := f.identities[name]; ok {
		cur.Tags = cloneTags(mi.Tags)
		return clone(cur), nil
	}
	f.seq++
	principal := nameUUID("principal", name, string(rune(f.seq)))
	mi.ID, mi.Name = new(f.id("Microsoft.ManagedIdentity/userAssignedIdentities", name)), new(name)
	mi.Tags = cloneTags(mi.Tags)
	mi.Properties = &armmsi.UserAssignedIdentityProperties{
		ClientID: new(nameUUID("client", name, string(rune(f.seq)))), PrincipalID: new(principal), TenantID: new(testTenant),
	}
	f.identities[name] = &mi
	f.fresh[principal] = true
	out := clone(&mi)
	out.Properties = clone(mi.Properties)
	return out, nil
}

func (f *fakeAzure) DeleteIdentity(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.identities[name]; !ok {
		return notFound()
	}
	delete(f.identities, name)
	for k := range f.fics {
		if strings.HasPrefix(k, name+"/") {
			delete(f.fics, k)
		}
	}
	return nil
}

func (f *fakeAzure) GetFederatedCredential(_ context.Context, _, identity, name string) (*armmsi.FederatedIdentityCredential, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.fics[identity+"/"+name]
	if !ok {
		return nil, notFound()
	}
	out := clone(c)
	out.Properties = clone(c.Properties)
	return out, nil
}

func (f *fakeAzure) PutFederatedCredential(_ context.Context, _, identity, name string, c armmsi.FederatedIdentityCredential) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.identities[identity]; !ok {
		return notFound()
	}
	if !strings.HasPrefix(deref(c.Properties.Issuer), "https://") {
		return apiErr(400, "InvalidIssuer")
	}
	c.Name = new(name)
	c.Properties = clone(c.Properties)
	f.fics[identity+"/"+name] = &c
	return nil
}

func (f *fakeAzure) DeleteFederatedCredential(_ context.Context, _, identity, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.fics[identity+"/"+name]; !ok {
		return notFound()
	}
	delete(f.fics, identity+"/"+name)
	return nil
}

// --- RBAC ---

func (f *fakeAzure) hasRole(principal, scope, role string) bool {
	for _, ra := range f.assignments {
		p := ra.Properties
		if deref(p.PrincipalID) == principal && strings.EqualFold(deref(p.Scope), scope) && roleGUID(deref(p.RoleDefinitionID)) == role {
			return true
		}
	}
	return false
}

func (f *fakeAzure) ListRoleAssignments(_ context.Context, scope, principalID string) ([]*armauthorization.RoleAssignment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	related := func(a, b string) bool {
		a, b = strings.ToLower(a), strings.ToLower(b)
		return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
	}
	var out []*armauthorization.RoleAssignment
	for _, id := range slices.Sorted(maps.Keys(f.assignments)) {
		ra := f.assignments[id]
		if deref(ra.Properties.PrincipalID) == principalID && related(deref(ra.Properties.Scope), scope) {
			c := clone(ra)
			c.Properties = clone(ra.Properties)
			out = append(out, c)
		}
	}
	return out, nil
}

func (f *fakeAzure) CreateRoleAssignment(_ context.Context, scope, name string, p armauthorization.RoleAssignmentProperties) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !guid.MatchString(name) {
		return apiErr(400, "InvalidRoleAssignmentId")
	}
	principal := deref(p.PrincipalID)
	if f.fresh[principal] {
		// Saying the principal is a service principal doesn't help the
		// first time in this fake, so the retry is exercised.
		delete(f.fresh, principal)
		return apiErr(400, "PrincipalNotFound")
	}
	id := strings.TrimSuffix(scope, "/") + "/providers/Microsoft.Authorization/roleAssignments/" + name
	if _, ok := f.assignments[id]; ok {
		return apiErr(409, "RoleAssignmentExists")
	}
	for _, ra := range f.assignments {
		q := ra.Properties
		if deref(q.PrincipalID) == principal && strings.EqualFold(deref(q.Scope), scope) && deref(q.RoleDefinitionID) == deref(p.RoleDefinitionID) {
			return apiErr(409, "RoleAssignmentExists")
		}
	}
	p.Scope = new(scope)
	f.assignments[id] = &armauthorization.RoleAssignment{ID: new(id), Name: new(name), Properties: &p}
	return nil
}

func (f *fakeAzure) DeleteRoleAssignment(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.assignments[id]; !ok {
		return notFound()
	}
	delete(f.assignments, id)
	return nil
}

func (f *fakeAzure) RoleDefinitionID(_ context.Context, _, roleName string) (string, error) {
	g, ok := f.roleNames[roleName]
	if !ok {
		return "", nil
	}
	return "/subscriptions/" + testSubscription + "/providers/Microsoft.Authorization/roleDefinitions/" + g, nil
}

// grant adds a role assignment by hand, as someone outside crucible
// would.
func (f *fakeAzure) grant(principal, scope, role string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + nameUUID("by hand", principal, scope, role)
	f.assignments[id] = &armauthorization.RoleAssignment{ID: new(id), Properties: &armauthorization.RoleAssignmentProperties{
		PrincipalID: new(principal), Scope: new(scope),
		RoleDefinitionID: new("/subscriptions/" + testSubscription + "/providers/Microsoft.Authorization/roleDefinitions/" + role),
	}}
}

// rolesOf lists principal's assignments as "role on scope".
func (f *fakeAzure) rolesOf(principal string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, ra := range f.assignments {
		if deref(ra.Properties.PrincipalID) == principal {
			out = append(out, roleGUID(deref(ra.Properties.RoleDefinitionID))+" on "+deref(ra.Properties.Scope))
		}
	}
	slices.Sort(out)
	return out
}

// --- tokens and the API server ---

// GetToken makes an unsigned JWT for the caller.
func (f *fakeAzure) GetToken(_ context.Context, opts policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if !slices.Equal(opts.Scopes, []string{aksServerScope}) {
		return azcore.AccessToken{}, apiErr(400, "unexpected scope")
	}
	claims, _ := json.Marshal(map[string]string{"oid": testCaller, "aud": "6dae42f8-4368-4678-94ff-3960e28e3630"})
	tok := "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(claims) + ".sig"
	return azcore.AccessToken{Token: tok, ExpiresOn: time.Now().Add(time.Hour)}, nil
}

// probe is the API server: it refuses the caller until they hold the
// admin role on the cluster, and for one probe after that, as Azure RBAC
// takes a while to reach AKS.
func (f *fakeAzure) probe(_ context.Context, kubeconfig []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.probes++
	cfg, err := clientcmd.Load(kubeconfig)
	if err != nil {
		return err
	}
	if cfg.AuthInfos[cfg.Contexts[cfg.CurrentContext].AuthInfo].Token == "" {
		return apierrors.NewUnauthorized("no token")
	}
	for name, mc := range f.clusters {
		if !strings.Contains(cfg.Clusters[cfg.Contexts[cfg.CurrentContext].Cluster].Server, name) {
			continue
		}
		if f.hasRole(testCaller, deref(mc.ID), roleAKSClusterAdmin) && f.probes > 1 {
			return nil
		}
	}
	return apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "kube-system", nil)
}

func lastSegment(id string) string { return id[strings.LastIndex(id, "/")+1:] }
