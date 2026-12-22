package azure

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerservice/armcontainerservice/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v3"
	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

const (
	testNamespace = "crucible-system"
	testNetwork   = "main"
	testCluster   = "prod"
	testPool      = "system"
	v137, v138    = "1.37", "1.38"
	dottedName    = "prod.use1"
)

var groupID = "/subscriptions/" + testSubscription + "/resourceGroups/" + testGroup

// ensureReady calls Ensure until the resource is Ready, as the seed and
// the reconciler do.
func ensureReady[T v1alpha1.Managed](t *testing.T, c provider.ExternalClient[T], obj T) provider.Observation {
	t.Helper()
	for range 10 {
		obs, err := provider.Ensure(context.Background(), c, obj)
		if err != nil {
			t.Fatalf("ensure: %v", err)
		}
		if obs.Ready {
			return obs
		}
	}
	t.Fatal("not Ready after 10 rounds")
	return provider.Observation{}
}

// deleteAll calls Delete until Observe finds nothing, as the reconciler's
// finalizer does.
func deleteAll[T v1alpha1.Managed](t *testing.T, c provider.ExternalClient[T], obj T) {
	t.Helper()
	ctx := context.Background()
	for range 10 {
		obs, err := c.Observe(ctx, obj)
		if err != nil {
			t.Fatalf("observe: %v", err)
		}
		if !obs.Exists {
			return
		}
		if err := c.Delete(ctx, obj); err != nil {
			t.Fatalf("delete: %v", err)
		}
	}
	t.Fatal("still exists after 10 deletes")
}

func network() *v1alpha1.Network {
	return &v1alpha1.Network{
		Name: testNetwork, Namespace: testNamespace,
		Spec: v1alpha1.NetworkSpec{CIDR: "10.20.0.0/16"},
	}
}

func cluster() *v1alpha1.Cluster {
	return &v1alpha1.Cluster{
		Name: testCluster, Namespace: testNamespace,
		Spec: v1alpha1.ClusterSpec{
			Role: v1alpha1.RoleHub, Version: v137,
			NetworkRef:     v1alpha1.LocalReference{Name: testNetwork},
			EndpointAccess: v1alpha1.EndpointPublic,
		},
	}
}

func nodePool() *v1alpha1.NodePool {
	return &v1alpha1.NodePool{
		Name: testPool, Namespace: testNamespace,
		Spec: v1alpha1.NodePoolSpec{
			ClusterRef:   v1alpha1.LocalReference{Name: testCluster},
			InstanceType: "Standard_D4s_v5", MinSize: 2, MaxSize: 3,
		},
	}
}

func identity() *v1alpha1.Identity {
	return &v1alpha1.Identity{
		Name: "external-dns", Namespace: testNamespace,
		Spec: v1alpha1.IdentitySpec{
			ClusterRef:     v1alpha1.LocalReference{Name: testCluster},
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "kube-system", Name: "external-dns"},
			Azure: &v1alpha1.AzureIdentity{RoleAssignments: []v1alpha1.AzureRoleAssignment{
				{Role: roleNameDNSZoneContributor},
			}},
		},
	}
}

func readyNetwork(t *testing.T, f *fakeAzure) {
	t.Helper()
	ensureReady(t, f.provider().Networks(), network())
}

func readyCluster(t *testing.T, f *fakeAzure) *v1alpha1.Cluster {
	t.Helper()
	readyNetwork(t, f)
	cl := cluster()
	ensureReady(t, f.provider().Clusters(), cl)
	return cl
}

func TestNetworkLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	n := network()
	nets := f.provider().Networks()

	obs := ensureReady(t, nets, n)
	if obs.ExternalID != groupID+"/providers/Microsoft.Network/virtualNetworks/main" {
		t.Errorf("external ID %q", obs.ExternalID)
	}
	if f.groups[testGroup] == nil || deref(f.groups[testGroup].Location) != testRegion {
		t.Error("resource group not created in the region")
	}
	if len(f.vnets) != 1 || len(f.nats) != 1 || len(f.ips) != 1 {
		t.Fatalf("made %d virtual networks, %d NAT gateways, %d public IPs", len(f.vnets), len(f.nats), len(f.ips))
	}
	s := f.vnets[testNetwork].Properties.Subnets[0]
	if deref(s.Properties.AddressPrefix) != "10.20.0.0/17" || deref(s.Properties.DefaultOutboundAccess) ||
		!subnetUses(s, f.provider().natGatewayID("main-nat")) {
		t.Errorf("subnet %+v", s.Properties)
	}
	if !slices.Equal(n.Status.SubnetIDs, []string{groupID + "/providers/Microsoft.Network/virtualNetworks/main/subnets/nodes"}) {
		t.Errorf("subnet IDs %v", n.Status.SubnetIDs)
	}
	// The region has zones, so egress is zone-redundant.
	g, ip := f.nats["main-nat"], f.ips["main-nat-ip"]
	if deref(g.SKU.Name) != armnetwork.NatGatewaySKUNameStandardV2 || len(g.Zones) != 0 {
		t.Errorf("NAT gateway SKU %s, zones %v; want a zone-redundant StandardV2", deref(g.SKU.Name), zoneStrings(g.Zones))
	}
	if deref(ip.SKU.Name) != armnetwork.PublicIPAddressSKUNameStandardV2 || !slices.Equal(zoneStrings(ip.Zones), []string{"1", "2", "3"}) {
		t.Errorf("public IP SKU %s, zones %v; want StandardV2 in every zone", deref(ip.SKU.Name), zoneStrings(ip.Zones))
	}

	calls := f.netCalls
	if obs := ensureReady(t, nets, n); f.netCalls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.netCalls-calls)
	}

	// The cluster's own operator starts with no status and adopts it.
	if obs, err := f.provider().Networks().Observe(ctx, network()); err != nil || !obs.Ready || obs.ExternalID != n.Status.ExternalID {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Someone detaches the NAT gateway; crucible puts it back and keeps
	// what else they did to the subnet.
	s.Properties.NatGateway = nil
	s.Properties.RouteTable = &armnetwork.RouteTable{ID: new("their-route-table")}
	if obs, _ := nets.Observe(ctx, n); obs.UpToDate {
		t.Fatal("a detached NAT gateway went unnoticed")
	}
	ensureReady(t, nets, n)
	s = f.vnets[testNetwork].Properties.Subnets[0]
	if !subnetUses(s, f.provider().natGatewayID("main-nat")) || s.Properties.RouteTable == nil {
		t.Errorf("subnet after repair %+v", s.Properties)
	}

	changed := network()
	changed.Spec.CIDR = "10.30.0.0/16"
	if _, err := provider.Ensure(ctx, nets, changed); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("changing the CIDR: %v", err)
	}

	deleteAll(t, nets, n)
	if len(f.vnets)+len(f.nats)+len(f.ips) != 0 {
		t.Errorf("left %d virtual networks, %d NAT gateways, %d public IPs", len(f.vnets), len(f.nats), len(f.ips))
	}
	if f.groups[testGroup] == nil {
		t.Error("the resource group was deleted")
	}
}

// TestNetworkWithoutZones: a region without zones gets a Standard NAT
// gateway, since there is nothing to be redundant across.
func TestNetworkWithoutZones(t *testing.T) {
	f := newFakeAzure()
	delete(f.zones, testRegion)
	ensureReady(t, f.provider().Networks(), network())
	g, ip := f.nats["main-nat"], f.ips["main-nat-ip"]
	if deref(g.SKU.Name) != armnetwork.NatGatewaySKUNameStandard || deref(ip.SKU.Name) != armnetwork.PublicIPAddressSKUNameStandard || len(ip.Zones) != 0 {
		t.Errorf("NAT gateway %s, public IP %s in zones %v", deref(g.SKU.Name), deref(ip.SKU.Name), zoneStrings(ip.Zones))
	}
}

// TestNetworkKeepsStandardNAT: a Network made before crucible used
// StandardV2 keeps its Standard public IP, and a NAT gateway made again
// for it is Standard too, since a StandardV2 one can't use it. Replacing
// the IP would change the cluster's egress address.
func TestNetworkKeepsStandardNAT(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	n := network()
	nets := f.provider().Networks()
	// What crucible made before: Standard, in no zone.
	f.groups[testGroup] = &armresources.ResourceGroup{Name: new(testGroup), Location: new(testRegion)}
	if err := f.PutPublicIP(ctx, testGroup, "main-nat-ip", armnetwork.PublicIPAddress{
		Location: new(testRegion), Tags: tags(n, ""),
		SKU: &armnetwork.PublicIPAddressSKU{Name: new(armnetwork.PublicIPAddressSKUNameStandard)},
	}); err != nil {
		t.Fatal(err)
	}
	ensureReady(t, nets, n)
	if g := f.nats["main-nat"]; deref(g.SKU.Name) != armnetwork.NatGatewaySKUNameStandard {
		t.Errorf("NAT gateway %s for a Standard public IP", deref(g.SKU.Name))
	}
	calls := f.netCalls
	if obs := ensureReady(t, nets, n); f.netCalls != calls || !obs.UpToDate {
		t.Errorf("a Standard NAT gateway counted as drift (%d calls)", f.netCalls-calls)
	}
}

func TestNetworkRefusesWhatItDidNotMake(t *testing.T) {
	f := newFakeAzure()
	f.vnets[testNetwork] = &armnetwork.VirtualNetwork{
		Name: new(testNetwork), Tags: map[string]*string{"team": new("data")},
		Properties: &armnetwork.VirtualNetworkPropertiesFormat{},
	}
	_, err := provider.Ensure(context.Background(), f.provider().Networks(), network())
	if err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("ensure: %v", err)
	}
	if len(f.nats) != 0 {
		t.Error("a NAT gateway was made for someone else's network")
	}
}

// checkCreated checks what TestClusterLifecycle's cluster was created
// with.
func checkCreated(t *testing.T, f *fakeAzure) {
	t.Helper()
	c := f.created.Properties
	np := c.NetworkProfile
	switch {
	case deref(c.AutoUpgradeProfile.UpgradeChannel) != armcontainerservice.UpgradeChannelNone:
		t.Error("cluster has an upgrade channel")
	case !deref(c.DisableLocalAccounts) || !deref(c.AADProfile.EnableAzureRBAC):
		t.Error("local accounts on, or Azure RBAC off")
	case deref(np.NetworkPluginMode) != armcontainerservice.NetworkPluginModeOverlay || deref(np.NetworkDataplane) != armcontainerservice.NetworkDataplaneCilium:
		t.Errorf("network profile %+v", np)
	case deref(np.PodCidr) != v1alpha1.DefaultAzurePodCIDR || deref(np.ServiceCidr) != v1alpha1.DefaultAzureServiceCIDR || deref(np.DNSServiceIP) != "10.245.0.10":
		t.Errorf("ranges: pods %s, services %s, DNS %s", deref(np.PodCidr), deref(np.ServiceCidr), deref(np.DNSServiceIP))
	case deref(np.OutboundType) != armcontainerservice.OutboundTypeUserAssignedNATGateway:
		t.Errorf("outbound type %s", deref(np.OutboundType))
	case !workloadIdentityOn(f.created):
		t.Error("workload identity off")
	case deref(c.KubernetesVersion) != v137:
		t.Errorf("version %s", deref(c.KubernetesVersion))
	case c.NodeProvisioningProfile == nil || deref(c.NodeProvisioningProfile.Mode) != armcontainerservice.NodeProvisioningModeManual:
		t.Error("node auto-provisioning on without spec.azure.nodeAutoProvisioning")
	}
}

func TestClusterLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	readyNetwork(t, f)
	cl := cluster()
	clusters := f.provider().Clusters()
	obs := ensureReady(t, clusters, cl)

	checkCreated(t, f)
	if pools := f.pools[testCluster]; len(pools) != 1 || pools[bootstrapPool] == nil {
		t.Errorf("pools %v, want only the bootstrap pool until a NodePool exists", slices.Collect(mapKeys(pools)))
	}
	const aksID = "/providers/Microsoft.ContainerService/managedClusters/prod"
	if obs.ExternalID != groupID+aksID || cl.Status.Endpoint != "https://prod-abc123.hcp.eastus2.azmk8s.io" ||
		!strings.HasPrefix(cl.Status.Version, "1.37.") {
		t.Errorf("observation %+v, status %+v", obs, cl.Status)
	}
	if a := cl.Status.Azure; a == nil || !strings.HasPrefix(a.OIDCIssuerURL, "https://") || a.NodeResourceGroup == "" || a.KubeletIdentityClientID == "" {
		t.Errorf("Azure status %+v", cl.Status.Azure)
	}
	cp := f.identities["prod-control-plane"]
	if cp == nil {
		t.Fatal("no control plane identity")
	}
	vnet := groupID + "/providers/Microsoft.Network/virtualNetworks/main"
	if got := f.rolesOf(deref(cp.Properties.PrincipalID)); !slices.Equal(got, []string{roleNetworkContributor + " on " + vnet}) {
		t.Errorf("control plane roles %v", got)
	}

	// Adopted by a fresh operator.
	if obs, err := f.provider().Clusters().Observe(ctx, cluster()); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Someone makes the control plane Contributor on the group; crucible
	// takes it away.
	f.grant(deref(cp.Properties.PrincipalID), groupID, "b24988ac-6180-42a0-ab88-20f7382dd24c")
	if obs, _ := clusters.Observe(ctx, cl); obs.UpToDate {
		t.Fatal("a hand-granted role went unnoticed")
	}
	ensureReady(t, clusters, cl)
	if got := f.rolesOf(deref(cp.Properties.PrincipalID)); len(got) != 1 {
		t.Errorf("control plane roles %v", got)
	}

	// Upgrade: the control plane only.
	cl.Spec.Version = v138
	ensureReady(t, clusters, cl)
	mc := f.clusters[testCluster]
	if !strings.HasPrefix(deref(mc.Properties.CurrentKubernetesVersion), "1.38.") {
		t.Errorf("version %s", deref(mc.Properties.CurrentKubernetesVersion))
	}
	if v := deref(f.pools[testCluster][bootstrapPool].Properties.CurrentOrchestratorVersion); !strings.HasPrefix(v, "1.37.") {
		t.Errorf("the bootstrap pool was upgraded with the control plane: %s", v)
	}

	// AKS can't go back, or go private.
	cl.Spec.Version = v137
	if _, err := provider.Ensure(ctx, clusters, cl); err == nil || !strings.Contains(err.Error(), "downgraded") {
		t.Errorf("downgrade: %v", err)
	}
	cl.Spec.Version = v138
	cl.Spec.EndpointAccess = v1alpha1.EndpointPrivate
	if _, err := provider.Ensure(ctx, clusters, cl); err == nil || !strings.Contains(err.Error(), "private") {
		t.Errorf("going private: %v", err)
	}
	cl.Spec.EndpointAccess = v1alpha1.EndpointPublic

	deleteAll(t, clusters, cl)
	if len(f.clusters) != 0 || len(f.identities) != 0 || len(f.assignments) != 0 {
		t.Errorf("left %d clusters, %d identities, %d role assignments", len(f.clusters), len(f.identities), len(f.assignments))
	}
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// TestClusterNodeAutoProvisioning: spec.azure.nodeAutoProvisioning turns
// AKS's Node Auto Provisioning on, changes its default pools, and turns it
// off again once its nodes are gone.
func TestClusterNodeAutoProvisioning(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	readyNetwork(t, f)
	cl := cluster()
	cl.Spec.Azure = &v1alpha1.AzureCluster{NodeAutoProvisioning: &v1alpha1.AzureNodeAutoProvisioning{}}
	clusters := f.provider().Clusters()
	ensureReady(t, clusters, cl)
	nap := func() (armcontainerservice.NodeProvisioningMode, armcontainerservice.NodeProvisioningDefaultNodePools) {
		np := f.clusters[testCluster].Properties.NodeProvisioningProfile
		return deref(np.Mode), deref(np.DefaultNodePools)
	}
	if mode, pools := nap(); mode != armcontainerservice.NodeProvisioningModeAuto || pools != armcontainerservice.NodeProvisioningDefaultNodePoolsAuto {
		t.Fatalf("created with node provisioning %s, default pools %s", mode, pools)
	}
	calls := f.aksCalls
	if obs := ensureReady(t, clusters, cl); f.aksCalls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.aksCalls-calls)
	}

	cl.Spec.Azure.NodeAutoProvisioning.DefaultNodePools = v1alpha1.AzureDefaultNodePoolsNone
	if obs, _ := clusters.Observe(ctx, cl); obs.UpToDate {
		t.Fatal("a change of default pools went unnoticed")
	}
	ensureReady(t, clusters, cl)
	if _, pools := nap(); pools != armcontainerservice.NodeProvisioningDefaultNodePoolsNone {
		t.Errorf("default pools %s, want None", pools)
	}

	// AKS won't turn it off while Karpenter's nodes remain, and the error
	// says what to do.
	f.napNodes[testCluster] = 2
	cl.Spec.Azure.NodeAutoProvisioning = nil
	if _, err := provider.Ensure(ctx, clusters, cl); err == nil || !strings.Contains(err.Error(), "limits.cpu") {
		t.Errorf("turning it off with nodes left: %v", err)
	}
	f.napNodes[testCluster] = 0
	ensureReady(t, clusters, cl)
	if mode, _ := nap(); mode != armcontainerservice.NodeProvisioningModeManual {
		t.Errorf("node provisioning %s after turning it off", mode)
	}

	// A cluster AKS reports no profile for (one made before crucible set
	// it) is Manual, which is what a Cluster without it wants.
	f.clusters[testCluster].Properties.NodeProvisioningProfile = nil
	if obs, err := clusters.Observe(ctx, cl); err != nil || !obs.UpToDate {
		t.Errorf("no profile counted as drift: %+v, %v", obs, err)
	}
}

func TestClusterPrivate(t *testing.T) {
	f := newFakeAzure()
	readyNetwork(t, f)
	cl := cluster()
	cl.Spec.EndpointAccess = v1alpha1.EndpointPrivate
	ensureReady(t, f.provider().Clusters(), cl)
	if !deref(f.created.Properties.APIServerAccessProfile.EnablePrivateCluster) || !strings.Contains(cl.Status.Endpoint, "privatelink") {
		t.Errorf("endpoint %s", cl.Status.Endpoint)
	}
}

func TestClusterRanges(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	n := network()
	n.Spec.CIDR = "10.0.0.0/8"
	ensureReady(t, f.provider().Networks(), n)
	cl := cluster()
	if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err == nil || !strings.Contains(err.Error(), "podCIDR") {
		t.Errorf("pods inside the network: %v", err)
	}
	cl.Spec.Azure = &v1alpha1.AzureCluster{PodCIDR: "172.16.0.0/16", ServiceCIDR: "172.16.128.0/20"}
	if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err == nil || !strings.Contains(err.Error(), "overlaps Service range") {
		t.Errorf("pods over Services: %v", err)
	}
	cl.Spec.Azure.ServiceCIDR = "172.17.0.0/20"
	ensureReady(t, f.provider().Clusters(), cl)
	if dns := deref(f.created.Properties.NetworkProfile.DNSServiceIP); dns != "172.17.0.10" {
		t.Errorf("DNS Service IP %s", dns)
	}
	cl.Spec.Azure.PodCIDR = "172.18.0.0/16"
	if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("changing the pod range: %v", err)
	}
}

func TestClusterRefusesWhatItDidNotMake(t *testing.T) {
	ctx := context.Background()
	t.Run("cluster", func(t *testing.T) {
		f := newFakeAzure()
		f.clusters[testCluster] = &armcontainerservice.ManagedCluster{
			Name: new(testCluster), Tags: map[string]*string{"team": new("data")},
			Properties: &armcontainerservice.ManagedClusterProperties{ProvisioningState: new(stateSucceeded)},
		}
		_, err := f.provider().Clusters().Observe(ctx, cluster())
		if err == nil || !strings.Contains(err.Error(), "will not adopt") {
			t.Errorf("observe: %v", err)
		}
	})
	t.Run("identity", func(t *testing.T) {
		f := newFakeAzure()
		readyNetwork(t, f)
		f.identities["prod-control-plane"] = &armmsi.Identity{
			Name: new("prod-control-plane"), Properties: &armmsi.UserAssignedIdentityProperties{},
		}
		_, err := provider.Ensure(ctx, f.provider().Clusters(), cluster())
		if err == nil || !strings.Contains(err.Error(), "will not adopt") {
			t.Errorf("ensure: %v", err)
		}
		if len(f.clusters) != 0 {
			t.Error("a cluster was made with someone else's identity")
		}
	})
	t.Run("name", func(t *testing.T) {
		f := newFakeAzure()
		cl := cluster()
		cl.Name = dottedName
		if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err == nil || !strings.Contains(err.Error(), "can't be used on AKS") {
			t.Errorf("ensure: %v", err)
		}
	})
}

func TestNodePoolLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	cl := readyCluster(t, f)
	np := nodePool()
	pools := f.provider().NodePools()
	obs := ensureReady(t, pools, np)

	if obs.ExternalID != groupID+"/providers/Microsoft.ContainerService/managedClusters/prod/agentPools/system" {
		t.Errorf("external ID %q", obs.ExternalID)
	}
	if np.Status.Nodes != 2 {
		t.Errorf("%d nodes, want minSize", np.Status.Nodes)
	}
	ap := f.pools[testCluster][testPool].Properties
	if deref(ap.Mode) != armcontainerservice.AgentPoolModeSystem || !deref(ap.EnableAutoScaling) ||
		deref(ap.MinCount) != 2 || deref(ap.MaxCount) != 3 || !strings.HasSuffix(deref(ap.VnetSubnetID), "/subnets/nodes") {
		t.Errorf("agent pool %+v", ap)
	}
	if z := zoneStrings(ap.AvailabilityZones); !slices.Equal(z, []string{"1", "2", "3"}) {
		t.Errorf("agent pool in zones %v, want every zone of the region", z)
	}

	calls := f.aksCalls
	if obs := ensureReady(t, pools, np); f.aksCalls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.aksCalls-calls)
	}
	if obs, err := f.provider().NodePools().Observe(ctx, nodePool()); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// With a system pool of crucible's Ready, the Cluster removes the
	// bootstrap pool.
	clusters := f.provider().Clusters()
	if obs, _ := clusters.Observe(ctx, cl); obs.UpToDate {
		t.Fatal("a removable bootstrap pool went unnoticed")
	}
	ensureReady(t, clusters, cl)
	if _, ok := f.pools[testCluster][bootstrapPool]; ok {
		t.Error("the bootstrap pool is still there")
	}

	// Scaling inside the bounds isn't drift.
	ap.Count = new(int32(3))
	if obs, _ := pools.Observe(ctx, np); !obs.UpToDate {
		t.Errorf("autoscaling counted as drift: %s", obs.Message)
	}

	np.Spec.Labels = map[string]string{"role": "infra"}
	np.Spec.MinSize, np.Spec.MaxSize = 3, 6
	ensureReady(t, pools, np)
	if deref(ap.NodeLabels["role"]) != "infra" || deref(ap.MaxCount) != 6 || deref(ap.Count) != 3 {
		t.Errorf("pool after changes: %+v", ap)
	}

	np.Spec.InstanceType = "Standard_D8s_v5"
	if _, err := provider.Ensure(ctx, pools, np); err == nil || !strings.Contains(err.Error(), "VM size") {
		t.Errorf("changing the VM size: %v", err)
	}
	np.Spec.InstanceType = "Standard_D4s_v5"

	// The pool follows its control plane.
	cl.Spec.Version = v138
	ensureReady(t, clusters, cl)
	if obs, _ := pools.Observe(ctx, np); obs.UpToDate {
		t.Fatal("a pool behind its control plane went unnoticed")
	}
	ensureReady(t, pools, np)
	if v, cp := deref(ap.CurrentOrchestratorVersion), deref(f.clusters[testCluster].Properties.CurrentKubernetesVersion); v != cp {
		t.Errorf("pool runs %s, control plane %s", v, cp)
	}

	// It's the last system pool now, which AKS won't delete.
	if err := pools.Delete(ctx, np); err == nil || !strings.Contains(err.Error(), "last system pool") {
		t.Errorf("deleting the last system pool: %v", err)
	}
	other := nodePool()
	other.Name = "system2"
	ensureReady(t, pools, other)
	deleteAll(t, pools, np)
	if _, ok := f.pools[testCluster][testPool]; ok {
		t.Error("pool left behind")
	}
}

// TestNodePoolZones: a pool made in a region without zones is regional,
// and a pool keeps the zones it was made with, which AKS can't change,
// even if the region's zones change.
func TestNodePoolZones(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	delete(f.zones, testRegion)
	readyCluster(t, f)
	np := nodePool()
	pools := f.provider().NodePools()
	ensureReady(t, pools, np)
	if z := f.pools[testCluster][testPool].Properties.AvailabilityZones; len(z) != 0 {
		t.Errorf("agent pool in zones %v in a region without zones", zoneStrings(z))
	}
	f.zones[testRegion] = []string{"1", "2", "3"}
	np.Spec.MaxSize = 5
	ensureReady(t, pools, np)
	if obs, err := pools.Observe(ctx, np); err != nil || !obs.UpToDate {
		t.Errorf("a pool made without zones counted as drift: %+v, %v", obs, err)
	}
}

func TestNodePoolChecks(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	if _, err := provider.Ensure(ctx, f.provider().NodePools(), nodePool()); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("without a cluster: %v", err)
	}
	for name, want := range map[string]string{"system-v2": "can't be used on AKS", bootstrapPool: "reserved"} {
		np := nodePool()
		np.Name = name
		if _, err := provider.Ensure(ctx, f.provider().NodePools(), np); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	np := nodePool()
	np.Spec.MinSize = 0
	if _, err := provider.Ensure(ctx, f.provider().NodePools(), np); err == nil || !strings.Contains(err.Error(), "minSize") {
		t.Errorf("minSize 0: %v", err)
	}
}

// TestNodePoolWaitsForCluster: a pool added while the cluster is busy
// waits for it rather than failing.
func TestNodePoolWaitsForCluster(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	cl := readyCluster(t, f)
	cl.Spec.Version = v138
	f.hold = true
	if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err != nil {
		t.Fatal(err)
	}
	np := nodePool()
	for range 3 {
		if obs, err := provider.Ensure(ctx, f.provider().NodePools(), np); err != nil || obs.Ready {
			t.Fatalf("ensure while the cluster upgrades: %+v, %v", obs, err)
		}
	}
	if len(f.pools[testCluster]) != 1 {
		t.Fatalf("%d pools, want only the bootstrap pool", len(f.pools[testCluster]))
	}
	f.hold = false
	ensureReady(t, f.provider().NodePools(), np)
}

func TestIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	readyCluster(t, f)

	id := identity()
	c := f.provider().Identities()
	obs := ensureReady(t, c, id)
	mi := f.identities["prod-external-dns"]
	if mi == nil {
		t.Fatal("no managed identity")
	}
	clientID, principal := deref(mi.Properties.ClientID), deref(mi.Properties.PrincipalID)
	if id.Status.Principal != clientID || obs.ExternalID != deref(mi.ID) {
		t.Errorf("principal %q, external ID %q", id.Status.Principal, obs.ExternalID)
	}
	if a := id.Status.ServiceAccountAnnotations; a[annotationClientID] != clientID || a[annotationTenantID] != testTenant {
		t.Errorf("annotations %v", a)
	}
	fic := f.fics["prod-external-dns/"+federatedCredentialName]
	if fic == nil || deref(fic.Properties.Subject) != "system:serviceaccount:kube-system:external-dns" ||
		deref(fic.Properties.Issuer) != deref(f.clusters[testCluster].Properties.OidcIssuerProfile.IssuerURL) {
		t.Errorf("federated credential %+v", fic)
	}
	if got := f.rolesOf(principal); !slices.Equal(got, []string{roleDNSZoneContributor + " on " + groupID}) {
		t.Errorf("roles %v", got)
	}

	if obs, err := f.provider().Identities().Observe(ctx, identity()); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// A role granted by hand is taken away again; one granted to someone
	// else is left.
	f.grant(principal, "/subscriptions/"+testSubscription, "8e3af657-a8ff-443c-a75c-2fe8c4bcb635")
	f.grant("someone-else", groupID, roleDNSZoneContributor)
	if obs, _ := c.Observe(ctx, id); obs.UpToDate {
		t.Fatal("a hand-granted role went unnoticed")
	}
	ensureReady(t, c, id)
	if got := f.rolesOf(principal); len(got) != 1 {
		t.Errorf("roles %v", got)
	}

	// A role by ID, at a narrower scope, alongside the first.
	zone := groupID + "/providers/Microsoft.Network/dnsZones/example.com"
	id.Spec.Azure.RoleAssignments = append(id.Spec.Azure.RoleAssignments,
		v1alpha1.AzureRoleAssignment{Role: "/providers/Microsoft.Authorization/roleDefinitions/" + roleDNSZoneContributor, Scope: zone})
	ensureReady(t, c, id)
	if got := f.rolesOf(principal); len(got) != 2 {
		t.Errorf("roles %v", got)
	}

	// The ServiceAccount moves: the federated credential follows.
	id.Spec.ServiceAccount.Namespace = "dns"
	ensureReady(t, c, id)
	if s := deref(f.fics["prod-external-dns/"+federatedCredentialName].Properties.Subject); s != "system:serviceaccount:dns:external-dns" {
		t.Errorf("subject %s", s)
	}

	deleteAll(t, c, id)
	if len(f.rolesOf(principal)) != 0 || f.identities["prod-external-dns"] != nil || len(f.fics) != 0 {
		t.Errorf("left roles %v, identity %v, %d federated credentials", f.rolesOf(principal), f.identities["prod-external-dns"], len(f.fics))
	}
	if len(f.rolesOf("someone-else")) != 1 {
		t.Error("someone else's role assignment was removed")
	}
}

func TestIdentityNeeds(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	if _, err := provider.Ensure(ctx, f.provider().Identities(), identity()); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("without a cluster: %v", err)
	}
	readyCluster(t, f)
	unknown := identity()
	unknown.Spec.Azure.RoleAssignments[0].Role = "Made Up Role"
	if _, err := provider.Ensure(ctx, f.provider().Identities(), unknown); err == nil || !strings.Contains(err.Error(), "no role named") {
		t.Errorf("unknown role: %v", err)
	}
	away := identity()
	away.Spec.Azure.RoleAssignments[0].Scope = "/subscriptions/another"
	if _, err := provider.Ensure(ctx, f.provider().Identities(), away); err == nil || !strings.Contains(err.Error(), "outside subscription") {
		t.Errorf("another subscription: %v", err)
	}
	// An identity with no roles is still useful: Key Vault or a database
	// may trust it directly.
	bare := identity()
	bare.Spec.Azure = nil
	ensureReady(t, f.provider().Identities(), bare)
}

// TestSeedRun runs a whole seed against the fake subscription, from the
// Azure hub example, then checks that a fresh operator finds everything
// Ready, the bootstrap pool gone once it reconciles the Cluster.
func TestSeedRun(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile("../../../examples/hub-azure/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeAzure()
	f.roleNames["Azure Kubernetes Service Contributor Role"] = "ed7f3fbd-7b88-4dd4-9017-9adb7ce333f8"
	f.roleNames["Network Contributor"] = roleNetworkContributor
	f.roleNames["Managed Identity Contributor"] = "e40ec5ca-96e0-45a2-b4ff-59039f2c2b59"
	f.roleNames["Managed Identity Operator"] = "f1a07417-d97a-45cb-824c-7a7467783830"
	withConfig := func(pc *v1alpha1.ProviderConfig) *Provider {
		p := f.provider()
		p.subscription, p.tenant = pc.Spec.Azure.SubscriptionID, pc.Spec.Azure.TenantID
		p.resourceGroup, p.region = pc.Spec.Azure.ResourceGroup, pc.Spec.Region
		return p
	}
	plan, _ := bundle.Plan("hub")
	if pc := plan.ProviderConfig.Spec.Azure; pc.SubscriptionID != testSubscription || pc.ResourceGroup != testGroup {
		t.Fatalf("the example's subscription %s and group %s don't match the fake's", pc.SubscriptionID, pc.ResourceGroup)
	}
	res, err := seed.Run(ctx, bundle, "hub", seed.Options{
		Provider: func(_ context.Context, pc *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return withConfig(pc), nil
		},
		PollInterval: time.Millisecond,
		Timeout:      5 * time.Second,
		Log:          logr.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Kubeconfig) == 0 {
		t.Error("no kubeconfig")
	}
	for _, id := range res.Plan.Identities {
		if id.Status.ServiceAccountAnnotations[annotationClientID] == "" {
			t.Errorf("Identity %s has no client ID annotation for the installer", id.Name)
		}
	}

	op := withConfig(res.Plan.ProviderConfig)
	check := func(kind, name string, obs provider.Observation, err error) {
		t.Helper()
		if err != nil || !obs.Ready {
			t.Errorf("%s %s after the seed: %+v, %v", kind, name, obs, err)
		}
	}
	obs, err := op.Networks().Observe(ctx, plan.Network)
	check("Network", plan.Network.Name, obs, err)
	obs = ensureReady(t, op.Clusters(), plan.Cluster)
	check("Cluster", plan.Cluster.Name, obs, nil)
	if _, ok := f.pools["hub"][bootstrapPool]; ok {
		t.Error("the operator didn't remove the bootstrap pool")
	}
	for _, np := range plan.NodePools {
		obs, err := op.NodePools().Observe(ctx, np)
		check("NodePool", np.Name, obs, err)
	}
	for _, id := range plan.Identities {
		obs, err := op.Identities().Observe(ctx, id)
		check("Identity", id.Name, obs, err)
	}
}
