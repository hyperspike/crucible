package gcp

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/container/v1"
	"google.golang.org/api/iam/v1"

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
	roleDNSAdmin  = "roles/dns.admin"
)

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
			InstanceType: "e2-standard-4", MinSize: 2, MaxSize: 3,
		},
	}
}

func identity() *v1alpha1.Identity {
	return &v1alpha1.Identity{
		Name: "external-dns", Namespace: testNamespace,
		Spec: v1alpha1.IdentitySpec{
			ClusterRef:     v1alpha1.LocalReference{Name: testCluster},
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "kube-system", Name: "external-dns"},
			GCP:            &v1alpha1.GCPIdentity{Roles: []string{roleDNSAdmin}},
		},
	}
}

func readyNetwork(t *testing.T, f *fakeGCP) {
	t.Helper()
	ensureReady(t, f.provider().Networks(), network())
}

func readyCluster(t *testing.T, f *fakeGCP) *v1alpha1.Cluster {
	t.Helper()
	readyNetwork(t, f)
	cl := cluster()
	ensureReady(t, f.provider().Clusters(), cl)
	return cl
}

func TestNetworkLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	n := network()
	seedNets := f.provider().Networks()

	obs := ensureReady(t, seedNets, n)
	if obs.ExternalID != "projects/proj/global/networks/main" {
		t.Errorf("external ID %q", obs.ExternalID)
	}
	if len(f.compute.networks) != 1 || len(f.compute.subnets) != 1 || len(f.compute.routers) != 1 {
		t.Fatalf("made %d networks, %d subnets, %d routers", len(f.compute.networks), len(f.compute.subnets), len(f.compute.routers))
	}
	s := f.compute.subnets[testRegion+"/main"]
	if s.IpCidrRange != "10.20.0.0/20" || secondary(s, podsRange) != "10.20.128.0/17" ||
		secondary(s, servicesRange) != "10.20.16.0/20" || !s.PrivateIpGoogleAccess {
		t.Errorf("subnet %+v", s)
	}
	if !slices.Equal(n.Status.SubnetIDs, []string{"projects/proj/regions/us-central1/subnetworks/main"}) {
		t.Errorf("subnet IDs %v", n.Status.SubnetIDs)
	}
	if r := f.compute.routers[testRegion+"/main-nat"]; r == nil || !hasNAT(r) {
		t.Error("no Cloud NAT")
	}

	calls := f.compute.calls
	if obs := ensureReady(t, seedNets, n); f.compute.calls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.compute.calls-calls)
	}

	// The cluster's own operator starts with no status and adopts it.
	if obs, err := f.provider().Networks().Observe(ctx, network()); err != nil || !obs.Ready || obs.ExternalID != n.Status.ExternalID {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Someone drops the NAT and adds one of their own; crucible puts its
	// own back and leaves theirs.
	r := f.compute.routers[testRegion+"/main-nat"]
	r.Nats = []*compute.RouterNat{{Name: "theirs"}}
	f.compute.subnets[testRegion+"/main"].PrivateIpGoogleAccess = false
	if obs, _ := seedNets.Observe(ctx, n); obs.UpToDate {
		t.Fatal("a missing NAT went unnoticed")
	}
	ensureReady(t, seedNets, n)
	if len(r.Nats) != 2 || !f.compute.subnets[testRegion+"/main"].PrivateIpGoogleAccess {
		t.Errorf("NATs %v, Private Google Access %v", r.Nats, f.compute.subnets[testRegion+"/main"].PrivateIpGoogleAccess)
	}

	changed := network()
	changed.Spec.CIDR = "10.30.0.0/16"
	if _, err := provider.Ensure(ctx, seedNets, changed); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("changing the CIDR: %v", err)
	}

	deleteAll(t, seedNets, n)
	if len(f.compute.networks)+len(f.compute.subnets)+len(f.compute.routers) != 0 {
		t.Errorf("left %d networks, %d subnets, %d routers", len(f.compute.networks), len(f.compute.subnets), len(f.compute.routers))
	}
}

func TestNetworkRefusesWhatItDidNotMake(t *testing.T) {
	f := newFakeGCP()
	f.compute.networks[testNetwork] = &compute.Network{Name: testNetwork, Description: "the team's network"}
	_, err := provider.Ensure(context.Background(), f.provider().Networks(), network())
	if err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("ensure: %v", err)
	}
	if len(f.compute.subnets) != 0 {
		t.Error("a subnet was added to someone else's network")
	}
}

func TestClusterLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	readyNetwork(t, f)
	cl := cluster()
	clusters := f.provider().Clusters()
	obs := ensureReady(t, clusters, cl)

	c := f.gke.created
	switch {
	case c.ReleaseChannel == nil || c.ReleaseChannel.Channel != "UNSPECIFIED":
		t.Error("cluster is in a release channel")
	case c.NetworkConfig == nil || !c.NetworkConfig.DefaultEnablePrivateNodes || c.NetworkConfig.DatapathProvider != "ADVANCED_DATAPATH":
		t.Errorf("network config %+v", c.NetworkConfig)
	case c.Network != testNetwork || c.Subnetwork != testNetwork || c.IpAllocationPolicy.ClusterSecondaryRangeName != podsRange:
		t.Errorf("network %s, subnet %s, IP policy %+v", c.Network, c.Subnetwork, c.IpAllocationPolicy)
	case c.WorkloadIdentityConfig == nil || c.WorkloadIdentityConfig.WorkloadPool != "proj.svc.id.goog":
		t.Error("Workload Identity off")
	case c.InitialClusterVersion != v137:
		t.Errorf("version %s", c.InitialClusterVersion)
	}
	gke := f.gke.clusters["projects/proj/locations/us-central1/clusters/prod"]
	if len(gke.NodePools) != 0 {
		t.Errorf("bootstrap node pool still there: %v", gke.NodePools)
	}
	if obs.ExternalID != "projects/proj/locations/us-central1/clusters/prod" || cl.Status.Endpoint != "https://203.0.113.10" ||
		!strings.HasPrefix(cl.Status.Version, "1.37.") {
		t.Errorf("observation %+v, status %+v", obs, cl.Status)
	}
	const sa = "crucible-prod-nodes@proj.iam.gserviceaccount.com"
	if cl.Status.GCP == nil || cl.Status.GCP.NodeServiceAccount != sa || cl.Status.GCP.WorkloadPool != "proj.svc.id.goog" {
		t.Errorf("GCP status %+v", cl.Status.GCP)
	}
	if got := f.crm.rolesOf("serviceAccount:" + sa); !slices.Equal(got, nodeRoles) {
		t.Errorf("node service account roles %v", got)
	}

	// Adopted by a fresh operator.
	if obs, err := f.provider().Clusters().Observe(ctx, cluster()); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Someone makes the nodes Editor; crucible takes it away, and loses a
	// race with another policy write on the way.
	f.crm.grant("roles/editor", "serviceAccount:"+sa, nil)
	f.crm.races = 1
	ensureReady(t, clusters, cl)
	if got := f.crm.rolesOf("serviceAccount:" + sa); !slices.Equal(got, nodeRoles) {
		t.Errorf("node service account roles %v", got)
	}

	// Upgrade, and make the endpoint private.
	cl.Spec.Version = v138
	cl.Spec.EndpointAccess = v1alpha1.EndpointPrivate
	ensureReady(t, clusters, cl)
	if !strings.HasPrefix(gke.CurrentMasterVersion, "1.38.") || publicEndpoint(gke) {
		t.Errorf("version %s, public endpoint %v", gke.CurrentMasterVersion, publicEndpoint(gke))
	}

	// GKE can't go back.
	cl.Spec.Version = v137
	if _, err := provider.Ensure(ctx, clusters, cl); err == nil || !strings.Contains(err.Error(), "downgraded") {
		t.Errorf("downgrade: %v", err)
	}
	cl.Spec.Version = v138

	deleteAll(t, clusters, cl)
	if len(f.gke.clusters) != 0 || len(f.iam.accounts) != 0 || len(f.crm.rolesOf("serviceAccount:"+sa)) != 0 {
		t.Errorf("left %d clusters, %d service accounts, roles %v",
			len(f.gke.clusters), len(f.iam.accounts), f.crm.rolesOf("serviceAccount:"+sa))
	}
}

// TestClusterNodeAutoprovisioning: a Cluster created with node
// auto-provisioning has it from the start, running as its node service
// account; changing the limits, or turning it off, is done in place.
func TestClusterNodeAutoprovisioning(t *testing.T) {
	f := newFakeGCP()
	readyNetwork(t, f)
	cl := cluster()
	cl.Spec.GCP = &v1alpha1.GCPCluster{NodeAutoprovisioning: &v1alpha1.GCPNodeAutoprovisioning{MaxCPU: 64, MaxMemoryGB: 256}}
	clusters := f.provider().Clusters()
	ensureReady(t, clusters, cl)

	const sa = "crucible-prod-nodes@proj.iam.gserviceaccount.com"
	a := f.gke.created.Autoscaling
	if a == nil || !a.EnableNodeAutoprovisioning || len(a.ResourceLimits) != 2 ||
		a.ResourceLimits[0].ResourceType != resourceCPU || a.ResourceLimits[0].Maximum != 64 ||
		a.ResourceLimits[1].ResourceType != resourceMemory || a.ResourceLimits[1].Maximum != 256 {
		t.Fatalf("created with autoscaling %+v", a)
	}
	d := a.AutoprovisioningNodePoolDefaults
	if d == nil || d.ServiceAccount != sa || !slices.Equal(d.OauthScopes, []string{cloudPlatformScope}) ||
		!d.Management.AutoRepair || !d.Management.AutoUpgrade {
		t.Errorf("auto-provisioned pool defaults %+v", d)
	}
	// Ready means nothing more to do.
	calls := f.gke.calls
	ensureReady(t, clusters, cl)
	if f.gke.calls != calls {
		t.Errorf("a Ready cluster made %d GKE calls", f.gke.calls-calls)
	}

	gke := f.gke.clusters["projects/proj/locations/us-central1/clusters/prod"]
	cl.Spec.GCP.NodeAutoprovisioning.MaxCPU = 128
	ensureReady(t, clusters, cl)
	if gke.Autoscaling.ResourceLimits[0].Maximum != 128 {
		t.Errorf("cpu limit %d, want 128", gke.Autoscaling.ResourceLimits[0].Maximum)
	}

	// Someone points auto-provisioned pools at the default service
	// account; crucible puts its own back.
	gke.Autoscaling.AutoprovisioningNodePoolDefaults.ServiceAccount = "default"
	if obs, err := f.provider().Clusters().Observe(context.Background(), cl); err != nil || obs.UpToDate {
		t.Fatalf("observe: %+v, %v; want drift", obs, err)
	}
	ensureReady(t, clusters, cl)
	if got := gke.Autoscaling.AutoprovisioningNodePoolDefaults.ServiceAccount; got != sa {
		t.Errorf("service account %s", got)
	}

	cl.Spec.GCP = nil
	ensureReady(t, clusters, cl)
	if gke.Autoscaling.EnableNodeAutoprovisioning {
		t.Error("node auto-provisioning still on")
	}
}

func TestClusterRefusesWhatItDidNotMake(t *testing.T) {
	ctx := context.Background()
	t.Run("cluster", func(t *testing.T) {
		f := newFakeGCP()
		f.gke.clusters["projects/proj/locations/us-central1/clusters/prod"] = &container.Cluster{
			Name: testCluster, Status: statusRunning, ResourceLabels: map[string]string{"team": "data"},
		}
		_, err := f.provider().Clusters().Observe(ctx, cluster())
		if err == nil || !strings.Contains(err.Error(), "will not adopt") {
			t.Errorf("observe: %v", err)
		}
	})
	t.Run("network", func(t *testing.T) {
		f := newFakeGCP()
		f.compute.networks[testNetwork] = &compute.Network{Name: testNetwork}
		f.compute.subnets[testRegion+"/main"] = &compute.Subnetwork{Name: testNetwork, Network: testNetwork}
		_, err := provider.Ensure(ctx, f.provider().Clusters(), cluster())
		if err == nil || !strings.Contains(err.Error(), "will not adopt") {
			t.Errorf("ensure: %v", err)
		}
		if len(f.gke.clusters) != 0 {
			t.Error("a cluster was made in someone else's network")
		}
	})
	t.Run("name", func(t *testing.T) {
		f := newFakeGCP()
		cl := cluster()
		cl.Name = dottedName
		if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err == nil || !strings.Contains(err.Error(), "can't be used on GKE") {
			t.Errorf("ensure: %v", err)
		}
	})
}

func TestNodePoolLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	cl := readyCluster(t, f)
	np := nodePool()
	pools := f.provider().NodePools()
	obs := ensureReady(t, pools, np)

	if obs.ExternalID != "projects/proj/locations/us-central1/clusters/prod/nodePools/system" {
		t.Errorf("external ID %q", obs.ExternalID)
	}
	if np.Status.Nodes != 3 {
		t.Errorf("%d nodes, want one in each of three zones", np.Status.Nodes)
	}
	gke := f.gke.clusters["projects/proj/locations/us-central1/clusters/prod"]
	pool := gke.NodePools[0]
	if pool.Config.ServiceAccount != "crucible-prod-nodes@proj.iam.gserviceaccount.com" ||
		pool.Config.WorkloadMetadataConfig.Mode != "GKE_METADATA" || pool.Management.AutoUpgrade ||
		pool.Autoscaling.TotalMinNodeCount != 2 || pool.Autoscaling.TotalMaxNodeCount != 3 {
		t.Errorf("node pool %+v, config %+v", pool, pool.Config)
	}

	calls := f.gke.calls
	if obs := ensureReady(t, pools, np); f.gke.calls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.gke.calls-calls)
	}
	if obs, err := f.provider().NodePools().Observe(ctx, nodePool()); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Scaling inside the bounds isn't drift.
	for _, m := range f.compute.migs {
		m.TargetSize = 0
	}
	if obs, _ := pools.Observe(ctx, np); !obs.UpToDate {
		t.Errorf("autoscaling counted as drift: %s", obs.Message)
	}

	np.Spec.InstanceType = "n2-standard-4"
	np.Spec.Labels = map[string]string{"role": "infra"}
	np.Spec.MinSize, np.Spec.MaxSize = 3, 6
	ensureReady(t, pools, np)
	if pool.Config.MachineType != "n2-standard-4" || pool.Config.Labels["role"] != "infra" || pool.Autoscaling.TotalMaxNodeCount != 6 {
		t.Errorf("pool after changes: %+v, config %+v", pool, pool.Config)
	}

	// The node pool follows its control plane.
	cl.Spec.Version = v138
	ensureReady(t, f.provider().Clusters(), cl)
	if obs, _ := pools.Observe(ctx, np); obs.UpToDate {
		t.Fatal("a node pool behind its control plane went unnoticed")
	}
	ensureReady(t, pools, np)
	if pool.Version != gke.CurrentMasterVersion {
		t.Errorf("node pool runs %s, control plane %s", pool.Version, gke.CurrentMasterVersion)
	}

	deleteAll(t, pools, np)
	if len(gke.NodePools) != 0 || len(f.compute.migs) != 0 {
		t.Errorf("left %d node pools, %d instance groups", len(gke.NodePools), len(f.compute.migs))
	}
}

// TestNodePoolWaitsForCluster: a pool added while the cluster is busy
// waits for it rather than failing.
func TestNodePoolWaitsForCluster(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	cl := readyCluster(t, f)
	cl.Spec.Version = v138
	f.gke.hold = true
	if _, err := provider.Ensure(ctx, f.provider().Clusters(), cl); err != nil {
		t.Fatal(err)
	}
	gke := f.gke.clusters["projects/proj/locations/us-central1/clusters/prod"]
	np := nodePool()
	for range 3 {
		if obs, err := provider.Ensure(ctx, f.provider().NodePools(), np); err != nil || obs.Ready {
			t.Fatalf("ensure while the cluster upgrades: %+v, %v", obs, err)
		}
	}
	if gke.Status != statusReconciling || len(gke.NodePools) != 0 {
		t.Fatalf("cluster %s with %d node pools, want it upgrading with none", gke.Status, len(gke.NodePools))
	}
	f.gke.hold = false
	ensureReady(t, f.provider().NodePools(), np)
}

func TestNodePoolWithoutCluster(t *testing.T) {
	f := newFakeGCP()
	_, err := provider.Ensure(context.Background(), f.provider().NodePools(), nodePool())
	if err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("ensure: %v", err)
	}
}

const externalDNS = "principal://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/proj.svc.id.goog/subject/ns/kube-system/sa/external-dns"

func TestIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	readyCluster(t, f)

	// Bindings crucible doesn't own: someone else in the same role, and a
	// conditional grant to the same principal.
	f.crm.grant(roleDNSAdmin, "user:alice@example.com", nil)
	cond := &crm.Expr{Title: "zone", Expression: `resource.name.startsWith("projects/proj/managedZones/a")`}
	f.crm.grant("roles/dns.reader", externalDNS, cond)

	id := identity()
	c := f.provider().Identities()
	obs := ensureReady(t, c, id)
	if id.Status.Principal != externalDNS || obs.ExternalID != externalDNS {
		t.Errorf("principal %q, external ID %q", id.Status.Principal, obs.ExternalID)
	}
	if got := f.crm.rolesOf(externalDNS); !slices.Equal(got, []string{roleDNSAdmin}) {
		t.Errorf("roles %v", got)
	}

	if obs, err := f.provider().Identities().Observe(ctx, identity()); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// A role granted by hand is taken away again.
	f.crm.grant("roles/owner", externalDNS, nil)
	if obs, _ := c.Observe(ctx, id); obs.UpToDate {
		t.Fatal("a hand-granted role went unnoticed")
	}
	ensureReady(t, c, id)
	if got := f.crm.rolesOf(externalDNS); !slices.Equal(got, []string{roleDNSAdmin}) {
		t.Errorf("roles %v", got)
	}

	id.Spec.GCP.Roles = []string{roleDNSAdmin, "roles/monitoring.viewer"}
	ensureReady(t, c, id)
	if got := f.crm.rolesOf(externalDNS); len(got) != 2 {
		t.Errorf("roles %v", got)
	}

	deleteAll(t, c, id)
	if got := f.crm.rolesOf(externalDNS); len(got) != 0 {
		t.Errorf("roles left: %v", got)
	}
	var alice, conditional bool
	for _, b := range f.crm.policy.Bindings {
		alice = alice || slices.Contains(b.Members, "user:alice@example.com")
		conditional = conditional || (b.Condition != nil && slices.Contains(b.Members, externalDNS))
	}
	if !alice || !conditional {
		t.Errorf("someone else's bindings were removed: alice %v, conditional %v", alice, conditional)
	}
}

// TestIdentityGoogleServiceAccount: an Identity with a Google service
// account grants its roles to that account, lets only its ServiceAccount
// impersonate it, and asks for the annotation GKE reads. Turning it off
// gives the roles back to the principal and deletes the account.
func TestIdentityGoogleServiceAccount(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	readyCluster(t, f)
	c := f.provider().Identities()

	// It starts as a principal with roles of its own, then switches.
	id := identity()
	ensureReady(t, c, id)
	id.Spec.GCP.GoogleServiceAccount = true
	obs := ensureReady(t, c, id)

	const email = "crucible-id-external-dns@proj.iam.gserviceaccount.com"
	const gsaPath = "projects/proj/serviceAccounts/" + email
	const ksa = "serviceAccount:proj.svc.id.goog[kube-system/external-dns]"
	if id.Status.Principal != email || obs.ExternalID != email {
		t.Errorf("principal %q, external ID %q", id.Status.Principal, obs.ExternalID)
	}
	if got := id.Status.ServiceAccountAnnotations; len(got) != 1 || got[annotationGSA] != email {
		t.Errorf("annotations %v", got)
	}
	if got := f.crm.rolesOf("serviceAccount:" + email); !slices.Equal(got, []string{roleDNSAdmin}) {
		t.Errorf("Google service account roles %v", got)
	}
	if got := f.crm.rolesOf(externalDNS); len(got) != 0 {
		t.Errorf("principal kept roles %v", got)
	}
	if got := bindingMembers(f.iam.policies[gsaPath], workloadIdentityUser); !slices.Equal(got, []string{ksa}) {
		t.Errorf("impersonators %v", got)
	}

	// A fresh operator adopts it.
	again := identity()
	again.Spec.GCP.GoogleServiceAccount = true
	if obs, err := f.provider().Identities().Observe(ctx, again); err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Someone else is let in to impersonate it; crucible takes it away.
	f.iam.policies[gsaPath].Bindings[0].Members = append(f.iam.policies[gsaPath].Bindings[0].Members, "user:mallory@example.com")
	if obs, _ := c.Observe(ctx, id); obs.UpToDate {
		t.Fatal("a hand-granted impersonator went unnoticed")
	}
	ensureReady(t, c, id)
	if got := bindingMembers(f.iam.policies[gsaPath], workloadIdentityUser); !slices.Equal(got, []string{ksa}) {
		t.Errorf("impersonators %v", got)
	}

	// Back to the principal.
	id.Spec.GCP.GoogleServiceAccount = false
	ensureReady(t, c, id)
	if id.Status.Principal != externalDNS || len(id.Status.ServiceAccountAnnotations) != 0 {
		t.Errorf("principal %q, annotations %v", id.Status.Principal, id.Status.ServiceAccountAnnotations)
	}
	if got := f.crm.rolesOf(externalDNS); !slices.Equal(got, []string{roleDNSAdmin}) {
		t.Errorf("principal roles %v", got)
	}
	if _, ok := f.iam.accounts[gsaPath]; ok || len(f.crm.rolesOf("serviceAccount:"+email)) != 0 {
		t.Error("the Google service account, or its roles, are left")
	}

	// Deleting removes the account and its roles.
	id.Spec.GCP.GoogleServiceAccount = true
	ensureReady(t, c, id)
	deleteAll(t, c, id)
	if _, ok := f.iam.accounts[gsaPath]; ok || len(f.crm.rolesOf("serviceAccount:"+email)) != 0 || len(f.crm.rolesOf(externalDNS)) != 0 {
		t.Error("deleting left the account or roles behind")
	}
}

// TestIdentityIgnoresOthersServiceAccount: an account of the name crucible
// would use, but not crucible's, blocks only an Identity that wants one.
func TestIdentityIgnoresOthersServiceAccount(t *testing.T) {
	f := newFakeGCP()
	readyCluster(t, f)
	const email = "crucible-id-external-dns@proj.iam.gserviceaccount.com"
	path := "projects/proj/serviceAccounts/" + email
	f.iam.accounts[path] = &iam.ServiceAccount{Name: path, Email: email, Description: "someone else's"}

	ensureReady(t, f.provider().Identities(), identity())
	id := identity()
	id.Spec.GCP.GoogleServiceAccount = true
	if _, err := provider.Ensure(context.Background(), f.provider().Identities(), id); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("ensure: %v", err)
	}
	if _, ok := f.iam.accounts[path]; !ok {
		t.Error("someone else's account was deleted")
	}
}

func TestIdentityNeeds(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	if _, err := provider.Ensure(ctx, f.provider().Identities(), identity()); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("without a cluster: %v", err)
	}
	readyCluster(t, f)
	empty := identity()
	empty.Spec.GCP = nil
	if _, err := provider.Ensure(ctx, f.provider().Identities(), empty); err == nil || !strings.Contains(err.Error(), "spec.gcp.roles") {
		t.Errorf("without roles: %v", err)
	}
}

// TestSeedRun runs a whole seed against the fake project, from the GCP
// hub example, then checks that a fresh operator finds everything Ready.
func TestSeedRun(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile("../../../examples/hub-gcp/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeGCP()
	res, err := seed.Run(ctx, bundle, "hub", seed.Options{
		Provider: func(_ context.Context, pc *v1alpha1.ProviderConfig) (provider.Provider, error) {
			p := f.provider()
			p.project, p.region = pc.Spec.GCP.Project, pc.Spec.Region
			return p, nil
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

	op := f.provider()
	op.project = res.Plan.ProviderConfig.Spec.GCP.Project
	op.region = res.Plan.ProviderConfig.Spec.Region
	plan, _ := bundle.Plan("hub")
	check := func(kind, name string, obs provider.Observation, err error) {
		if err != nil || !obs.Ready {
			t.Errorf("%s %s after the seed: %+v, %v", kind, name, obs, err)
		}
	}
	obs, err := op.Networks().Observe(ctx, plan.Network)
	check("Network", plan.Network.Name, obs, err)
	obs, err = op.Clusters().Observe(ctx, plan.Cluster)
	check("Cluster", plan.Cluster.Name, obs, err)
	for _, np := range plan.NodePools {
		obs, err := op.NodePools().Observe(ctx, np)
		check("NodePool", np.Name, obs, err)
	}
	for _, id := range plan.Identities {
		obs, err := op.Identities().Observe(ctx, id)
		check("Identity", id.Name, obs, err)
	}
}
