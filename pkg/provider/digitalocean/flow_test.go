package digitalocean

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/digitalocean/godo"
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
		Spec: v1alpha1.NetworkSpec{CIDR: testCIDR},
	}
}

func cluster() *v1alpha1.Cluster {
	return &v1alpha1.Cluster{
		Name: testCluster, Namespace: testNamespace,
		Spec: v1alpha1.ClusterSpec{
			Role: v1alpha1.RoleHub, Version: v137,
			NetworkRef: v1alpha1.LocalReference{Name: testNetwork},
		},
	}
}

func nodePool() *v1alpha1.NodePool {
	return &v1alpha1.NodePool{
		Name: testPool, Namespace: testNamespace,
		Spec: v1alpha1.NodePoolSpec{
			ClusterRef:   v1alpha1.LocalReference{Name: testCluster},
			InstanceType: "s-4vcpu-8gb", MinSize: 2, MaxSize: 4,
			Labels: map[string]string{"role": "system"},
		},
	}
}

// fresh is obj as a new operator would see it: spec only, no status.
func fresh[T v1alpha1.Managed](obj T) T {
	c := obj.DeepCopyObject().(T)
	*c.ManagedStatus() = v1alpha1.ManagedStatus{}
	return c
}

func TestNetworkLifecycle(t *testing.T) {
	f := newFakeDO()
	p := f.provider()
	n := network()
	obs := ensureReady(t, p.Networks(), n)
	if obs.ExternalID == "" || n.Status.ExternalID != obs.ExternalID {
		t.Fatalf("external ID %q, status %q", obs.ExternalID, n.Status.ExternalID)
	}
	vpc := f.vpcs[obs.ExternalID]
	if vpc.IPRange != testCIDR || vpc.RegionSlug != testRegion || !ownsDescription(vpc.Description, n) {
		t.Errorf("VPC %+v", vpc)
	}
	if len(f.nats) != 1 {
		t.Fatalf("%d NAT gateways, want 1", len(f.nats))
	}
	for _, g := range f.nats {
		if !servesVPC(g, vpc.ID) || !g.VPCs[0].DefaultGateway || g.Type != natType {
			t.Errorf("NAT gateway %+v isn't the VPC's default gateway", g)
		}
	}

	// Nothing to do on a second pass, and a new operator adopts it by its
	// description.
	calls := f.calls
	obs = ensureReady(t, p.Networks(), fresh(n))
	if f.calls != calls {
		t.Errorf("adopting made %d calls", f.calls-calls)
	}
	if obs.ExternalID != vpc.ID {
		t.Errorf("adopted %s, want %s", obs.ExternalID, vpc.ID)
	}

	// The range can't change.
	moved := n.DeepCopy()
	moved.Spec.CIDR = "10.101.0.0/16"
	if _, err := provider.Ensure(context.Background(), p.Networks(), moved); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("got %v, want a range error", err)
	}

	// The NAT gateway goes first, then the VPC.
	deleteAll(t, p.Networks(), n)
	if len(f.vpcs) != 0 || len(f.nats) != 0 {
		t.Errorf("left %d VPCs and %d NAT gateways", len(f.vpcs), len(f.nats))
	}
}

func TestNetworkRefusesWhatItDidNotMake(t *testing.T) {
	ctx := context.Background()
	f := newFakeDO()
	p := f.provider()

	// A VPC that only shares the Network's name isn't crucible's.
	theirs, _ := f.CreateVPC(ctx, &godo.VPCCreateRequest{Name: "theirs", RegionSlug: testRegion, IPRange: testCIDR})
	n := network()
	obs, err := p.Networks().Observe(ctx, n)
	if err != nil || obs.Exists {
		t.Fatalf("observed %+v, %v; want nothing", obs, err)
	}

	// One named by status.externalID must still say it is crucible's.
	n.Status.ExternalID = theirs.ID
	if _, err := p.Networks().Observe(ctx, n); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Fatalf("got %v, want a refusal", err)
	}

	// Two VPCs that both claim the Network are an error, not a guess.
	n.Status.ExternalID = ""
	ensureReady(t, p.Networks(), n)
	_, _ = f.CreateVPC(ctx, &godo.VPCCreateRequest{Name: "copy", RegionSlug: testRegion, Description: description(n), IPRange: testCIDR})
	if _, err := p.Networks().Observe(ctx, fresh(n)); err == nil || !strings.Contains(err.Error(), "both say") {
		t.Fatalf("got %v, want an ambiguity error", err)
	}
}

// ready brings up a Network and Cluster, the Cluster on its bootstrap
// pool.
func ready(t *testing.T, f *fakeDO) (*v1alpha1.Network, *v1alpha1.Cluster) {
	t.Helper()
	p := f.provider()
	n := network()
	ensureReady(t, p.Networks(), n)
	cl := cluster()
	ensureReady(t, p.Clusters(), cl)
	return n, cl
}

func TestClusterLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeDO()
	p := f.provider()
	n, cl := ready(t, f)

	req := f.created
	switch {
	case req.VersionSlug != newest137:
		t.Errorf("version %s, want the newest 1.37 release", req.VersionSlug)
	case req.VPCUUID != n.Status.ExternalID:
		t.Errorf("VPC %s, want %s", req.VPCUUID, n.Status.ExternalID)
	case req.HA == nil || !*req.HA || req.AutoUpgrade || !req.SurgeUpgrade || !req.IsolatedWorkers:
		t.Errorf("cluster options %+v", req)
	case !owns(req.Tags, cl) || !hasTag(req.Tags, clusterTag(testCluster)):
		t.Errorf("tags %v", req.Tags)
	case len(req.NodePools) != 1 || req.NodePools[0].Name != bootstrapPool || !hasTag(req.NodePools[0].Tags, tagBootstrap) ||
		len(req.NodePools[0].Taints) != 1 || req.NodePools[0].Taints[0].Key != "CriticalAddonsOnly":
		t.Errorf("bootstrap pool %+v", req.NodePools)
	}
	if cl.Status.Endpoint == "" || cl.Status.Version != patch137 || cl.Status.ExternalID == "" {
		t.Errorf("status %+v", cl.Status)
	}

	// A new operator adopts the cluster by its tags.
	calls := f.calls
	ensureReady(t, p.Clusters(), fresh(cl))
	if f.calls != calls {
		t.Errorf("adopting made %d calls", f.calls-calls)
	}

	// Automatic upgrades turned on behind crucible's back are turned off.
	f.clusterNamed(testCluster).AutoUpgrade = true
	ensureReady(t, p.Clusters(), cl)
	if f.clusterNamed(testCluster).AutoUpgrade {
		t.Error("automatic upgrades are still on")
	}

	// spec.version upgrades, and can't go back.
	cl.Spec.Version = v138
	ensureReady(t, p.Clusters(), cl)
	if got := f.clusterNamed(testCluster).VersionSlug; got != slug138 {
		t.Errorf("upgraded to %s", got)
	}
	cl.Spec.Version = v137
	if _, err := provider.Ensure(ctx, p.Clusters(), cl); err == nil || !strings.Contains(err.Error(), "can't be downgraded") {
		t.Errorf("got %v, want a downgrade error", err)
	}
	cl.Spec.Version = v138

	// DOKS has no private endpoint.
	priv := cl.DeepCopy()
	priv.Spec.EndpointAccess = v1alpha1.EndpointPrivate
	if _, err := provider.Ensure(ctx, p.Clusters(), priv); !errors.Is(err, provider.ErrUnsupported) {
		t.Errorf("got %v, want ErrUnsupported", err)
	}

	deleteAll(t, p.Clusters(), cl)
	if len(f.clusters) != 0 {
		t.Error("cluster left behind")
	}
	deleteAll(t, p.Networks(), n)
}

func TestClusterUpgradesAMinorAtATime(t *testing.T) {
	f := newFakeDO()
	f.versions = append(f.versions, "1.39.1-do.0")
	p := f.provider()
	_, cl := ready(t, f)
	cl.Spec.Version = "1.39"
	ensureReady(t, p.Clusters(), cl)
	if got := f.clusterNamed(testCluster).VersionSlug; got != "1.39.1-do.0" {
		t.Errorf("upgraded to %s, want 1.39.1-do.0 by way of 1.38", got)
	}
}

func TestClusterRanges(t *testing.T) {
	const pods, svcs = "172.16.0.0/16", "172.17.0.0/20"
	ctx := context.Background()
	f := newFakeDO()
	p := f.provider()
	n := network()
	ensureReady(t, p.Networks(), n)
	cl := cluster()
	cl.Spec.DigitalOcean = &v1alpha1.DigitalOceanCluster{PodCIDR: pods, ServiceCIDR: svcs}
	ensureReady(t, p.Clusters(), cl)
	if req := f.created; req.ClusterSubnet != pods || req.ServiceSubnet != svcs {
		t.Errorf("created with pods %q, Services %q", req.ClusterSubnet, req.ServiceSubnet)
	}
	if cl.Status.ServiceCIDR != svcs {
		t.Errorf("status serviceCIDR %q", cl.Status.ServiceCIDR)
	}

	// A new operator adopts it as it is.
	calls := f.calls
	ensureReady(t, p.Clusters(), fresh(cl))
	if f.calls != calls {
		t.Errorf("adopting made %d calls", f.calls-calls)
	}

	// DOKS can't change them: the change is reported, and nothing is sent.
	moved := cl.DeepCopy()
	moved.Spec.DigitalOcean.PodCIDR = "172.18.0.0/16"
	obs, err := p.Clusters().Observe(ctx, moved)
	if err != nil || obs.UpToDate || !strings.Contains(obs.Message, "pod range 172.16.0.0/16, want 172.18.0.0/16") {
		t.Errorf("observed %+v, %v; want the pod range as drift", obs, err)
	}
	calls = f.calls
	if _, err := provider.Ensure(ctx, p.Clusters(), moved); err == nil || !strings.Contains(err.Error(), "can't change a cluster's pod or Service range") {
		t.Errorf("got %v, want a range error", err)
	}
	if f.calls != calls {
		t.Errorf("a range change made %d calls", f.calls-calls)
	}

	// Unset, DOKS's own ranges are used, and aren't drift.
	f2 := newFakeDO()
	_, def := ready(t, f2)
	if req := f2.created; req.ClusterSubnet != "" || req.ServiceSubnet != "" {
		t.Errorf("sent ranges %q, %q; want DOKS's defaults", req.ClusterSubnet, req.ServiceSubnet)
	}
	if def.Status.ServiceCIDR != "10.245.0.0/16" {
		t.Errorf("status serviceCIDR %q, want DOKS's", def.Status.ServiceCIDR)
	}
}

func TestClusterRefusesBadRanges(t *testing.T) {
	for _, tc := range []struct {
		name       string
		pods, svcs string
		want       string
	}{
		{"pods in the VPC", "10.100.128.0/17", "", "pod range 10.100.128.0/17 overlaps Network main's 10.100.0.0/16"},
		{"Services in the VPC", "", "10.0.0.0/8", "Service range 10.0.0.0/8 overlaps Network main's"},
		{"pods over Services", "172.16.0.0/12", "172.17.0.0/16", "overlaps Service range"},
		{"not a range", "172.16.0.0", "", "podCIDR \"172.16.0.0\" is not an IPv4 range"},
		{"IPv6", "", "fd00::/108", "serviceCIDR \"fd00::/108\" is not an IPv4 range"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeDO()
			p := f.provider()
			ensureReady(t, p.Networks(), network())
			cl := cluster()
			cl.Spec.DigitalOcean = &v1alpha1.DigitalOceanCluster{PodCIDR: tc.pods, ServiceCIDR: tc.svcs}
			if _, err := provider.Ensure(context.Background(), p.Clusters(), cl); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if len(f.clusters) != 0 {
				t.Error("created a cluster")
			}
		})
	}
}

func TestProject(t *testing.T) {
	ctx := context.Background()
	f := newFakeDO()
	p := f.inProject(prodProject)
	n := network()
	ensureReady(t, p.Networks(), n)
	for _, g := range f.nats {
		if g.ProjectID != prodProjectID {
			t.Errorf("NAT gateway in project %q, want %s", g.ProjectID, prodProjectID)
		}
	}
	cl := cluster()
	ensureReady(t, p.Clusters(), cl)
	urn := clusterURN(cl.Status.ExternalID)
	if got := f.projectOf(urn); got != prodProjectID {
		t.Errorf("cluster in project %s, want %s", got, prodProjectID)
	}

	// Nothing to do on a second pass.
	assigns := f.assigns
	ensureReady(t, p.Clusters(), fresh(cl))
	if f.assigns != assigns {
		t.Errorf("a second pass assigned %d times", f.assigns-assigns)
	}

	// A cluster moved out of its project is moved back.
	f.place(urn, defaultProjectID)
	obs, err := p.Clusters().Observe(ctx, cl)
	if err != nil || obs.UpToDate || !strings.Contains(obs.Message, "not in project prod") {
		t.Errorf("observed %+v, %v; want the project as drift", obs, err)
	}
	ensureReady(t, p.Clusters(), cl)
	if got := f.projectOf(urn); got != prodProjectID {
		t.Errorf("cluster in project %s after Update, want %s", got, prodProjectID)
	}

	// A project can be named by its ID too.
	byID := f.inProject(prodProjectID)
	f.place(urn, defaultProjectID)
	ensureReady(t, byID.Clusters(), cl)
	if got := f.projectOf(urn); got != prodProjectID {
		t.Errorf("cluster in project %s, want %s", got, prodProjectID)
	}

	// Without a project, nothing is moved.
	f.place(urn, defaultProjectID)
	assigns = f.assigns
	ensureReady(t, f.provider().Clusters(), cl)
	if f.assigns != assigns || f.projectOf(urn) != defaultProjectID {
		t.Errorf("moved a cluster without a project: %d assigns, in %s", f.assigns-assigns, f.projectOf(urn))
	}
}

func TestProjectMustExist(t *testing.T) {
	const twin = "twin"
	ctx := context.Background()
	for _, tc := range []struct{ name, project, want string }{
		{"by name", "staging", `project "staging" does not exist`},
		{"by ID", "22222222-2222-4222-8222-222222222222", "does not exist"},
		{"two of a name", twin, `are all called "twin"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeDO()
			f.projects = append(f.projects, godo.Project{ID: "a-twin", Name: twin}, godo.Project{ID: "b-twin", Name: twin})
			p := f.inProject(tc.project)
			if _, err := provider.Ensure(ctx, p.Networks(), network()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("network: got %v, want %q", err, tc.want)
			}
			if len(f.vpcs) != 0 {
				t.Error("made a VPC")
			}
			// A Network made before the project was named, and a Cluster
			// in it, which isn't made either.
			ensureReady(t, f.provider().Networks(), network())
			if _, err := provider.Ensure(ctx, p.Clusters(), cluster()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("cluster: got %v, want %q", err, tc.want)
			}
			if len(f.clusters) != 0 {
				t.Error("made a cluster")
			}
		})
	}
}

func TestClusterNeedsItsNetwork(t *testing.T) {
	p := newFakeDO().provider()
	if _, err := provider.Ensure(context.Background(), p.Clusters(), cluster()); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("got %v, want a missing VPC error", err)
	}
	bad := cluster()
	bad.Name = dottedName
	if _, err := provider.Ensure(context.Background(), p.Clusters(), bad); err == nil || !strings.Contains(err.Error(), "can't be used on DOKS") {
		t.Fatalf("got %v, want a name error", err)
	}
}

func TestClusterRefusesWhatItDidNotMake(t *testing.T) {
	ctx := context.Background()
	f := newFakeDO()
	p := f.provider()
	n := network()
	ensureReady(t, p.Networks(), n)
	theirs, err := f.CreateCluster(ctx, &godo.KubernetesClusterCreateRequest{
		Name: testCluster, RegionSlug: testRegion, VersionSlug: "1.37.1-do.0", VPCUUID: n.Status.ExternalID,
		NodePools: []*godo.KubernetesNodePoolCreateRequest{{Name: "pool", Size: "s-2vcpu-4gb", Count: 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cl := cluster()
	if obs, err := p.Clusters().Observe(ctx, cl); err != nil || obs.Exists {
		t.Fatalf("observed %+v, %v; want nothing: the cluster isn't tagged", obs, err)
	}
	cl.Status.ExternalID = theirs.ID
	if _, err := p.Clusters().Observe(ctx, cl); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Fatalf("got %v, want a refusal", err)
	}
}

func TestNodePoolLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeDO()
	p := f.provider()
	_, cl := ready(t, f)

	np := nodePool()
	obs := ensureReady(t, p.NodePools(), np)
	pool := poolNamed(f.clusterNamed(testCluster).NodePools, testPool)
	switch {
	case pool == nil:
		t.Fatal("no pool")
	case obs.ExternalID != pool.ID:
		t.Errorf("external ID %s, want %s", obs.ExternalID, pool.ID)
	case !pool.AutoScale || pool.MinNodes != 2 || pool.MaxNodes != 4 || pool.Count != 2:
		t.Errorf("scaling %+v", pool)
	case pool.Labels["role"] != "system":
		t.Errorf("labels %v", pool.Labels)
	case !owns(pool.Tags, np) || !hasTag(pool.Tags, clusterTag(testCluster)):
		t.Errorf("tags %v", pool.Tags)
	}
	if np.Status.Nodes != 2 {
		t.Errorf("status.nodes %d", np.Status.Nodes)
	}

	// With a pool of crucible's running, the Cluster drops its bootstrap
	// pool.
	if !slices.Contains(f.poolNames(testCluster), bootstrapPool) {
		t.Fatal("bootstrap pool went before the Cluster was reconciled")
	}
	ensureReady(t, p.Clusters(), cl)
	if slices.Contains(f.poolNames(testCluster), bootstrapPool) {
		t.Error("the bootstrap pool is still there")
	}

	// The autoscaler's size isn't drift; the bounds and labels are.
	calls := f.calls
	poolNamed(f.clusterNamed(testCluster).NodePools, testPool).Count = 3
	ensureReady(t, p.NodePools(), fresh(np))
	if f.calls != calls {
		t.Errorf("a size the autoscaler chose caused %d calls", f.calls-calls)
	}
	np.Spec.MinSize, np.Spec.MaxSize = 3, 5
	np.Spec.Labels = nil
	ensureReady(t, p.NodePools(), np)
	pool = poolNamed(f.clusterNamed(testCluster).NodePools, testPool)
	if pool.MinNodes != 3 || pool.MaxNodes != 5 || len(pool.Labels) != 0 {
		t.Errorf("after update: %+v", pool)
	}

	np.Spec.InstanceType = "s-8vcpu-16gb"
	if _, err := provider.Ensure(ctx, p.NodePools(), np); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("got %v, want a size error", err)
	}
	np.Spec.InstanceType = "s-4vcpu-8gb"

	// DOKS keeps a cluster's last pool, and says so.
	if err := p.NodePools().Delete(ctx, np); err == nil || !strings.Contains(err.Error(), "needs a node pool") {
		t.Errorf("deleting the last pool: %v", err)
	}
	other := nodePool()
	other.Name = "other"
	ensureReady(t, p.NodePools(), other)
	deleteAll(t, p.NodePools(), np)
	if slices.Contains(f.poolNames(testCluster), testPool) {
		t.Error("pool left behind")
	}
}

func TestNodePoolChecks(t *testing.T) {
	ctx := context.Background()
	f := newFakeDO()
	p := f.provider()
	if _, err := provider.Ensure(ctx, p.NodePools(), nodePool()); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("got %v, want a missing cluster error", err)
	}
	ready(t, f)
	boot := nodePool()
	boot.Name = bootstrapPool
	if _, err := provider.Ensure(ctx, p.NodePools(), boot); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Errorf("got %v, want a reserved name error", err)
	}

	// A pool with the NodePool's name that crucible didn't make.
	kc := f.clusterNamed(testCluster)
	if _, err := f.CreateNodePool(ctx, kc.ID, &godo.KubernetesNodePoolCreateRequest{Name: testPool, Size: "s-2vcpu-4gb", Count: 1}); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Ensure(ctx, p.NodePools(), nodePool()); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("got %v, want a refusal", err)
	}
}

func TestNodePoolWaitsForCluster(t *testing.T) {
	f := newFakeDO()
	p := f.provider()
	_, cl := ready(t, f)
	ensureReady(t, p.NodePools(), nodePool())
	cl.Spec.Version = v138
	if _, err := provider.Ensure(context.Background(), p.Clusters(), cl); err != nil {
		t.Fatal(err)
	}
	// The upgrade is in progress: the pool is left alone, and not Ready.
	calls := f.calls
	obs, err := provider.Ensure(context.Background(), p.NodePools(), nodePool())
	if err != nil {
		t.Fatal(err)
	}
	if obs.Ready || f.calls != calls || !strings.Contains(obs.Message, "upgrading") {
		t.Errorf("during an upgrade: %+v, %d calls", obs, f.calls-calls)
	}
}

func TestIdentityUnsupported(t *testing.T) {
	ctx := context.Background()
	p := newFakeDO().provider()
	id := &v1alpha1.Identity{Name: "crucible-operator", Namespace: testNamespace}
	if _, err := provider.Ensure(ctx, p.Identities(), id); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("got %v, want ErrUnsupported", err)
	}
	// Nothing to delete, so a finalizer never holds it.
	deleteAll(t, p.Identities(), id)
}

// TestSeedRun runs a whole seed against the fake team from the
// DigitalOcean hub example, then checks that a fresh operator finds
// everything Ready, the bootstrap pool gone once it reconciles the
// Cluster.
func TestSeedRun(t *testing.T) {
	ctx := context.Background()
	data, err := os.ReadFile("../../../examples/hub-digitalocean/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	f := newFakeDO()
	withConfig := func(pc *v1alpha1.ProviderConfig) *Provider {
		p := f.provider()
		p.region = pc.Spec.Region
		return p
	}
	res, err := seed.Run(ctx, bundle, "hub", seed.Options{
		Provider: func(_ context.Context, pc *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return withConfig(pc), nil
		},
		ClusterToken: "hub-token",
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
	if s := res.Plan.Credentials; s == nil || string(s.Data["token"]) != "hub-token" {
		t.Errorf("credentials Secret %+v", s)
	}

	op := withConfig(res.Plan.ProviderConfig)
	plan := res.Plan
	check := func(kind, name string, obs provider.Observation, err error) {
		t.Helper()
		if err != nil || !obs.Ready {
			t.Errorf("%s %s after the seed: %+v, %v", kind, name, obs, err)
		}
	}
	obs, err := op.Networks().Observe(ctx, fresh(plan.Network))
	check("Network", plan.Network.Name, obs, err)
	obs = ensureReady(t, op.Clusters(), fresh(plan.Cluster))
	check("Cluster", plan.Cluster.Name, obs, nil)
	if slices.Contains(f.poolNames("hub"), bootstrapPool) {
		t.Error("the operator didn't remove the bootstrap pool")
	}
	for _, np := range plan.NodePools {
		obs, err := op.NodePools().Observe(ctx, fresh(np))
		check("NodePool", np.Name, obs, err)
	}
}
