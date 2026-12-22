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
	"k8s.io/client-go/tools/clientcmd"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

func TestPlanRanges(t *testing.T) {
	for cidr, want := range map[string]rangePlan{
		"10.20.0.0/16":  {nodes: "10.20.0.0/20", services: "10.20.16.0/20", pods: "10.20.128.0/17"},
		"10.0.0.0/8":    {nodes: "10.0.0.0/12", services: "10.16.0.0/12", pods: "10.128.0.0/9"},
		"172.16.0.0/20": {nodes: "172.16.0.0/24", services: "172.16.1.0/24", pods: "172.16.8.0/21"},
	} {
		got, err := planRanges(cidr)
		if err != nil {
			t.Fatalf("%s: %v", cidr, err)
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", cidr, got, want)
		}
	}
	for _, bad := range []string{"10.0.0.0/21", "10.0.0.1/16", "fd00::/48", "nonsense"} {
		if _, err := planRanges(bad); err == nil {
			t.Errorf("planRanges(%q) succeeded, want an error", bad)
		}
	}
}

func TestFitName(t *testing.T) {
	for _, keep := range []string{testNetwork, "prod-use1", "a1"} {
		if got := fitName(keep, 63); got != keep {
			t.Errorf("fitName(%q) = %q, want it kept", keep, got)
		}
	}
	for _, name := range []string{dottedName, "Prod", "1st", strings.Repeat("x", 80), "ends-", "a.b-c.d"} {
		got := fitName(name, 30)
		if len(got) > 30 || !gceName.MatchString(got) {
			t.Errorf("fitName(%q) = %q, not a valid name of at most 30", name, got)
		}
	}
	// Names that clean to the same thing stay apart.
	if fitName("a.b", 63) == fitName("a-b", 63) {
		t.Error("a.b and a-b collide")
	}
	long := strings.Repeat("x", 40)
	if nodeServiceAccountID(long+"a") == nodeServiceAccountID(long+"b") {
		t.Error("shortened service account IDs collide")
	}
	if id := nodeServiceAccountID("prod-use1"); id != "crucible-prod-use1-nodes" {
		t.Errorf("node service account %q", id)
	}
	if id := nodeServiceAccountID(strings.Repeat("c", 40)); len(id) < 6 || len(id) > 30 {
		t.Errorf("node service account %q is %d characters", id, len(id))
	}
}

func TestCheckGKEName(t *testing.T) {
	for _, ok := range []string{testCluster, "prod-use1", strings.Repeat("a", 40)} {
		if err := checkGKEName("Cluster", ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{dottedName, "1prod", "prod-", strings.Repeat("a", 41)} {
		if err := checkGKEName("Cluster", bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOwnership(t *testing.T) {
	np := &v1alpha1.NodePool{}
	np.Name = "system.v2"
	l := labels(np, testCluster)
	for k, v := range l {
		if !gceName.MatchString(strings.ReplaceAll(k, "_", "x")) || len(v) > 63 || strings.ContainsAny(v, "./ABC") {
			t.Errorf("label %s=%s isn't valid on GCP", k, v)
		}
	}
	if !ownsLabels(l, np) {
		t.Error("labels don't own their NodePool")
	}
	other := &v1alpha1.Cluster{}
	other.Name = "system.v2"
	if ownsLabels(l, other) {
		t.Error("a NodePool's labels own a Cluster of the same name")
	}

	n := &v1alpha1.Network{}
	n.Name = testNetwork
	d := description(n, "")
	if !ownsDescription(d, n) {
		t.Errorf("description %q doesn't own its Network", d)
	}
	if ownsDescription("Managed by crucible. "+v1alpha1.TagResource+"=Network/main", n) {
		t.Error("a description without managed-by owns the Network")
	}
	n2 := &v1alpha1.Network{}
	n2.Name = "mai"
	if ownsDescription(d, n2) {
		t.Error("a description owns a Network with a prefix of its name")
	}
}

func TestVersions(t *testing.T) {
	for v, want := range map[string]string{
		"1.37.2-gke.1100": v137, v137: v137, "1.4.0": "1.4",
	} {
		if got := minorOf(v); got != want {
			t.Errorf("minorOf(%s) = %s, want %s", v, got, want)
		}
	}
	if compareMinor("1.9", "1.10") >= 0 || compareMinor(v137, v137) != 0 || compareMinor("1.38", v137) <= 0 {
		t.Error("compareMinor compares as strings")
	}
}

func TestInitialNodes(t *testing.T) {
	pool := func(minSize, maxSize int32) *v1alpha1.NodePool {
		np := &v1alpha1.NodePool{}
		np.Spec.MinSize, np.Spec.MaxSize = minSize, maxSize
		return np
	}
	for _, tc := range []struct {
		min, max int32
		zones    int
		want     int64
	}{
		{2, 3, 3, 1}, {0, 3, 3, 1}, {4, 9, 3, 2}, {6, 6, 3, 2}, {2, 3, 1, 2}, {1, 1, 0, 1},
	} {
		got, err := initialNodes(pool(tc.min, tc.max), tc.zones)
		if err != nil || got != tc.want {
			t.Errorf("min %d max %d zones %d: got %d, %v; want %d", tc.min, tc.max, tc.zones, got, err, tc.want)
		}
	}
	if _, err := initialNodes(pool(1, 2), 3); err == nil {
		t.Error("maxSize below the zone count accepted")
	}
}

func TestInstanceGroup(t *testing.T) {
	z, n, ok := instanceGroup("https://www.googleapis.com/compute/v1/projects/p/zones/us-central1-a/instanceGroupManagers/gke-x-grp")
	if !ok || z != "us-central1-a" || n != "gke-x-grp" {
		t.Errorf("got %s %s %v", z, n, ok)
	}
	if _, _, ok := instanceGroup("https://example.com/nope"); ok {
		t.Error("parsed a URL with no instance group")
	}
}

func TestSetMemberRoles(t *testing.T) {
	const me, them = "principal://me", "user:them@example.com"
	const viewer, storageAdmin, loggingViewer = "roles/viewer", "roles/storage.admin", "roles/logging.viewer"
	cond := &crm.Expr{Title: "weekdays", Expression: "true"}
	pol := &crm.Policy{Version: 1, Bindings: []*crm.Binding{
		{Role: viewer, Members: []string{me, them}},
		{Role: "roles/editor", Members: []string{me}},
		{Role: "roles/owner", Members: []string{me}, Condition: cond},
		{Role: storageAdmin, Members: []string{them}},
	}}
	if !setMemberRoles(pol, me, []string{viewer, storageAdmin, loggingViewer}) {
		t.Fatal("no change reported")
	}
	if got := memberRoles(pol, me); !slices.Equal(got, []string{loggingViewer, storageAdmin, viewer}) {
		t.Errorf("roles %v", got)
	}
	for _, b := range pol.Bindings {
		if b.Role == "roles/editor" {
			t.Error("an empty binding was left in the policy")
		}
		if b.Condition != nil && !slices.Contains(b.Members, me) {
			t.Error("a conditional binding was changed")
		}
		if (b.Role == viewer || b.Role == storageAdmin) && !slices.Contains(b.Members, them) {
			t.Errorf("someone else's %s binding lost them", b.Role)
		}
	}
	if pol.Version != 3 {
		t.Errorf("a policy with conditions written at version %d", pol.Version)
	}
	if setMemberRoles(pol, me, []string{viewer, storageAdmin, loggingViewer}) {
		t.Error("a second identical change reported a change")
	}
}

func TestNewRefuses(t *testing.T) {
	ctx := context.Background()
	pc := &v1alpha1.ProviderConfig{Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderGCP, Region: testRegion}}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsEnvironment}); err == nil || !strings.Contains(err.Error(), "spec.gcp") {
		t.Errorf("without spec.gcp: %v", err)
	}
	pc.Spec.GCP = &v1alpha1.GCPConfig{Project: testProject}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: "{}"}); err == nil || !strings.Contains(err.Error(), "Secret") {
		t.Errorf("with a Secret: %v", err)
	}
}

func TestKubeconfig(t *testing.T) {
	f := newFakeGCP()
	cl := readyCluster(t, f)

	b, err := f.provider().Kubeconfig(context.Background(), cl)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Clusters[cfg.Contexts[cfg.CurrentContext].Cluster]
	if c.Server != "https://203.0.113.10" || string(c.CertificateAuthorityData) != "ca" {
		t.Errorf("cluster %+v", c)
	}
	if tok := cfg.AuthInfos[cfg.Contexts[cfg.CurrentContext].AuthInfo].Token; tok != "ya29.token" {
		t.Errorf("token %q", tok)
	}

	missing := cluster()
	missing.Name = "other"
	if _, err := f.provider().Kubeconfig(context.Background(), missing); err == nil {
		t.Error("a kubeconfig for a cluster that doesn't exist")
	}
}

// TestPrivateCluster: a Private cluster has no public IP endpoint, but its
// DNS endpoint takes traffic from outside its network, and that is what the
// seed's kubeconfig points at, with no CA: the DNS endpoint's certificate
// is publicly trusted.
func TestPrivateCluster(t *testing.T) {
	ctx := context.Background()
	f := newFakeGCP()
	readyNetwork(t, f)
	cl := cluster()
	cl.Spec.EndpointAccess = v1alpha1.EndpointPrivate
	clusters := f.provider().Clusters()
	ensureReady(t, clusters, cl)

	created := f.gke.created.ControlPlaneEndpointsConfig
	if created.IpEndpointsConfig.EnablePublicEndpoint || created.DnsEndpointConfig == nil || !created.DnsEndpointConfig.AllowExternalTraffic {
		t.Fatalf("created with endpoints %+v, DNS %+v", created.IpEndpointsConfig, created.DnsEndpointConfig)
	}
	const dns = "https://gke-prod-0a1b2c.us-central1.gke.goog"
	if cl.Status.GCP.DNSEndpoint != dns {
		t.Errorf("DNS endpoint %q", cl.Status.GCP.DNSEndpoint)
	}

	b, err := f.provider().Kubeconfig(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Clusters[cfg.Contexts[cfg.CurrentContext].Cluster]
	if c.Server != dns || len(c.CertificateAuthorityData) != 0 {
		t.Errorf("cluster %+v", c)
	}

	// Someone closes the DNS endpoint to outside traffic: the seed could no
	// longer reach the cluster, so crucible opens it again.
	gke := f.gke.clusters["projects/proj/locations/us-central1/clusters/prod"]
	gke.ControlPlaneEndpointsConfig.DnsEndpointConfig.AllowExternalTraffic = false
	if _, err := f.provider().Kubeconfig(ctx, cl); err == nil {
		t.Error("a kubeconfig for an endpoint the seed can't reach")
	}
	if obs, err := clusters.Observe(ctx, cl); err != nil || obs.UpToDate {
		t.Fatalf("observe: %+v, %v; want drift", obs, err)
	}
	ensureReady(t, clusters, cl)
	if !gke.ControlPlaneEndpointsConfig.DnsEndpointConfig.AllowExternalTraffic {
		t.Error("DNS endpoint still closed")
	}
}

// TestSeedPrivateCluster: a seed bootstraps a Private cluster, reaching it
// through its DNS endpoint.
func TestSeedPrivateCluster(t *testing.T) {
	data, err := os.ReadFile("../../../examples/hub-gcp/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The example's Cluster, made Private.
	data = []byte(strings.Replace(string(data), "  role: Hub\n", "  role: Hub\n  endpointAccess: Private\n", 1))
	bundle, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if plan, err := bundle.Plan("hub"); err != nil || plan.Cluster.Spec.EndpointAccess != v1alpha1.EndpointPrivate {
		t.Fatalf("plan: %v, endpoint access %s", err, plan.Cluster.Spec.EndpointAccess)
	}
	f := newFakeGCP()
	inst := &kubeconfigInstaller{}
	_, err = seed.Run(context.Background(), bundle, "hub", seed.Options{
		Provider: func(_ context.Context, pc *v1alpha1.ProviderConfig) (provider.Provider, error) {
			p := f.provider()
			p.project, p.region = pc.Spec.GCP.Project, pc.Spec.Region
			return p, nil
		},
		Installer:    inst,
		PollInterval: time.Millisecond,
		Timeout:      5 * time.Second,
		Log:          logr.Discard(),
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(inst.kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	if c := cfg.Clusters[cfg.Contexts[cfg.CurrentContext].Cluster]; !strings.HasSuffix(c.Server, ".gke.goog") {
		t.Errorf("the seed installed through %s, not the DNS endpoint", c.Server)
	}
}

// kubeconfigInstaller records the kubeconfig the seed installs with.
type kubeconfigInstaller struct{ kubeconfig []byte }

func (k *kubeconfigInstaller) Install(_ context.Context, kubeconfig []byte, _ *seed.Plan) error {
	k.kubeconfig = kubeconfig
	return nil
}
