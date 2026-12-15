package seed

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/fake"
)

const (
	hub      = "hub"
	prodUse1 = "prod-use1"
	// testSecret holds a cluster's API token, and testToken is the token.
	testSecret = "cloud-token"
	testToken  = "cluster-token"
)

func readExample(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func fakeOpts(cloud *fake.Cloud) Options {
	return Options{
		Provider: func(context.Context, *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return fake.New(cloud), nil
		},
		PollInterval: time.Millisecond,
		Timeout:      5 * time.Second,
		Log:          logr.Discard(),
	}
}

func TestParseExamples(t *testing.T) {
	for _, tc := range []struct{ path, cluster string }{
		{"../../examples/hub-aws/hub.yaml", hub},
		{"../../examples/hub-gcp/hub.yaml", hub},
		{"../../examples/hub-azure/hub.yaml", hub},
		{"../../examples/hub-digitalocean/hub.yaml", hub},
		{"../../examples/workload-aws/cluster.yaml", prodUse1},
		{"../../examples/workload-gcp/cluster.yaml", "prod-usc1"},
		{"../../examples/workload-azure/cluster.yaml", "prod-eus2"},
		{"../../examples/workload-digitalocean/cluster.yaml", "prod-nyc3"},
		{"../../examples/fake/hub.yaml", hub},
	} {
		b, err := Parse(readExample(t, tc.path))
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		p, err := b.Plan(tc.cluster)
		if err != nil {
			t.Fatalf("%s: %v", tc.path, err)
		}
		if p.Cluster.Namespace != DefaultNamespace {
			t.Errorf("%s: Cluster namespace %q, want %q", tc.path, p.Cluster.Namespace, DefaultNamespace)
		}
	}
}

func TestParseRejectsOtherKinds(t *testing.T) {
	_, err := Parse([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"))
	if err == nil {
		t.Fatal("want an error for a non-crucible kind")
	}
	_, err = Parse([]byte("apiVersion: crucible.hyperspike.io/v1alpha1\nkind: Clutser\nmetadata:\n  name: x\n"))
	if err == nil || !strings.Contains(err.Error(), "Clutser") {
		t.Fatalf("want an error naming the misspelt kind, got %v", err)
	}
}

func TestPlanErrors(t *testing.T) {
	base := string(readExample(t, "../../examples/fake/hub.yaml"))
	for _, tc := range []struct {
		name, manifests, want string
	}{
		{"no cluster", base, "no Cluster \"other\""},
		{"missing network", strings.Replace(base, "networkRef:\n    name: hub", "networkRef:\n    name: gone", 1), "Network \"gone\""},
		{"no node pool", base[:strings.Index(base, "---\napiVersion: crucible.hyperspike.io/v1alpha1\nkind: NodePool")], "no NodePool"},
		{"second account", strings.Replace(base, "kind: NodePool\nmetadata:\n  name: system\nspec:\n  providerConfigRef:\n    name: fake",
			"kind: NodePool\nmetadata:\n  name: system\nspec:\n  providerConfigRef:\n    name: elsewhere", 1), "one account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, err := Parse([]byte(tc.manifests))
			if err != nil {
				t.Fatal(err)
			}
			cluster := hub
			if tc.name == "no cluster" {
				cluster = "other"
			}
			_, err = b.Plan(cluster)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestRunIsIdempotent(t *testing.T) {
	cloud := fake.NewCloud()
	cloud.ReadyAfter = 2
	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), b, hub, fakeOpts(cloud))
	if err != nil {
		t.Fatal(err)
	}
	if got := cloud.Len(); got != 3 {
		t.Fatalf("cloud has %d resources, want 3 (network, cluster, node pool)", got)
	}
	if res.Plan.Cluster.Status.Endpoint == "" || res.Plan.Cluster.Status.ExternalID == "" {
		t.Errorf("cluster status not filled: %+v", res.Plan.Cluster.Status)
	}
	if len(res.Kubeconfig) == 0 {
		t.Error("no kubeconfig")
	}

	// A second run, as after a seed is launched twice, adopts everything.
	b2, _ := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if _, err := Run(context.Background(), b2, hub, fakeOpts(cloud)); err != nil {
		t.Fatal(err)
	}
	if got := cloud.Len(); got != 3 {
		t.Fatalf("second run left %d resources, want 3", got)
	}
}

func TestRunTimesOut(t *testing.T) {
	cloud := fake.NewCloud()
	cloud.ReadyAfter = 1 << 30
	b, _ := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	opts := fakeOpts(cloud)
	opts.Timeout = 20 * time.Millisecond
	_, err := Run(context.Background(), b, "hub", opts)
	if err == nil || !strings.Contains(err.Error(), "Network hub did not become Ready") {
		t.Fatalf("got %v", err)
	}
}

func TestPayloadRoundTrip(t *testing.T) {
	p := Payload{Cluster: prodUse1, Manifests: string(readExample(t, "../../examples/workload-aws/cluster.yaml"))}
	raw, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, b, err := UnmarshalPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Cluster != prodUse1 || len(b.Identities) != 3 {
		t.Fatalf("got %+v with %d identities", got, len(b.Identities))
	}
}

// TestRunClusterToken: a ProviderConfig that reads its token from a
// Secret needs the cluster's own token before anything is created, and
// one that doesn't refuses a token it would silently drop.
func TestRunClusterToken(t *testing.T) {
	ctx := context.Background()
	withSecret := func(t *testing.T) *Bundle {
		t.Helper()
		b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		b.ProviderConfigs[0].Spec.Credentials = v1alpha1.Credentials{
			Source:    v1alpha1.CredentialsSecret,
			SecretRef: &v1alpha1.SecretKeyReference{Namespace: DefaultNamespace, Name: testSecret, Key: "token"},
		}
		return b
	}

	cloud := fake.NewCloud()
	_, err := Run(ctx, withSecret(t), hub, fakeOpts(cloud))
	if err == nil || !strings.Contains(err.Error(), "needs the cluster's own API token") {
		t.Fatalf("got %v, want a missing token error", err)
	}
	if cloud.Len() != 0 {
		t.Fatalf("created %d resources without a cluster token", cloud.Len())
	}

	opts := fakeOpts(cloud)
	opts.ClusterToken = testToken
	res, err := Run(ctx, withSecret(t), hub, opts)
	if err != nil {
		t.Fatal(err)
	}
	s := res.Plan.Credentials
	if s == nil || s.Namespace != DefaultNamespace || s.Name != testSecret || string(s.Data["token"]) != testToken {
		t.Fatalf("credentials Secret %+v", s)
	}
	for _, obj := range res.Plan.Objects() {
		if obj.GetObjectKind().GroupVersionKind().Kind == "Secret" || obj == s {
			t.Fatal("the credentials Secret is one of the plan's objects, so it would be rendered for git")
		}
	}

	b, _ := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if _, err := Run(ctx, b, hub, opts); err == nil || !strings.Contains(err.Error(), "doesn't take its credentials from a Secret") {
		t.Fatalf("got %v, want a refused token", err)
	}
}
