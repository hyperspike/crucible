package bootstrap

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/fake"
	"hyperspike.io/crucible/pkg/seed"
)

func fakeOptions(cloud *fake.Cloud) Options {
	return Options{
		PollInterval: time.Millisecond,
		Timeout:      5 * time.Second,
		Provider: func(context.Context, *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return fake.New(cloud), nil
		},
	}
}

func TestHub(t *testing.T) {
	manifests, err := os.ReadFile("../../examples/fake/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cloud := fake.NewCloud()
	res, err := Hub(context.Background(), manifests, "hub", fakeOptions(cloud))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Kubeconfig) == 0 || res.Cluster.Status.Endpoint == "" {
		t.Fatalf("result missing kubeconfig or endpoint: %+v", res.Cluster.Status)
	}

	// The rendered manifests are what goes in git: they parse back into
	// the same plan, and carry no status.
	if strings.Contains(string(res.Manifests), "status:") {
		t.Errorf("rendered manifests carry status:\n%s", res.Manifests)
	}
	b, err := seed.Parse(res.Manifests)
	if err != nil {
		t.Fatalf("rendered manifests don't parse: %v\n%s", err, res.Manifests)
	}
	if _, err := b.Plan("hub"); err != nil {
		t.Fatal(err)
	}

	// Running again (as after an interruption) adopts instead of creating.
	n := cloud.Len()
	if _, err := Hub(context.Background(), manifests, "hub", fakeOptions(cloud)); err != nil {
		t.Fatal(err)
	}
	if cloud.Len() != n {
		t.Fatalf("second run made %d resources, want %d", cloud.Len(), n)
	}
}

func TestHubRefusesWorkload(t *testing.T) {
	manifests, err := os.ReadFile("../../examples/workload-aws/cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, err = Hub(context.Background(), manifests, "prod-use1", fakeOptions(fake.NewCloud()))
	if err == nil || !strings.Contains(err.Error(), "role Workload") {
		t.Fatalf("got %v, want a role error", err)
	}
}

func TestBuiltInProviders(t *testing.T) {
	found := false
	for _, p := range provider.Registered() {
		if p == v1alpha1.ProviderFake {
			found = true
		}
	}
	if !found {
		t.Fatalf("importing bootstrap should register the built-in providers, got %v", provider.Registered())
	}
}
