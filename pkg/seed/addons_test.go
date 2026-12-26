package seed_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

const apiHost = "CRUCIBLE_API_HOST"

// awsPlan is examples/workload-aws's plan, with the status a seed reads
// back from EKS.
func awsPlan(t *testing.T) *seed.Plan {
	t.Helper()
	data, err := os.ReadFile("../../examples/workload-aws/cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan("prod-use1")
	if err != nil {
		t.Fatal(err)
	}
	plan.Cluster.Status.Endpoint = "https://ABCDEF.gr7.us-east-1.eks.amazonaws.com"
	plan.Cluster.Status.ServiceCIDR = "172.20.0.0/16"
	plan.Cluster.Status.AWS = &v1alpha1.AWSClusterStatus{
		ClusterSecurityGroupID: "sg-0abc",
		KarpenterNodeRole:      "crucible-prod-use1-karpenter-node",
		InterruptionQueue:      "crucible-prod-use1-karpenter",
	}
	return plan
}

func TestAddonValues(t *testing.T) {
	v, err := seed.AddonValues(awsPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"CRUCIBLE_CLUSTER_NAME":                 "prod-use1",
		"CRUCIBLE_REGION":                       "us-east-1",
		"CRUCIBLE_ACCOUNT_ID":                   "222222222222",
		apiHost:                                 "ABCDEF.gr7.us-east-1.eks.amazonaws.com",
		"CRUCIBLE_API_PORT":                     "443",
		"CRUCIBLE_SERVICE_CIDR":                 "172.20.0.0/16",
		"CRUCIBLE_DNS_SERVICE_IP":               "172.20.0.10",
		"CRUCIBLE_KARPENTER_NODE_ROLE":          "crucible-prod-use1-karpenter-node",
		"CRUCIBLE_KARPENTER_INTERRUPTION_QUEUE": "crucible-prod-use1-karpenter",
		"CRUCIBLE_CLUSTER_SECURITY_GROUP":       "sg-0abc",
	} {
		if v[k] != want {
			t.Errorf("%s = %q, want %q", k, v[k], want)
		}
	}

	// A cluster without Karpenter has no Karpenter values, so an add-on
	// that needs them can't render with blanks.
	plan := awsPlan(t)
	plan.Cluster.Status.AWS.InterruptionQueue = ""
	v, _ = seed.AddonValues(plan)
	if _, ok := v["CRUCIBLE_KARPENTER_INTERRUPTION_QUEUE"]; ok {
		t.Error("an empty value is set")
	}
}

func TestAddonRender(t *testing.T) {
	a, err := seed.ParseAddon("x.yaml", []byte("host: ${CRUCIBLE_API_HOST}\nq: ${CRUCIBLE_NOPE}\nother: ${NOT_OURS}\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Render(map[string]string{apiHost: "h"})
	if err == nil || !strings.Contains(err.Error(), "CRUCIBLE_NOPE") {
		t.Fatalf("err = %v", err)
	}
	a.Data = []byte("host: ${CRUCIBLE_API_HOST}\nother: ${NOT_OURS}\n")
	out, err := a.Render(map[string]string{apiHost: "h"})
	if err != nil {
		t.Fatal(err)
	}
	// Placeholders that aren't crucible's, as in a shell script inside a
	// ConfigMap, are left alone.
	if string(out) != "host: h\nother: ${NOT_OURS}\n" {
		t.Errorf("rendered %q", out)
	}
}

func TestParseAddonCondition(t *testing.T) {
	a, err := seed.ParseAddon("k.yaml", []byte("# crucible.hyperspike.io/when: karpenter\nkind: X\n"))
	if err != nil || a.When != seed.WhenKarpenter {
		t.Fatalf("addon %+v, err %v", a, err)
	}
	if _, err := seed.ParseAddon("k.yaml", []byte("# crucible.hyperspike.io/when: tuesdays\n")); err == nil {
		t.Error("an unknown condition was accepted")
	}
}

func TestLoadAddons(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "aws"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"20-b.yaml": "b", "10-a.yaml": "a", "notes.txt": "x"} {
		if err := os.WriteFile(filepath.Join(dir, "aws", name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := seed.LoadAddons(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(got[v1alpha1.ProviderAWS]))
	for _, a := range got[v1alpha1.ProviderAWS] {
		names = append(names, a.Name)
	}
	if !slices.Equal(names, []string{"aws/10-a.yaml", "aws/20-b.yaml"}) {
		t.Errorf("loaded %v", names)
	}
	if got, err := seed.LoadAddons(filepath.Join(dir, "missing")); err != nil || got != nil {
		t.Errorf("a missing directory: %v, %v", got, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "linode"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.LoadAddons(dir); err == nil {
		t.Error("a directory for no provider was accepted")
	}
}

// TestShippedAddonPlaceholders: every placeholder in the AWS add-ons'
// sources is one the seed fills for an EKS cluster with Karpenter, so
// the rendered add-ons in the seed image can't fail on a typo.
func TestShippedAddonPlaceholders(t *testing.T) {
	values, err := seed.AddonValues(awsPlan(t))
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`\$\{(CRUCIBLE_[A-Z0-9_]+)\}`)
	files, _ := filepath.Glob("../../config/addons/aws/*.yaml")
	if len(files) == 0 {
		t.Fatal("no add-on sources")
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(data), -1) {
			if _, ok := values[m[1]]; !ok {
				t.Errorf("%s: the seed has no value for %s", f, m[1])
			}
		}
	}
}

// baremetalPlan is examples/site-baremetal's plan, with the status the
// BareMetal provider reads from kubeadm's ConfigMaps.
func baremetalPlan(t *testing.T) *seed.Plan {
	t.Helper()
	data, err := os.ReadFile("../../examples/site-baremetal/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan("hub")
	if err != nil {
		t.Fatal(err)
	}
	plan.Cluster.Status.Endpoint = "https://10.10.0.11:6443"
	plan.Cluster.Status.ServiceCIDR = "10.96.0.0/12"
	return plan
}

func TestBareMetalPlan(t *testing.T) {
	plan := baremetalPlan(t)
	if plan.Network != nil {
		t.Fatalf("a bare metal plan has Network %s", plan.Network.Name)
	}
	for _, o := range plan.Objects() {
		if _, ok := o.(*v1alpha1.Network); ok || o == nil {
			t.Fatalf("objects include %#v", o)
		}
	}
	v, err := seed.AddonValues(plan)
	if err != nil {
		t.Fatal(err)
	}
	// Cilium reaches the API server through each node's own proxy.
	for k, want := range map[string]string{
		apiHost: "127.0.0.1", "CRUCIBLE_API_PORT": "7443", "CRUCIBLE_DNS_SERVICE_IP": "10.96.0.10",
	} {
		if v[k] != want {
			t.Errorf("%s = %q, want %q", k, v[k], want)
		}
	}
}
