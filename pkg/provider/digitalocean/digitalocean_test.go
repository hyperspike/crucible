package digitalocean

import (
	"context"
	"strings"
	"testing"

	"github.com/digitalocean/godo"
	"k8s.io/client-go/tools/clientcmd"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

func TestTags(t *testing.T) {
	cl := &v1alpha1.Cluster{Name: dottedName}
	got := tags(cl, cl.Name, tagBootstrap)
	want := []string{tagManagedBy, "crucible-resource:Cluster:prod_use1", "crucible-cluster:prod_use1", tagBootstrap}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("tags %v, want %v", got, want)
	}
	// DigitalOcean tags are letters, digits, "_", "-" and ":".
	for _, tag := range got {
		for _, r := range tag {
			ok := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-:", r)
			if !ok {
				t.Errorf("tag %q has %q, which DigitalOcean refuses", tag, r)
			}
		}
	}
	if !owns([]string{"CRUCIBLE-MANAGED-BY:crucible", "crucible-resource:cluster:prod_use1"}, cl) {
		t.Error("owns should ignore case")
	}
	other := &v1alpha1.Cluster{Name: "prod-use1"}
	if owns(got, other) {
		t.Error("a cluster owns another's resources")
	}
}

func TestDescription(t *testing.T) {
	n := &v1alpha1.Network{Name: "main"}
	d := description(n)
	if len(d) > 255 {
		t.Errorf("description is %d characters, more than a VPC takes", len(d))
	}
	if !ownsDescription(d, n) || !ownsDescription("notes "+d+" more notes", n) {
		t.Error("crucible doesn't recognise its own description")
	}
	if ownsDescription(description(&v1alpha1.Network{Name: "main2"}), n) || ownsDescription("", n) {
		t.Error("crucible recognises a description that isn't this Network's")
	}
}

func TestVersions(t *testing.T) {
	for slug, want := range map[string]string{newest137: patch137, patch137: patch137} {
		if got := versionOf(slug); got != want {
			t.Errorf("versionOf(%s) = %s, want %s", slug, got, want)
		}
	}
	if minorOf(patch137) != "1.37" || compareMinor("1.9", "1.10") >= 0 {
		t.Error("minor versions compare as strings")
	}
	vs := []*godo.KubernetesVersion{{Slug: "1.37.2-do.0"}, {Slug: "1.37.10-do.0"}, {Slug: "1.37.10-do.1"}, {Slug: slug138}}
	if got := newestSlug(vs, func(m string) bool { return m == "1.37" }); got != "1.37.10-do.1" {
		t.Errorf("newest 1.37 is %s", got)
	}
	if got := newestSlug(vs, func(m string) bool { return m == "1.36" }); got != "" {
		t.Errorf("newest 1.36 is %s, want none", got)
	}
}

func TestCheckName(t *testing.T) {
	for name, ok := range map[string]bool{"prod": true, "prod-use1": true, dottedName: false, "Prod": false, strings.Repeat("a", 64): false} {
		if err := checkName("Cluster", name); (err == nil) != ok {
			t.Errorf("checkName(%q) = %v", name, err)
		}
	}
	if err := checkName("NodePool", bootstrapPool); err == nil {
		t.Error("a NodePool may take the bootstrap pool's name")
	}
}

func TestNew(t *testing.T) {
	ctx := context.Background()
	pc := &v1alpha1.ProviderConfig{Name: "do", Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderDigitalOcean, Region: testRegion}}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsWorkloadIdentity}); err == nil || !strings.Contains(err.Error(), "no workload identity") {
		t.Errorf("WorkloadIdentity: %v", err)
	}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsSecret}); err == nil {
		t.Error("an empty token was accepted")
	}
	for _, k := range tokenEnv {
		t.Setenv(k, "")
	}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsEnvironment}); err == nil || !strings.Contains(err.Error(), "DIGITALOCEAN_ACCESS_TOKEN") {
		t.Errorf("no environment token: %v", err)
	}
	t.Setenv("DIGITALOCEAN_TOKEN", "from-env")
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsEnvironment}); err != nil {
		t.Errorf("environment token: %v", err)
	}
	p, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: "from-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if p.(*Provider).region != testRegion {
		t.Error("region not set")
	}
	pc.Spec.DigitalOcean = &v1alpha1.DigitalOceanConfig{Project: prodProject}
	p, err = New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: "from-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if got := p.(*Provider).project.name; got != prodProject {
		t.Errorf("project %q, want %s", got, prodProject)
	}
}

func TestKubeconfig(t *testing.T) {
	f := newFakeDO()
	_, cl := ready(t, f)
	raw, err := f.provider().Kubeconfig(context.Background(), cl)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	user := cfg.AuthInfos[cfg.Contexts[cfg.CurrentContext].AuthInfo]
	server := cfg.Clusters[cfg.Contexts[cfg.CurrentContext].Cluster]
	if user.Token != "doks-token-"+cl.Status.ExternalID || server.Server != cl.Status.Endpoint || string(server.CertificateAuthorityData) != "ca" {
		t.Errorf("kubeconfig %+v %+v", user, server)
	}
	if _, err := f.provider().Kubeconfig(context.Background(), &v1alpha1.Cluster{Name: "missing"}); err == nil {
		t.Error("kubeconfig for a cluster that doesn't exist")
	}
}
