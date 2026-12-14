package azure

import (
	"context"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"k8s.io/client-go/tools/clientcmd"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

func TestPlanSubnet(t *testing.T) {
	for cidr, want := range map[string]string{
		"10.20.0.0/16":   "10.20.0.0/17",
		"10.0.0.0/8":     "10.0.0.0/9",
		"192.168.4.0/24": "192.168.4.0/25",
	} {
		got, err := planSubnet(cidr)
		if err != nil {
			t.Fatalf("%s: %v", cidr, err)
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", cidr, got, want)
		}
	}
	for _, bad := range []string{"10.0.0.0/25", "10.0.0.1/16", "fd00::/48", "nonsense"} {
		if _, err := planSubnet(bad); err == nil {
			t.Errorf("planSubnet(%q) succeeded, want an error", bad)
		}
	}
}

func TestDNSServiceIP(t *testing.T) {
	if ip, err := dnsServiceIP("10.245.0.0/16"); err != nil || ip != "10.245.0.10" {
		t.Errorf("got %s, %v", ip, err)
	}
	for _, bad := range []string{"10.0.0.0/29", "fd00::/108", "x"} {
		if _, err := dnsServiceIP(bad); err == nil {
			t.Errorf("dnsServiceIP(%q) succeeded", bad)
		}
	}
}

func TestNames(t *testing.T) {
	for _, keep := range []string{testNetwork, "prod-use1", "a.b"} {
		if got := fitName(keep, 64, azName); got != keep {
			t.Errorf("fitName(%q) = %q, want it kept", keep, got)
		}
	}
	for _, name := range []string{"Prod", "ends-", strings.Repeat("x", 80), "-starts", "a"} {
		got := fitName(name, 64, azName)
		if len(got) > 64 || len(got) < 3 || !azName.MatchString(got) {
			t.Errorf("fitName(%q) = %q, not a valid name of 3 to 64", name, got)
		}
	}
	if got := fitName("hub-external.dns", 128, msiName); !msiName.MatchString(got) {
		t.Errorf("managed identity name %q has a dot", got)
	}
	long := strings.Repeat("x", 70)
	if vnetName(long+"a") == vnetName(long+"b") {
		t.Error("shortened names collide")
	}
	for kind, ok := range map[string][]string{"Cluster": {"prod", "prod-use1", strings.Repeat("a", 63)}, "NodePool": {"system", "sys2", "abcdefghijkl"}} {
		for _, n := range ok {
			if err := checkName(kind, n); err != nil {
				t.Errorf("%s %q: %v", kind, n, err)
			}
		}
	}
	for kind, bad := range map[string][]string{"Cluster": {dottedName, "prod-", strings.Repeat("a", 64)}, "NodePool": {"system-1", "1sys", "abcdefghijklm", "Sys"}} {
		for _, n := range bad {
			if err := checkName(kind, n); err == nil {
				t.Errorf("%s %q accepted", kind, n)
			}
		}
	}
	id := &v1alpha1.Identity{}
	id.Name = "karpenter"
	id.Spec.ClusterRef.Name = "hub"
	if n := identityName(id); n != "hub-karpenter" {
		t.Errorf("identity name %q", n)
	}
}

func TestNameUUID(t *testing.T) {
	a := nameUUID("scope", "role", "principal")
	if !guid.MatchString(a) || a[14] != '5' {
		t.Errorf("%s is not a version 5 UUID", a)
	}
	if a != nameUUID("SCOPE", "role", "principal") {
		t.Error("the UUID depends on case, but Azure IDs don't")
	}
	if a == nameUUID("scope", "role", "other") || nameUUID("ab", "c") == nameUUID("a", "bc") {
		t.Error("different parts give the same UUID")
	}
}

func TestOwnership(t *testing.T) {
	np := &v1alpha1.NodePool{}
	np.Name = testPool
	tg := tags(np, testCluster)
	if !owns(tg, np) {
		t.Error("tags don't own their NodePool")
	}
	cl := &v1alpha1.Cluster{}
	cl.Name = testPool
	if owns(tg, cl) {
		t.Error("a NodePool's tags own a Cluster of the same name")
	}
	// Azure may hand tag names back in another case.
	upper := map[string]*string{"Crucible-Managed-By": new(managedBy), "CRUCIBLE-RESOURCE": new("NodePool/system")}
	if !owns(upper, np) {
		t.Error("tag names compared by case")
	}
	for k := range tg {
		if strings.ContainsAny(k, `<>%&\?/`) {
			t.Errorf("tag name %q isn't valid on Azure", k)
		}
	}
}

func TestRoles(t *testing.T) {
	ctx := context.Background()
	p := newFakeAzure().provider()
	for role, want := range map[string]string{
		roleNameDNSZoneContributor:              roleDNSZoneContributor,
		strings.ToUpper(roleDNSZoneContributor): roleDNSZoneContributor,
		"/subscriptions/" + testSubscription + "/providers/Microsoft.Authorization/roleDefinitions/" + roleDNSZoneContributor: roleDNSZoneContributor,
	} {
		if got, err := p.resolveRole(ctx, role, groupID); err != nil || got != want {
			t.Errorf("%s: %s, %v", role, got, err)
		}
	}
	if _, err := p.resolveRole(ctx, "/not/a/role", groupID); err == nil {
		t.Error("a path that isn't a role definition was accepted")
	}
	for scope, in := range map[string]bool{
		"/subscriptions/" + testSubscription:                    true,
		groupID:                                                 true,
		strings.ToUpper(groupID):                                true,
		"/subscriptions/" + testSubscription + "0":              false,
		"/providers/Microsoft.Management/managementGroups/root": false,
	} {
		if p.inSubscription(scope) != in {
			t.Errorf("inSubscription(%s) = %v", scope, !in)
		}
	}
}

func TestVersions(t *testing.T) {
	for v, want := range map[string]string{"1.37.2": v137, v137: v137, "1.4.0": "1.4"} {
		if got := minorOf(v); got != want {
			t.Errorf("minorOf(%s) = %s, want %s", v, got, want)
		}
	}
	if compareMinor("1.9", "1.10") >= 0 || compareMinor(v137, v137) != 0 {
		t.Error("compareMinor compares as strings")
	}
}

func TestTokenObjectID(t *testing.T) {
	tok, _ := newFakeAzure().GetToken(context.Background(), aksScope())
	if oid, err := tokenObjectID(tok.Token); err != nil || oid != testCaller {
		t.Errorf("got %q, %v", oid, err)
	}
	for _, bad := range []string{"", "a.b", "a.!!!.c", "a.e30.c"} {
		if _, err := tokenObjectID(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestNewRefuses(t *testing.T) {
	ctx := context.Background()
	pc := &v1alpha1.ProviderConfig{Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderAzure, Region: testRegion}}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsEnvironment}); err == nil || !strings.Contains(err.Error(), "spec.azure") {
		t.Errorf("without spec.azure: %v", err)
	}
	pc.Spec.Azure = &v1alpha1.AzureConfig{SubscriptionID: testSubscription, TenantID: testTenant, ResourceGroup: testGroup}
	if _, err := New(ctx, pc, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: "secret"}); err == nil || !strings.Contains(err.Error(), "Secret") {
		t.Errorf("with a Secret: %v", err)
	}
}

func TestKubeconfig(t *testing.T) {
	ctx := context.Background()
	f := newFakeAzure()
	cl := readyCluster(t, f)
	p := f.provider()

	b, err := p.Kubeconfig(ctx, cl)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	cur := cfg.Contexts[cfg.CurrentContext]
	c := cfg.Clusters[cur.Cluster]
	if c.Server != "https://prod-abc123.hcp.eastus2.azmk8s.io:443" || string(c.CertificateAuthorityData) != "ca" {
		t.Errorf("cluster %+v", c)
	}
	if a := cfg.AuthInfos[cur.AuthInfo]; a.Token == "" || a.Exec != nil {
		t.Errorf("auth %+v: want the caller's token and no exec plugin", a)
	}
	clusterID := groupID + "/providers/Microsoft.ContainerService/managedClusters/prod"
	if got := f.rolesOf(testCaller); len(got) != 1 || got[0] != roleAKSClusterAdmin+" on "+clusterID {
		t.Errorf("caller's roles %v", got)
	}
	if f.probes < 2 {
		t.Error("Kubeconfig didn't wait for the role assignment to reach the API server")
	}

	// A second call (a second seed run) is harmless.
	if _, err := p.Kubeconfig(ctx, cl); err != nil {
		t.Error(err)
	}

	missing := cluster()
	missing.Name = "other"
	if _, err := p.Kubeconfig(ctx, missing); err == nil {
		t.Error("a kubeconfig for a cluster that doesn't exist")
	}
}

func aksScope() policy.TokenRequestOptions {
	return policy.TokenRequestOptions{Scopes: []string{aksServerScope}}
}
