package aws

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"k8s.io/client-go/tools/clientcmd"

	"hyperspike.io/crucible/api/v1alpha1"
)

const zoneA, zoneB, zoneC = "us-east-1a", "us-east-1b", "us-east-1c"

func TestPlanSubnets(t *testing.T) {
	plan, err := planSubnets("10.20.0.0/16", []string{zoneA, zoneB, zoneC})
	if err != nil {
		t.Fatal(err)
	}
	want := []subnetPlan{
		{tierPrivate, zoneA, "10.20.0.0/19"},
		{tierPrivate, zoneB, "10.20.32.0/19"},
		{tierPrivate, zoneC, "10.20.64.0/19"},
		{tierPublic, zoneA, "10.20.224.0/22"},
		{tierPublic, zoneB, "10.20.228.0/22"},
		{tierPublic, zoneC, "10.20.232.0/22"},
	}
	if len(plan) != len(want) {
		t.Fatalf("got %d subnets, want %d", len(plan), len(want))
	}
	for i := range want {
		if plan[i] != want[i] {
			t.Errorf("subnet %d: got %+v, want %+v", i, plan[i], want[i])
		}
	}

	for _, bad := range []string{"10.0.0.0/23", "10.0.0.1/16", "fd00::/48", "nonsense"} {
		if _, err := planSubnets(bad, []string{"a", "b"}); err == nil {
			t.Errorf("planSubnets(%q) succeeded, want an error", bad)
		}
	}
	if _, err := planSubnets("10.0.0.0/16", []string{"a", "b", "c", "d", "e", "f", "g", "h"}); err == nil {
		t.Error("eight zones accepted, want an error")
	}
}

func TestAMIType(t *testing.T) {
	arm := ekstypes.AMITypesAl2023Arm64Standard
	x86 := ekstypes.AMITypesAl2023X8664Standard
	for typ, want := range map[string]ekstypes.AMITypes{
		"m7g.large": arm, "c7gn.xlarge": arm, "r8gd.2xlarge": arm, "t4g.small": arm,
		"im4gn.large": arm, "is4gen.large": arm, "g5g.xlarge": arm,
		"m7i.large": x86, "m7i-flex.large": x86, "c6a.large": x86, "g5.xlarge": x86,
		"t3.medium": x86, "inf2.xlarge": x86,
	} {
		if got := amiType(typ); got != want {
			t.Errorf("amiType(%s) = %s, want %s", typ, got, want)
		}
	}
}

func TestRoleNamesFit(t *testing.T) {
	long := strings.Repeat("x", 80)
	for _, n := range []string{
		controlPlaneRoleName(long), karpenterNodeRoleName(long),
		nodeGroupRoleName(long, long), identityRoleName(long, "karpenter"),
	} {
		if len(n) > 64 {
			t.Errorf("%s is %d characters, IAM allows 64", n, len(n))
		}
	}
	if identityRoleName(long, "a") == identityRoleName(long, "b") {
		t.Error("truncated names collide")
	}
	if got := identityRoleName("prod", "karpenter"); got != "crucible-prod-id-karpenter" {
		t.Errorf("short name changed: %s", got)
	}
	if len(interruptionQueueName(long)) > 80 {
		t.Error("queue name over 80 characters")
	}
	for _, ir := range interruptionRules {
		if len(ir.name(long)) > 64 {
			t.Errorf("rule %s name over 64 characters", ir.suffix)
		}
	}
}

func TestSameJSON(t *testing.T) {
	a := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["sts:AssumeRole"],"Principal":{"Service":"ec2.amazonaws.com"}}]}`
	b := `{"Statement":{"Principal":{"Service":["ec2.amazonaws.com"]},"Action":"sts:AssumeRole","Effect":"Allow"},"Version":"2012-10-17"}`
	if !sameJSON(a, b) {
		t.Error("IAM's reformatting counted as a difference")
	}
	if sameJSON(a, strings.Replace(b, "ec2", "eks", 1)) {
		t.Error("a real difference was missed")
	}
}

func TestKarpenterPolicy(t *testing.T) {
	p := testProvider()
	doc := p.karpenterControllerPolicy("prod", "us-east-1")
	var parsed policyDoc
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatal(err)
	}
	// IAM limits a role's inline policies to 10,240 characters in all,
	// leaving room for spec.aws.inlinePolicy.
	if len(doc) > 8000 {
		t.Errorf("policy is %d characters", len(doc))
	}
	for _, want := range []string{
		`"arn:aws:iam::111111111111:role/crucible-prod-karpenter-node"`,
		`"arn:aws:sqs:us-east-1:111111111111:crucible-prod-karpenter"`,
		`"aws:ResourceTag/kubernetes.io/cluster/prod":"owned"`,
		`"arn:aws:eks:us-east-1:111111111111:cluster/prod"`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("policy lacks %s", want)
		}
	}
	sids := map[string]bool{}
	for _, s := range parsed.Statement {
		if sids[s.Sid] {
			t.Errorf("duplicate Sid %s", s.Sid)
		}
		sids[s.Sid] = true
	}
}

type fakePresign struct{}

func (f *fakePresign) PresignGetCallerIdentity(_ context.Context, _ *sts.GetCallerIdentityInput, opts ...func(*sts.PresignOptions)) (*v4.PresignedHTTPRequest, error) {
	o := &sts.PresignOptions{}
	for _, fn := range opts {
		fn(o)
	}
	return &v4.PresignedHTTPRequest{URL: "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&X-Amz-Signature=abc"}, nil
}

func TestEKSToken(t *testing.T) {
	tok, err := eksToken(context.Background(), &fakePresign{}, "prod")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, tokenPrefix) {
		t.Fatalf("token %q lacks %s", tok, tokenPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok, tokenPrefix))
	if err != nil {
		t.Fatal(err)
	}
	if u, err := url.Parse(string(raw)); err != nil || u.Query().Get("Action") != "GetCallerIdentity" {
		t.Errorf("token decodes to %q", raw)
	}

	kc, err := kubeconfig("prod", "https://example.eks.amazonaws.com", []byte("ca"), tok)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BearerToken != tok || cfg.Host != "https://example.eks.amazonaws.com" {
		t.Errorf("kubeconfig round trip: host %s", cfg.Host)
	}
}

func TestEndpointAccess(t *testing.T) {
	for a, want := range map[v1alpha1.EndpointAccess][2]bool{
		"":                                {true, false},
		v1alpha1.EndpointPublic:           {true, false},
		v1alpha1.EndpointPrivate:          {false, true},
		v1alpha1.EndpointPublicAndPrivate: {true, true},
	} {
		if pub, priv := endpointAccess(a); pub != want[0] || priv != want[1] {
			t.Errorf("%q: got %v %v", a, pub, priv)
		}
	}
}

func TestScaling(t *testing.T) {
	np := &v1alpha1.NodePool{Spec: v1alpha1.NodePoolSpec{MinSize: 2, MaxSize: 4}}
	for current, want := range map[int32]int32{0: 2, 3: 3, 9: 4} {
		if got := *scaling(np, current).DesiredSize; got != want {
			t.Errorf("desired from %d = %d, want %d", current, got, want)
		}
	}
	np.Spec.MinSize = 0
	if got := *scaling(np, 0).DesiredSize; got != 1 {
		t.Errorf("an empty pool starts at %d nodes, want 1", got)
	}
}
