package aws

import (
	"context"
	"encoding/json"
	"path"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"

	"hyperspike.io/crucible/api/v1alpha1"
)

// allows evaluates a policy the way IAM does for one resource of a
// request, for the parts crucible's policies use: Allow statements,
// actions and resources with wildcards, and StringEquals conditions on
// the request's context keys. A key the request lacks fails its
// condition.
func allows(t *testing.T, doc, action, resource string, keys map[string]string) bool {
	t.Helper()
	var d struct {
		Statement []struct {
			Effect    string
			Action    any
			Resource  any
			Condition map[string]map[string]string
		}
	}
	if err := json.Unmarshal([]byte(doc), &d); err != nil {
		t.Fatal(err)
	}
	list := func(v any) []string {
		switch v := v.(type) {
		case string:
			return []string{v}
		case []any:
			out := make([]string, len(v))
			for i, s := range v {
				out[i] = s.(string)
			}
			return out
		}
		return nil
	}
	match := func(patterns []string, s string) bool {
		for _, p := range patterns {
			if ok, _ := path.Match(strings.ReplaceAll(p, "/", "\x00"), strings.ReplaceAll(s, "/", "\x00")); ok {
				return true
			}
		}
		return false
	}
statements:
	for _, st := range d.Statement {
		if st.Effect != allow || !match(list(st.Action), action) || !match(list(st.Resource), resource) {
			continue
		}
		for op, conds := range st.Condition {
			if op != stringEquals {
				t.Fatalf("allows doesn't know %s", op)
			}
			for k, v := range conds {
				if got, ok := keys[k]; !ok || got != v {
					continue statements
				}
			}
		}
		return true
	}
	return false
}

// TestCiliumENIPolicy: cilium-operator may change only the cluster's
// interfaces and instances, and create interfaces only tagged as the
// cluster's, in its VPC.
func TestCiliumENIPolicy(t *testing.T) {
	cluster, other := testCluster, "dev"
	const (
		actCreate     = "ec2:CreateNetworkInterface"
		actAttach     = "ec2:AttachNetworkInterface"
		actDelete     = "ec2:DeleteNetworkInterface"
		actAssign     = "ec2:AssignPrivateIpAddresses"
		keyVPC        = "ec2:Vpc"
		keyNodeGroup  = "aws:ResourceTag/eks:cluster-name"
		keyTag        = "aws:ResourceTag/" + v1alpha1.TagCluster
		keyRequestTag = "aws:RequestTag/" + v1alpha1.TagCluster
	)
	p := testProvider()
	if _, err := p.builtinPolicy(v1alpha1.AWSPolicyCiliumENI, cluster, testRegion, ""); err == nil {
		t.Error("rendered without the cluster's VPC")
	}
	doc, err := p.builtinPolicy(v1alpha1.AWSPolicyCiliumENI, cluster, testRegion, "vpc-1")
	if err != nil {
		t.Fatal(err)
	}
	const arn = "arn:aws:ec2:us-east-1:111111111111:"
	vpc := map[string]string{keyVPC: arn + "vpc/vpc-1"}
	otherVPC := map[string]string{keyVPC: arn + "vpc/vpc-2"}
	ours := map[string]string{keyTag: cluster, keyVPC: arn + "vpc/vpc-1"}
	theirs := map[string]string{keyTag: other, keyVPC: arn + "vpc/vpc-1"}
	eni, instance := arn+"network-interface/eni-1", arn+"instance/i-1"
	for _, c := range []struct {
		name, action, resource string
		keys                   map[string]string
		want                   bool
	}{
		{"describe", "ec2:DescribeNetworkInterfaces", "*", nil, true},
		{"create, tagged", actCreate, eni, map[string]string{keyRequestTag: cluster}, true},
		{"create, untagged", actCreate, eni, nil, false},
		{"create, another cluster's tag", actCreate, eni, map[string]string{keyRequestTag: other}, false},
		{"create in the VPC's subnet", actCreate, arn + "subnet/subnet-1", vpc, true},
		{"create in another VPC's subnet", actCreate, arn + "subnet/subnet-2", otherVPC, false},
		{"create with another VPC's group", actCreate, arn + "security-group/sg-2", otherVPC, false},
		{"tag on create", ec2CreateTags, eni, map[string]string{"ec2:CreateAction": "CreateNetworkInterface", keyRequestTag: cluster}, true},
		{"tag afterwards", ec2CreateTags, eni, map[string]string{keyRequestTag: cluster}, false},
		{"tag an instance", ec2CreateTags, instance, nil, false},
		{"delete ours", actDelete, eni, ours, true},
		{"delete another cluster's", actDelete, eni, theirs, false},
		{"delete a primary interface", actDelete, eni, vpc, false},
		{"attach ours", actAttach, eni, ours, true},
		{"attach another cluster's", actAttach, eni, theirs, false},
		{"attach to a node group's instance", actAttach, instance, map[string]string{keyNodeGroup: cluster}, true},
		{"attach to Karpenter's instance", actAttach, instance, map[string]string{"aws:ResourceTag/kubernetes.io/cluster/prod": tagOwned}, true},
		{"attach to another cluster's instance", actAttach, instance, map[string]string{keyNodeGroup: other}, false},
		{"attach to an untagged instance", actAttach, instance, nil, false},
		{"modify ours", "ec2:ModifyNetworkInterfaceAttribute", eni, ours, true},
		{"assign on ours", actAssign, eni, ours, true},
		{"assign on a primary interface in the VPC", actAssign, eni, vpc, true},
		{"assign in another VPC", actAssign, eni, otherVPC, false},
		{"unassign in another VPC", "ec2:UnassignPrivateIpAddresses", eni, otherVPC, false},
		{"terminate", "ec2:TerminateInstances", instance, map[string]string{keyNodeGroup: cluster}, false},
	} {
		if got := allows(t, doc, c.action, c.resource, c.keys); got != c.want {
			t.Errorf("%s: allowed %v, want %v", c.name, got, c.want)
		}
	}
}

// TestCiliumENIIdentity: an Identity with the CiliumENI policy gets it
// scoped to its cluster's VPC, and waits for the cluster.
func TestCiliumENIIdentity(t *testing.T) {
	f := newFakeAWS()
	id := identity()
	id.Spec.AWS.BuiltinPolicies = []v1alpha1.AWSBuiltinPolicy{v1alpha1.AWSPolicyCiliumENI}
	c := f.provider().Identities()
	if err := c.Create(context.Background(), id); err == nil || !strings.Contains(err.Error(), "doesn't exist yet") {
		t.Fatalf("without a cluster: %v", err)
	}
	cl := &v1alpha1.Cluster{Name: testCluster, Namespace: testNamespace}
	f.eks.clusters[testCluster] = &ekstypes.Cluster{Name: aws.String(testCluster), Tags: tags(cl, testCluster),
		ResourcesVpcConfig: &ekstypes.VpcConfigResponse{VpcId: aws.String("vpc-1")}}
	ensureReady(t, c, id)
	doc := f.iam.roles["crucible-prod-id-karpenter"].inline[builtinPolicyPrefix+string(v1alpha1.AWSPolicyCiliumENI)]
	if !strings.Contains(doc, `"arn:aws:ec2:us-east-1:111111111111:vpc/vpc-1"`) {
		t.Errorf("policy isn't scoped to the VPC: %s", doc)
	}
}
