package aws

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"hyperspike.io/crucible/api/v1alpha1"
)

func (f *fakeEKS) DescribeCluster(_ context.Context, in *eks.DescribeClusterInput, _ ...func(*eks.Options)) (*eks.DescribeClusterOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clusters[*in.Name]
	if !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	cp := *c
	return &eks.DescribeClusterOutput{Cluster: &cp}, nil
}

func entryKey(cluster, principal *string) string { return *cluster + " " + *principal }

func (f *fakeEKS) DescribeAccessEntry(_ context.Context, in *eks.DescribeAccessEntryInput, _ ...func(*eks.Options)) (*eks.DescribeAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.entries[entryKey(in.ClusterName, in.PrincipalArn)]; !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	return &eks.DescribeAccessEntryOutput{AccessEntry: &ekstypes.AccessEntry{PrincipalArn: in.PrincipalArn}}, nil
}

func (f *fakeEKS) CreateAccessEntry(_ context.Context, in *eks.CreateAccessEntryInput, _ ...func(*eks.Options)) (*eks.CreateAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := entryKey(in.ClusterName, in.PrincipalArn)
	if _, ok := f.entries[k]; ok {
		return nil, apiErr("ResourceInUseException")
	}
	if f.entries == nil {
		f.entries = map[string][]string{}
	}
	f.entries[k] = []string{}
	return &eks.CreateAccessEntryOutput{}, nil
}

func (f *fakeEKS) AssociateAccessPolicy(_ context.Context, in *eks.AssociateAccessPolicyInput, _ ...func(*eks.Options)) (*eks.AssociateAccessPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := entryKey(in.ClusterName, in.PrincipalArn)
	if _, ok := f.entries[k]; !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	f.entries[k] = append(f.entries[k], *in.PolicyArn)
	return &eks.AssociateAccessPolicyOutput{}, nil
}

func (f *fakeEKS) DeleteAccessEntry(_ context.Context, in *eks.DeleteAccessEntryInput, _ ...func(*eks.Options)) (*eks.DeleteAccessEntryOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := entryKey(in.ClusterName, in.PrincipalArn)
	if _, ok := f.entries[k]; !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	delete(f.entries, k)
	return &eks.DeleteAccessEntryOutput{}, nil
}

// TestSeedAccess: the seed, running as its Lambda function's role, removes
// its own access entry, and only that one, and can take it back.
func TestSeedAccess(t *testing.T) {
	ctx := context.Background()
	f := newFakeAWS()
	const (
		seedRole = "arn:aws:iam::111111111111:role/crucible/crucible-seed"
		karpNode = "arn:aws:iam::111111111111:role/crucible-prod-karpenter-node"
	)
	f.iam.roles["crucible-seed"] = &fakeRole{role: iamtypes.Role{RoleName: aws.String("crucible-seed"), Arn: aws.String(seedRole)}}
	cl := &v1alpha1.Cluster{Name: testCluster, Namespace: testNamespace}
	f.eks.clusters[testCluster] = &ekstypes.Cluster{Name: aws.String(testCluster), Tags: tags(cl, testCluster)}
	f.eks.entries = map[string][]string{
		// What EKS gives the cluster's creator, and Karpenter's nodes.
		"prod " + seedRole: {"arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"},
		"prod " + karpNode: {},
	}
	p := f.provider()
	p.caller = "arn:aws:sts::111111111111:assumed-role/crucible-seed/crucible-seed"

	if granted, err := p.GrantAccess(ctx, cl); err != nil || granted {
		t.Fatalf("the creator's entry is there: granted %v, %v", granted, err)
	}
	if err := p.RevokeAccess(ctx, cl); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.eks.entries["prod "+seedRole]; ok {
		t.Error("the seed's entry is still there")
	}
	if _, ok := f.eks.entries["prod "+karpNode]; !ok {
		t.Error("Karpenter's nodes lost their entry")
	}
	if err := p.RevokeAccess(ctx, cl); err != nil {
		t.Errorf("revoking twice: %v", err)
	}

	granted, err := p.GrantAccess(ctx, cl)
	if err != nil || !granted {
		t.Fatalf("granted %v, %v", granted, err)
	}
	if got := f.eks.entries["prod "+seedRole]; len(got) != 1 || !strings.HasSuffix(got[0], "/AmazonEKSClusterAdminPolicy") {
		t.Errorf("policies %v", got)
	}

	// A cluster crucible didn't make is left alone.
	f.eks.clusters["theirs"] = &ekstypes.Cluster{Name: aws.String("theirs")}
	f.eks.entries["theirs "+seedRole] = nil
	if err := p.RevokeAccess(ctx, &v1alpha1.Cluster{Name: "theirs", Namespace: testNamespace}); err == nil {
		t.Error("revoked access to a cluster crucible didn't make")
	}
}
