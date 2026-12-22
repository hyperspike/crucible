package aws

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// clusterAdminPolicy is the EKS access policy the cluster's creator is
// given, and the one the seed takes back when it needs it again.
const clusterAdminPolicy = "AmazonEKSClusterAdminPolicy"

var _ seed.ClusterAccess = (*Provider)(nil)

// GrantAccess implements seed.ClusterAccess. EKS gives whoever creates a
// cluster an admin access entry, so a seed that's creating the cluster
// already has one; one that removed it after an earlier run (to renew the
// agent's certificate, say) creates it again, with cluster admin.
func (p *Provider) GrantAccess(ctx context.Context, cl *v1alpha1.Cluster) (bool, error) {
	r, principal, err := p.accessOf(ctx, cl)
	if err != nil {
		return false, err
	}
	_, err = r.eks.DescribeAccessEntry(ctx, &eks.DescribeAccessEntryInput{
		ClusterName: aws.String(cl.Name), PrincipalArn: aws.String(principal),
	})
	switch {
	case err == nil:
		return false, nil
	case !isCode(err, "ResourceNotFoundException"):
		return false, fmt.Errorf("describe access entry of %s: %w", principal, err)
	}
	if _, err := r.eks.CreateAccessEntry(ctx, &eks.CreateAccessEntryInput{
		ClusterName:  aws.String(cl.Name),
		PrincipalArn: aws.String(principal),
		Type:         aws.String("STANDARD"),
		Tags:         tags(cl, cl.Name, tagRole, "seed"),
	}); err != nil && !isCode(err, "ResourceInUseException") {
		return false, fmt.Errorf("access entry for %s: %w", principal, err)
	}
	if _, err := r.eks.AssociateAccessPolicy(ctx, &eks.AssociateAccessPolicyInput{
		ClusterName:  aws.String(cl.Name),
		PrincipalArn: aws.String(principal),
		PolicyArn:    aws.String(fmt.Sprintf("arn:%s:eks::aws:cluster-access-policy/%s", p.partition, clusterAdminPolicy)),
		AccessScope:  &ekstypes.AccessScope{Type: ekstypes.AccessScopeTypeCluster},
	}); err != nil {
		return false, fmt.Errorf("cluster admin for %s: %w", principal, err)
	}
	return true, nil
}

// RevokeAccess implements seed.ClusterAccess: it deletes the access entry
// of the provider's own identity, the seed's role, on the cluster. Only
// that one: the cluster's nodes, Karpenter's nodes and anyone given
// access from git keep theirs.
func (p *Provider) RevokeAccess(ctx context.Context, cl *v1alpha1.Cluster) error {
	r, principal, err := p.accessOf(ctx, cl)
	if err != nil {
		return err
	}
	if _, err := r.eks.DeleteAccessEntry(ctx, &eks.DeleteAccessEntryInput{
		ClusterName: aws.String(cl.Name), PrincipalArn: aws.String(principal),
	}); err != nil && !isCode(err, "ResourceNotFoundException") {
		return fmt.Errorf("delete access entry of %s: %w", principal, err)
	}
	return nil
}

// accessOf checks that the cluster is crucible's and finds the principal
// an access entry for the provider's own identity names.
func (p *Provider) accessOf(ctx context.Context, cl *v1alpha1.Cluster) (*regional, string, error) {
	r, _ := p.in(cl)
	ekc, err := describeCluster(ctx, r, cl.Name)
	if err != nil {
		return nil, "", err
	}
	if ekc == nil {
		return nil, "", fmt.Errorf("EKS cluster %s does not exist", cl.Name)
	}
	if !owns(ekc.Tags, cl) {
		return nil, "", errNotOurs("EKS cluster", cl.Name, cl)
	}
	principal, err := p.principal(ctx)
	if err != nil {
		return nil, "", err
	}
	return r, principal, nil
}

// principal is the IAM ARN of the provider's own identity, as an access
// entry names it. A role's session (a Lambda function's, an instance's)
// is arn:aws:sts::<account>:assumed-role/<role>/<session>, which drops the
// role's path, so the role's ARN comes from IAM.
func (p *Provider) principal(ctx context.Context) (string, error) {
	if p.caller == "" {
		return "", fmt.Errorf("the provider doesn't know its own identity")
	}
	_, rest, ok := strings.Cut(p.caller, ":assumed-role/")
	if !ok {
		return p.caller, nil
	}
	role, _, _ := strings.Cut(rest, "/")
	out, err := p.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(role)})
	if err != nil {
		return "", fmt.Errorf("the seed's role %s: %w", role, err)
	}
	return aws.ToString(out.Role.Arn), nil
}
