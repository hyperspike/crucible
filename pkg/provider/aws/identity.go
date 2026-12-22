package aws

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Inline policy names crucible writes on an Identity's role.
const (
	// inlinePolicyName holds spec.aws.inlinePolicy.
	inlinePolicyName = managedBy
	// builtinPolicyPrefix starts the name of each built-in policy, such as
	// "crucible-Karpenter".
	builtinPolicyPrefix = "crucible-"
)

// identities manages an Identity as an IAM role that only EKS Pod
// Identity can assume, and a Pod Identity association binding it to the
// ServiceAccount. There's no OIDC provider and no ServiceAccount
// annotation: the EKS Pod Identity agent hands the pod its credentials.
type identities struct{ p *Provider }

type identityState struct {
	role  *roleState
	assoc *ekstypes.PodIdentityAssociation
}

func (c *identities) Observe(ctx context.Context, id *v1alpha1.Identity) (provider.Observation, error) {
	r, region := c.p.in(id)
	st, err := c.load(ctx, r, id)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.role == nil && st.assoc == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	want, err := c.role(ctx, r, id, region)
	if err != nil {
		return obs, err
	}
	var drift []string
	if st.role == nil {
		drift = append(drift, "IAM role missing")
	} else {
		id.Status.Principal = st.role.arn
		drift = append(drift, st.role.diff(want)...)
	}
	switch {
	case st.assoc == nil:
		drift = append(drift, "Pod Identity association missing")
	case st.role != nil && aws.ToString(st.assoc.RoleArn) != st.role.arn:
		drift = append(drift, "Pod Identity association names another role")
	}
	if st.assoc != nil {
		obs.ExternalID = aws.ToString(st.assoc.AssociationArn)
	}
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

func (c *identities) Create(ctx context.Context, id *v1alpha1.Identity) error {
	return c.ensure(ctx, id)
}

func (c *identities) Update(ctx context.Context, id *v1alpha1.Identity) error {
	return c.ensure(ctx, id)
}

func (c *identities) ensure(ctx context.Context, id *v1alpha1.Identity) error {
	r, region := c.p.in(id)
	want, err := c.role(ctx, r, id, region)
	if err != nil {
		return err
	}
	roleARN, err := c.p.ensureRole(ctx, want, id)
	if err != nil {
		return err
	}
	st, err := c.load(ctx, r, id)
	if err != nil {
		return err
	}
	cluster := aws.String(id.Spec.ClusterRef.Name)
	switch {
	case st.assoc == nil:
		_, err := r.eks.CreatePodIdentityAssociation(ctx, &eks.CreatePodIdentityAssociationInput{
			ClusterName:    cluster,
			Namespace:      aws.String(id.Spec.ServiceAccount.Namespace),
			ServiceAccount: aws.String(id.Spec.ServiceAccount.Name),
			RoleArn:        aws.String(roleARN),
			Tags:           tags(id, id.Spec.ClusterRef.Name),
		})
		if err != nil {
			return fmt.Errorf("create Pod Identity association: %w", err)
		}
	case aws.ToString(st.assoc.RoleArn) != roleARN:
		if _, err := r.eks.UpdatePodIdentityAssociation(ctx, &eks.UpdatePodIdentityAssociationInput{
			ClusterName:   cluster,
			AssociationId: st.assoc.AssociationId,
			RoleArn:       aws.String(roleARN),
		}); err != nil {
			return fmt.Errorf("update Pod Identity association: %w", err)
		}
	}
	return nil
}

func (c *identities) Delete(ctx context.Context, id *v1alpha1.Identity) error {
	r, _ := c.p.in(id)
	st, err := c.load(ctx, r, id)
	if err != nil {
		return err
	}
	if st.assoc != nil {
		if _, err := r.eks.DeletePodIdentityAssociation(ctx, &eks.DeletePodIdentityAssociationInput{
			ClusterName: aws.String(id.Spec.ClusterRef.Name), AssociationId: st.assoc.AssociationId,
		}); err != nil && !isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("delete Pod Identity association: %w", err)
		}
	}
	return c.p.deleteRole(ctx, identityRoleName(id.Spec.ClusterRef.Name, id.Name), id, id.Spec.ClusterRef.Name)
}

func (c *identities) load(ctx context.Context, r *regional, id *v1alpha1.Identity) (*identityState, error) {
	st := &identityState{}
	var err error
	if st.role, err = c.p.observeRole(ctx, identityRoleName(id.Spec.ClusterRef.Name, id.Name), id); err != nil {
		return nil, err
	}
	// EKS allows one association per ServiceAccount, so this finds it or
	// nothing.
	list, err := r.eks.ListPodIdentityAssociations(ctx, &eks.ListPodIdentityAssociationsInput{
		ClusterName:    aws.String(id.Spec.ClusterRef.Name),
		Namespace:      aws.String(id.Spec.ServiceAccount.Namespace),
		ServiceAccount: aws.String(id.Spec.ServiceAccount.Name),
	})
	if isCode(err, "ResourceNotFoundException") {
		return st, nil // no cluster, so no association
	}
	if err != nil {
		return nil, fmt.Errorf("list Pod Identity associations: %w", err)
	}
	for _, a := range list.Associations {
		out, err := r.eks.DescribePodIdentityAssociation(ctx, &eks.DescribePodIdentityAssociationInput{
			ClusterName: a.ClusterName, AssociationId: a.AssociationId,
		})
		if err != nil {
			return nil, fmt.Errorf("describe Pod Identity association %s: %w", aws.ToString(a.AssociationId), err)
		}
		if !owns(out.Association.Tags, id) {
			return nil, fmt.Errorf("ServiceAccount %s/%s already has a Pod Identity association (%s) that crucible did not make; crucible will not adopt it",
				id.Spec.ServiceAccount.Namespace, id.Spec.ServiceAccount.Name, aws.ToString(a.AssociationId))
		}
		st.assoc = out.Association
	}
	return st, nil
}

// role is the IAM role the Identity should have.
func (c *identities) role(ctx context.Context, r *regional, id *v1alpha1.Identity, region string) (roleSpec, error) {
	cluster := id.Spec.ClusterRef.Name
	spec := roleSpec{
		name: identityRoleName(cluster, id.Name),
		description: fmt.Sprintf("Pod Identity for %s/%s in crucible Cluster %s",
			id.Spec.ServiceAccount.Namespace, id.Spec.ServiceAccount.Name, cluster),
		trust:  c.p.podIdentityTrust(),
		inline: map[string]string{},
		tags:   tags(id, cluster),
	}
	if a := id.Spec.AWS; a != nil {
		spec.managed = a.PolicyARNs
		if a.InlinePolicy != "" {
			spec.inline[inlinePolicyName] = a.InlinePolicy
		}
		var vpcID string
		if slices.Contains(a.BuiltinPolicies, v1alpha1.AWSPolicyCiliumENI) {
			var err error
			if vpcID, err = clusterVPC(ctx, r, cluster); err != nil {
				return spec, err
			}
		}
		for _, b := range a.BuiltinPolicies {
			doc, err := c.p.builtinPolicy(b, cluster, region, vpcID)
			if err != nil {
				return spec, err
			}
			spec.inline[builtinPolicyPrefix+string(b)] = doc
		}
	}
	return spec, nil
}

// podIdentityTrust lets EKS Pod Identity assume a role, for clusters in
// this account only. Which ServiceAccount gets it is the association's
// business.
func (p *Provider) podIdentityTrust() string {
	return policy(statement{
		Effect:    allow,
		Principal: map[string]any{servicePrincipal: "pods.eks.amazonaws.com"},
		Action:    []string{"sts:AssumeRole", "sts:TagSession"},
		Condition: map[string]any{stringEquals: map[string]any{"aws:SourceAccount": p.account}},
	}).String()
}

// clusterVPC is the VPC of the EKS cluster called name, which must be
// crucible's.
func clusterVPC(ctx context.Context, r *regional, name string) (string, error) {
	ekc, err := clusterFor(ctx, r, name)
	if err != nil {
		return "", err
	}
	if ekc == nil || ekc.ResourcesVpcConfig == nil || aws.ToString(ekc.ResourcesVpcConfig.VpcId) == "" {
		return "", fmt.Errorf("EKS cluster %s doesn't exist yet, and the CiliumENI policy is scoped to its VPC", name)
	}
	return aws.ToString(ekc.ResourcesVpcConfig.VpcId), nil
}
