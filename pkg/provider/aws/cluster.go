package aws

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// clusters manages a Cluster as an EKS control plane and the IAM role it
// runs as, plus Karpenter's AWS resources when spec.aws.karpenter is set.
//
// The control plane is created with no EKS add-ons
// (bootstrapSelfManagedAddons=false), and with access entries as its only
// authentication mode, so there is no aws-auth ConfigMap to manage.
type clusters struct{ p *Provider }

// clusterState is what exists for a Cluster.
type clusterState struct {
	eks       *ekstypes.Cluster
	role      *roleState
	karpenter *karpenterState
}

func (c *clusters) Observe(ctx context.Context, cl *v1alpha1.Cluster) (provider.Observation, error) {
	r, region := c.p.in(cl)
	st, err := c.load(ctx, r, cl, region)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.eks == nil && st.role == nil && !st.karpenter.any() {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	if st.eks == nil {
		obs.Message = "EKS cluster missing"
		return obs, nil
	}
	ekc := st.eks
	obs.ExternalID = aws.ToString(ekc.Arn)
	cl.Status.Endpoint = aws.ToString(ekc.Endpoint)
	cl.Status.Version = aws.ToString(ekc.Version)
	if pv := aws.ToString(ekc.PlatformVersion); pv != "" {
		cl.Status.Version += "-" + pv
	}
	if knc := ekc.KubernetesNetworkConfig; knc != nil {
		cl.Status.ServiceCIDR = aws.ToString(knc.ServiceIpv4Cidr)
	}
	cl.Status.AWS = &v1alpha1.AWSClusterStatus{}
	if ekc.ResourcesVpcConfig != nil {
		cl.Status.AWS.ClusterSecurityGroupID = aws.ToString(ekc.ResourcesVpcConfig.ClusterSecurityGroupId)
	}
	if k := karpenterOf(cl); k != nil {
		cl.Status.AWS.KarpenterNodeRole = karpenterNodeRoleName(cl.Name)
		if k.InterruptionQueueEnabled() {
			cl.Status.AWS.InterruptionQueue = interruptionQueueName(cl.Name)
		}
	}

	if ekc.Status != ekstypes.ClusterStatusActive {
		// Nothing can change until the cluster is ACTIVE again, so this
		// isn't drift for Update to fix.
		obs.UpToDate = true
		obs.Message = "EKS cluster is " + string(ekc.Status)
		if ekc.Status == ekstypes.ClusterStatusFailed && ekc.Health != nil && len(ekc.Health.Issues) > 0 {
			obs.Message += ": " + aws.ToString(ekc.Health.Issues[0].Message)
		}
		return obs, nil
	}
	drift := c.drift(cl, st)
	obs.UpToDate = len(drift) == 0
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
		return obs, nil
	}
	obs.Ready = true
	return obs, nil
}

// drift lists what differs from the spec on an ACTIVE cluster.
func (c *clusters) drift(cl *v1alpha1.Cluster, st *clusterState) []string {
	var d []string
	if st.role == nil {
		d = append(d, "control plane role missing")
	} else if rd := st.role.diff(c.controlPlaneRole(cl)); len(rd) > 0 {
		d = append(d, "control plane role "+strings.Join(rd, ", "))
	}
	if v := aws.ToString(st.eks.Version); v != cl.Spec.Version {
		d = append(d, fmt.Sprintf("version %s, want %s", v, cl.Spec.Version))
	}
	pub, priv := endpointAccess(cl.Spec.EndpointAccess)
	if vc := st.eks.ResourcesVpcConfig; vc == nil || vc.EndpointPublicAccess != pub || vc.EndpointPrivateAccess != priv {
		d = append(d, "endpoint access")
	}
	return append(d, st.karpenter.drift(c.p, cl)...)
}

func (c *clusters) Create(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

func (c *clusters) Update(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

// ensure creates what's missing and makes one change at a time to an
// ACTIVE cluster: EKS runs one update at a time, and refuses another
// while one is in progress.
func (c *clusters) ensure(ctx context.Context, cl *v1alpha1.Cluster) error {
	r, region := c.p.in(cl)
	roleARN, err := c.p.ensureRole(ctx, c.controlPlaneRole(cl), cl)
	if err != nil {
		return err
	}
	st, err := c.load(ctx, r, cl, region)
	if err != nil {
		return err
	}
	if st.eks == nil {
		return c.create(ctx, r, cl, roleARN)
	}
	if st.eks.Status != ekstypes.ClusterStatusActive {
		return nil
	}
	name := aws.String(cl.Name)
	if v := aws.ToString(st.eks.Version); v != cl.Spec.Version {
		// EKS upgrades one minor version at a time and never downgrades;
		// it says so if the spec asks for more.
		if _, err := r.eks.UpdateClusterVersion(ctx, &eks.UpdateClusterVersionInput{
			Name: name, Version: aws.String(cl.Spec.Version),
		}); err != nil {
			return fmt.Errorf("upgrade EKS cluster %s from %s to %s: %w", cl.Name, v, cl.Spec.Version, err)
		}
		return nil
	}
	pub, priv := endpointAccess(cl.Spec.EndpointAccess)
	if vc := st.eks.ResourcesVpcConfig; vc == nil || vc.EndpointPublicAccess != pub || vc.EndpointPrivateAccess != priv {
		if _, err := r.eks.UpdateClusterConfig(ctx, &eks.UpdateClusterConfigInput{
			Name: name,
			ResourcesVpcConfig: &ekstypes.VpcConfigRequest{
				EndpointPublicAccess: aws.Bool(pub), EndpointPrivateAccess: aws.Bool(priv),
			},
		}); err != nil {
			return fmt.Errorf("endpoint access of EKS cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	return c.ensureKarpenter(ctx, r, cl, region, st)
}

func (c *clusters) create(ctx context.Context, r *regional, cl *v1alpha1.Cluster, roleARN string) error {
	subnets, err := privateSubnets(ctx, r, cl.Spec.NetworkRef.Name)
	if err != nil {
		return err
	}
	ids := make([]string, len(subnets))
	for i, s := range subnets {
		ids[i] = aws.ToString(s.SubnetId)
	}
	pub, priv := endpointAccess(cl.Spec.EndpointAccess)
	in := &eks.CreateClusterInput{
		Name:    aws.String(cl.Name),
		Version: aws.String(cl.Spec.Version),
		RoleArn: aws.String(roleARN),
		ResourcesVpcConfig: &ekstypes.VpcConfigRequest{
			SubnetIds:             ids,
			EndpointPublicAccess:  aws.Bool(pub),
			EndpointPrivateAccess: aws.Bool(priv),
		},
		AccessConfig: &ekstypes.CreateAccessConfigRequest{
			AuthenticationMode: ekstypes.AuthenticationModeApi,
			// Whoever creates the cluster (the seed, or the bootstrap CLI)
			// needs to install crucible-operator on it.
			BootstrapClusterCreatorAdminPermissions: aws.Bool(true),
		},
		// No vpc-cni, kube-proxy or CoreDNS: they come from git.
		BootstrapSelfManagedAddons: aws.Bool(false),
		Tags:                       tags(cl, cl.Name),
	}
	return retryRolePropagation(ctx, func() error {
		_, err := r.eks.CreateCluster(ctx, in)
		if isCode(err, "ResourceInUseException") {
			// Created by a concurrent or earlier run; Observe checks its
			// tags next time.
			return nil
		}
		if err != nil {
			return fmt.Errorf("create EKS cluster %s: %w", cl.Name, err)
		}
		return nil
	})
}

// Delete deletes Karpenter's resources, then the control plane, then its
// role once the control plane is gone. Node groups must be deleted first
// (by their NodePools); EKS refuses to delete a cluster that has them.
func (c *clusters) Delete(ctx context.Context, cl *v1alpha1.Cluster) error {
	r, region := c.p.in(cl)
	st, err := c.load(ctx, r, cl, region)
	if err != nil {
		return err
	}
	if err := c.deleteKarpenter(ctx, r, cl, st); err != nil {
		return err
	}
	if st.eks != nil {
		if st.eks.Status == ekstypes.ClusterStatusDeleting {
			return nil
		}
		if _, err := r.eks.DeleteCluster(ctx, &eks.DeleteClusterInput{Name: aws.String(cl.Name)}); err != nil &&
			!isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("delete EKS cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	return c.p.deleteRole(ctx, controlPlaneRoleName(cl.Name), cl, cl.Name)
}

func (c *clusters) load(ctx context.Context, r *regional, cl *v1alpha1.Cluster, region string) (*clusterState, error) {
	st := &clusterState{}
	var err error
	if st.eks, err = describeCluster(ctx, r, cl.Name); err != nil {
		return nil, err
	}
	if st.eks != nil && !owns(st.eks.Tags, cl) {
		return nil, errNotOurs("EKS cluster", cl.Name, cl)
	}
	if st.role, err = c.p.observeRole(ctx, controlPlaneRoleName(cl.Name), cl); err != nil {
		return nil, err
	}
	if st.karpenter, err = c.loadKarpenter(ctx, r, cl, region, st.eks); err != nil {
		return nil, err
	}
	return st, nil
}

func (c *clusters) controlPlaneRole(cl *v1alpha1.Cluster) roleSpec {
	return roleSpec{
		name:        controlPlaneRoleName(cl.Name),
		description: "EKS control plane of crucible Cluster " + cl.Name,
		trust:       c.p.serviceTrust("eks", "sts:AssumeRole", "sts:TagSession"),
		managed:     []string{c.p.policyARN("AmazonEKSClusterPolicy")},
		tags:        tags(cl, cl.Name, tagRole, "control-plane"),
	}
}

// describeCluster returns the EKS cluster called name, or nil.
func describeCluster(ctx context.Context, r *regional, name string) (*ekstypes.Cluster, error) {
	out, err := r.eks.DescribeCluster(ctx, &eks.DescribeClusterInput{Name: aws.String(name)})
	if isCode(err, "ResourceNotFoundException") {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("describe EKS cluster %s: %w", name, err)
	}
	return out.Cluster, nil
}

// clusterFor returns the EKS cluster a NodePool or Identity belongs to,
// refusing one crucible didn't make for that Cluster.
func clusterFor(ctx context.Context, r *regional, name string) (*ekstypes.Cluster, error) {
	ekc, err := describeCluster(ctx, r, name)
	if err != nil || ekc == nil {
		return ekc, err
	}
	if ekc.Tags[v1alpha1.TagManagedBy] != managedBy || ekc.Tags[v1alpha1.TagResource] != "Cluster/"+name {
		return nil, fmt.Errorf("EKS cluster %s was not made by crucible for Cluster %s", name, name)
	}
	return ekc, nil
}

func endpointAccess(a v1alpha1.EndpointAccess) (public, private bool) {
	switch a {
	case v1alpha1.EndpointPrivate:
		return false, true
	case v1alpha1.EndpointPublicAndPrivate:
		return true, true
	default:
		return true, false
	}
}

// retryRolePropagation retries fn while AWS says an IAM role it was just
// given can't be assumed yet. IAM is eventually consistent, and a role
// made a moment ago often isn't usable for a few seconds.
func retryRolePropagation(ctx context.Context, fn func() error) error {
	const attempts = 8
	for i := 0; ; i++ {
		err := fn()
		if err == nil || i == attempts-1 || !isCode(err, "InvalidParameterException") ||
			!strings.Contains(strings.ToLower(err.Error()), "role") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(5 * time.Second):
		}
	}
}
