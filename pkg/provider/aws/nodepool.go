package aws

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// nodePools manages a NodePool as an EKS managed node group in the
// cluster's private subnets, on Amazon Linux 2023, with its own node
// role.
//
// The node group's desired size is not part of the spec: within minSize
// and maxSize it belongs to whatever scales the pool, so it never counts
// as drift.
type nodePools struct{ p *Provider }

type nodePoolState struct {
	cluster *ekstypes.Cluster
	ng      *ekstypes.Nodegroup
	role    *roleState
}

func (c *nodePools) Observe(ctx context.Context, np *v1alpha1.NodePool) (provider.Observation, error) {
	r, _ := c.p.in(np)
	st, err := c.load(ctx, r, np)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.ng == nil && st.role == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	if st.ng == nil {
		obs.Message = "node group missing"
		return obs, nil
	}
	ng := st.ng
	obs.ExternalID = aws.ToString(ng.NodegroupArn)
	if ng.ScalingConfig != nil {
		np.Status.Nodes = aws.ToInt32(ng.ScalingConfig.DesiredSize)
	}
	if ng.Status != ekstypes.NodegroupStatusActive {
		obs.UpToDate = true // nothing can change until it's ACTIVE
		obs.Message = "node group is " + string(ng.Status)
		if ng.Health != nil && len(ng.Health.Issues) > 0 {
			obs.Message += ": " + aws.ToString(ng.Health.Issues[0].Message)
		}
		return obs, nil
	}
	drift := c.drift(np, st)
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

func (c *nodePools) drift(np *v1alpha1.NodePool, st *nodePoolState) []string {
	var d []string
	ng := st.ng
	if st.role == nil {
		d = append(d, "node role missing")
	} else if rd := st.role.diff(c.nodeRole(np)); len(rd) > 0 {
		d = append(d, "node role "+strings.Join(rd, ", "))
	}
	if len(ng.InstanceTypes) != 1 || ng.InstanceTypes[0] != np.Spec.InstanceType {
		d = append(d, fmt.Sprintf("instance types %v, want %s", ng.InstanceTypes, np.Spec.InstanceType))
	}
	if sc := ng.ScalingConfig; sc == nil || aws.ToInt32(sc.MinSize) != np.Spec.MinSize || aws.ToInt32(sc.MaxSize) != np.Spec.MaxSize {
		d = append(d, "scaling bounds")
	}
	if !maps.Equal(ng.Labels, np.Spec.Labels) && (len(ng.Labels) > 0 || len(np.Spec.Labels) > 0) {
		d = append(d, "labels")
	}
	if st.cluster != nil && aws.ToString(ng.Version) != aws.ToString(st.cluster.Version) {
		d = append(d, fmt.Sprintf("Kubernetes %s, control plane is %s", aws.ToString(ng.Version), aws.ToString(st.cluster.Version)))
	}
	return d
}

func (c *nodePools) Create(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

func (c *nodePools) Update(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

// ensure creates what's missing and makes one change at a time to an
// ACTIVE node group, as EKS requires.
func (c *nodePools) ensure(ctx context.Context, np *v1alpha1.NodePool) error {
	r, _ := c.p.in(np)
	roleARN, err := c.p.ensureRole(ctx, c.nodeRole(np), np)
	if err != nil {
		return err
	}
	st, err := c.load(ctx, r, np)
	if err != nil {
		return err
	}
	if st.cluster == nil {
		return fmt.Errorf("EKS cluster %s does not exist", np.Spec.ClusterRef.Name)
	}
	if st.ng == nil {
		return c.create(ctx, r, np, st.cluster, roleARN)
	}
	ng := st.ng
	if ng.Status != ekstypes.NodegroupStatusActive {
		return nil
	}
	cluster, name := aws.String(np.Spec.ClusterRef.Name), aws.String(np.Name)
	if len(ng.InstanceTypes) != 1 || ng.InstanceTypes[0] != np.Spec.InstanceType {
		return fmt.Errorf("an EKS node group's instance type can't change (it is %v, spec says %s): create a new NodePool and delete this one",
			ng.InstanceTypes, np.Spec.InstanceType)
	}
	if aws.ToString(ng.Version) != aws.ToString(st.cluster.Version) {
		// Nodes follow the control plane: after the Cluster is upgraded,
		// each of its node groups is too.
		if _, err := r.eks.UpdateNodegroupVersion(ctx, &eks.UpdateNodegroupVersionInput{
			ClusterName: cluster, NodegroupName: name, Version: st.cluster.Version,
		}); err != nil {
			return fmt.Errorf("upgrade node group %s: %w", np.Name, err)
		}
		return nil
	}
	in := &eks.UpdateNodegroupConfigInput{ClusterName: cluster, NodegroupName: name}
	if sc := ng.ScalingConfig; sc == nil || aws.ToInt32(sc.MinSize) != np.Spec.MinSize || aws.ToInt32(sc.MaxSize) != np.Spec.MaxSize {
		var current int32
		if sc != nil {
			current = aws.ToInt32(sc.DesiredSize)
		}
		in.ScalingConfig = scaling(np, current)
	}
	if !maps.Equal(ng.Labels, np.Spec.Labels) && (len(ng.Labels) > 0 || len(np.Spec.Labels) > 0) {
		in.Labels = &ekstypes.UpdateLabelsPayload{AddOrUpdateLabels: np.Spec.Labels}
		for k := range ng.Labels {
			if _, ok := np.Spec.Labels[k]; !ok {
				in.Labels.RemoveLabels = append(in.Labels.RemoveLabels, k)
			}
		}
		if len(in.Labels.AddOrUpdateLabels) == 0 {
			in.Labels.AddOrUpdateLabels = nil
		}
	}
	if in.ScalingConfig == nil && in.Labels == nil {
		return nil
	}
	if _, err := r.eks.UpdateNodegroupConfig(ctx, in); err != nil {
		return fmt.Errorf("update node group %s: %w", np.Name, err)
	}
	return nil
}

func (c *nodePools) create(ctx context.Context, r *regional, np *v1alpha1.NodePool, cluster *ekstypes.Cluster, roleARN string) error {
	if cluster.ResourcesVpcConfig == nil || len(cluster.ResourcesVpcConfig.SubnetIds) == 0 {
		return fmt.Errorf("EKS cluster %s has no subnets", aws.ToString(cluster.Name))
	}
	in := &eks.CreateNodegroupInput{
		ClusterName:   cluster.Name,
		NodegroupName: aws.String(np.Name),
		NodeRole:      aws.String(roleARN),
		// The control plane's subnets are the Network's private ones.
		Subnets:       cluster.ResourcesVpcConfig.SubnetIds,
		InstanceTypes: []string{np.Spec.InstanceType},
		AmiType:       amiType(np.Spec.InstanceType),
		CapacityType:  ekstypes.CapacityTypesOnDemand,
		ScalingConfig: scaling(np, 0),
		UpdateConfig:  &ekstypes.NodegroupUpdateConfig{MaxUnavailable: aws.Int32(1)},
		Labels:        np.Spec.Labels,
		Tags:          tags(np, np.Spec.ClusterRef.Name),
	}
	return retryRolePropagation(ctx, func() error {
		_, err := r.eks.CreateNodegroup(ctx, in)
		if isCode(err, "ResourceInUseException") {
			return nil
		}
		if err != nil {
			return fmt.Errorf("create node group %s: %w", np.Name, err)
		}
		return nil
	})
}

// Delete deletes the node group, then its role once the group is gone.
func (c *nodePools) Delete(ctx context.Context, np *v1alpha1.NodePool) error {
	r, _ := c.p.in(np)
	st, err := c.load(ctx, r, np)
	if err != nil {
		return err
	}
	if st.ng != nil {
		if st.ng.Status == ekstypes.NodegroupStatusDeleting {
			return nil
		}
		if _, err := r.eks.DeleteNodegroup(ctx, &eks.DeleteNodegroupInput{
			ClusterName: aws.String(np.Spec.ClusterRef.Name), NodegroupName: aws.String(np.Name),
		}); err != nil && !isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("delete node group %s: %w", np.Name, err)
		}
		return nil
	}
	return c.p.deleteRole(ctx, nodeGroupRoleName(np.Spec.ClusterRef.Name, np.Name), np, np.Spec.ClusterRef.Name)
}

func (c *nodePools) load(ctx context.Context, r *regional, np *v1alpha1.NodePool) (*nodePoolState, error) {
	st := &nodePoolState{}
	var err error
	if st.role, err = c.p.observeRole(ctx, nodeGroupRoleName(np.Spec.ClusterRef.Name, np.Name), np); err != nil {
		return nil, err
	}
	if st.cluster, err = clusterFor(ctx, r, np.Spec.ClusterRef.Name); err != nil || st.cluster == nil {
		return st, err
	}
	out, err := r.eks.DescribeNodegroup(ctx, &eks.DescribeNodegroupInput{
		ClusterName: aws.String(np.Spec.ClusterRef.Name), NodegroupName: aws.String(np.Name),
	})
	if isCode(err, "ResourceNotFoundException") {
		return st, nil
	}
	if err != nil {
		return nil, fmt.Errorf("describe node group %s: %w", np.Name, err)
	}
	if !owns(out.Nodegroup.Tags, np) {
		return nil, errNotOurs("EKS node group", np.Name, np)
	}
	st.ng = out.Nodegroup
	return st, nil
}

func (c *nodePools) nodeRole(np *v1alpha1.NodePool) roleSpec {
	return roleSpec{
		name:        nodeGroupRoleName(np.Spec.ClusterRef.Name, np.Name),
		description: fmt.Sprintf("Nodes of crucible NodePool %s in Cluster %s", np.Name, np.Spec.ClusterRef.Name),
		trust:       c.p.serviceTrust("ec2"),
		managed:     c.p.nodePolicies(),
		tags:        tags(np, np.Spec.ClusterRef.Name, tagRole, "node"),
	}
}

// scaling is the node group's scaling config. The desired size keeps
// what it is now, moved into the new bounds; a new pool starts at its
// minimum, and never below one node, since the pool must run
// crucible-operator.
func scaling(np *v1alpha1.NodePool, current int32) *ekstypes.NodegroupScalingConfig {
	desired := max(current, np.Spec.MinSize, 1)
	desired = min(desired, np.Spec.MaxSize)
	return &ekstypes.NodegroupScalingConfig{
		MinSize:     aws.Int32(np.Spec.MinSize),
		MaxSize:     aws.Int32(np.Spec.MaxSize),
		DesiredSize: aws.Int32(desired),
	}
}

// amiType picks Amazon Linux 2023 for the instance type's architecture.
// Graviton types have a "g" after the generation number: m7g, c7gn, r8gd,
// t4g. The GPU family's own "g" comes before it (g5 is x86, g5g is Arm).
func amiType(instanceType string) ekstypes.AMITypes {
	family, _, _ := strings.Cut(instanceType, ".")
	i := strings.IndexAny(family, "0123456789")
	if i >= 0 {
		attrs := strings.TrimLeft(family[i:], "0123456789")
		attrs, _, _ = strings.Cut(attrs, "-") // m7i-flex
		if strings.Contains(attrs, "g") {
			return ekstypes.AMITypesAl2023Arm64Standard
		}
	}
	return ekstypes.AMITypesAl2023X8664Standard
}
