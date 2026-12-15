package aws

import (
	"fmt"
	"maps"
	"slices"

	"hyperspike.io/crucible/api/v1alpha1"
)

const ec2CreateTags = "ec2:CreateTags"

// builtinPolicy renders one of the built-in policies for an Identity of
// cluster in region. It's written as an inline policy named
// "crucible-<policy>", and kept current like any other part of the role.
func (p *Provider) builtinPolicy(name v1alpha1.AWSBuiltinPolicy, cluster, region string) (string, error) {
	switch name {
	case v1alpha1.AWSPolicyKarpenter:
		return p.karpenterControllerPolicy(cluster, region), nil
	case v1alpha1.AWSPolicyCiliumENI:
		return p.ciliumENIPolicy(region), nil
	}
	return "", fmt.Errorf("unknown built-in policy %q", name)
}

// ciliumENIPolicy is cilium-operator's policy in ENI IPAM mode, following
// the privileges Cilium's ENI documentation lists. EC2's describe calls
// can't be scoped to resources; the rest are limited to the region's
// network interfaces, instances, subnets and security groups.
//
// It isn't scoped to the cluster's instances: Cilium creates the
// interfaces before it can tag them, and doesn't tag instances, so there
// is no condition that holds for exactly the cluster's resources.
func (p *Provider) ciliumENIPolicy(region string) string {
	ec2ARN := func(res string) string {
		return fmt.Sprintf("arn:%s:ec2:%s:%s:%s", p.partition, region, p.account, res)
	}
	return policy(
		statement{
			Sid:    "CiliumDescribe",
			Effect: allow,
			Action: []string{
				"ec2:DescribeInstances", "ec2:DescribeInstanceTypes", "ec2:DescribeNetworkInterfaces",
				"ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcs",
			},
			Resource: "*",
		},
		statement{
			Sid:    "CiliumManageInterfaces",
			Effect: allow,
			Action: []string{
				"ec2:CreateNetworkInterface", "ec2:AttachNetworkInterface", "ec2:DetachNetworkInterface",
				"ec2:DeleteNetworkInterface", "ec2:ModifyNetworkInterfaceAttribute",
				"ec2:AssignPrivateIpAddresses", "ec2:UnassignPrivateIpAddresses", ec2CreateTags,
			},
			Resource: []string{
				ec2ARN("network-interface/*"), ec2ARN("instance/*"), ec2ARN("subnet/*"), ec2ARN("security-group/*"),
			},
		},
	).String()
}

// karpenterControllerPolicy is Karpenter's controller policy, following
// the one Karpenter's getting-started CloudFormation template creates,
// scoped to one cluster: it may only launch, tag and terminate instances
// tagged as the cluster's, pass only the cluster's Karpenter node role,
// and read only the cluster's interruption queue.
func (p *Provider) karpenterControllerPolicy(cluster, region string) string {
	pa, acct := p.partition, p.account
	const clusterNameTag = "aws:RequestTag/eks:eks-cluster-name"
	launch := []string{"ec2:RunInstances", "ec2:CreateFleet"}
	ownedTag := "kubernetes.io/cluster/" + cluster
	ec2ARN := func(res string) string { return fmt.Sprintf("arn:%s:ec2:%s:*:%s", pa, region, res) }
	instanceProfiles := fmt.Sprintf("arn:%s:iam::%s:instance-profile/*", pa, acct)

	launched := []string{
		ec2ARN("fleet/*"), ec2ARN("instance/*"), ec2ARN("volume/*"),
		ec2ARN("network-interface/*"), ec2ARN("launch-template/*"), ec2ARN("spot-instances-request/*"),
	}
	requestTagsOwned := map[string]any{
		"aws:RequestTag/" + ownedTag: tagOwned,
		clusterNameTag:               cluster,
	}
	nodePoolRequested := map[string]any{"aws:RequestTag/karpenter.sh/nodepool": "*"}
	nodePoolTagged := map[string]any{"aws:ResourceTag/karpenter.sh/nodepool": "*"}
	resourceOwned := map[string]any{"aws:ResourceTag/" + ownedTag: tagOwned}
	profileOwned := map[string]any{
		"aws:ResourceTag/" + ownedTag:                   tagOwned,
		"aws:ResourceTag/topology.kubernetes.io/region": region,
	}
	profileRequested := map[string]any{
		"aws:RequestTag/" + ownedTag:                   tagOwned,
		clusterNameTag:                                 cluster,
		"aws:RequestTag/topology.kubernetes.io/region": region,
	}

	return policy(
		statement{
			Sid:    "AllowScopedEC2InstanceAccessActions",
			Effect: allow,
			Resource: []string{
				fmt.Sprintf("arn:%s:ec2:%s::image/*", pa, region),
				fmt.Sprintf("arn:%s:ec2:%s::snapshot/*", pa, region),
				ec2ARN("security-group/*"), ec2ARN("subnet/*"), ec2ARN("capacity-reservation/*"),
			},
			Action: launch,
		},
		statement{
			Sid:       "AllowScopedEC2LaunchTemplateAccessActions",
			Effect:    allow,
			Resource:  ec2ARN("launch-template/*"),
			Action:    launch,
			Condition: map[string]any{stringEquals: resourceOwned, stringLike: nodePoolTagged},
		},
		statement{
			Sid:       "AllowScopedEC2InstanceActionsWithTags",
			Effect:    allow,
			Resource:  launched,
			Action:    append(slices.Clone(launch), "ec2:CreateLaunchTemplate"),
			Condition: map[string]any{stringEquals: requestTagsOwned, stringLike: nodePoolRequested},
		},
		statement{
			Sid:      "AllowScopedResourceCreationTagging",
			Effect:   allow,
			Resource: launched,
			Action:   ec2CreateTags,
			Condition: map[string]any{
				// A list in a condition means any of its values.
				stringEquals: mergeAny(requestTagsOwned, map[string]any{
					"ec2:CreateAction": []string{"RunInstances", "CreateFleet", "CreateLaunchTemplate"},
				}),
				stringLike: nodePoolRequested,
			},
		},
		statement{
			Sid:      "AllowScopedResourceTagging",
			Effect:   allow,
			Resource: ec2ARN("instance/*"),
			Action:   ec2CreateTags,
			Condition: map[string]any{
				stringEquals: resourceOwned,
				stringLike:   nodePoolTagged,
				"StringEqualsIfExists": map[string]any{
					clusterNameTag: cluster,
				},
				"ForAllValues:StringEquals": map[string]any{
					"aws:TagKeys": []string{"eks:eks-cluster-name", "karpenter.sh/nodeclaim", "Name"},
				},
			},
		},
		statement{
			Sid:       "AllowScopedDeletion",
			Effect:    allow,
			Resource:  []string{ec2ARN("instance/*"), ec2ARN("launch-template/*")},
			Action:    []string{"ec2:TerminateInstances", "ec2:DeleteLaunchTemplate"},
			Condition: map[string]any{stringEquals: resourceOwned, stringLike: nodePoolTagged},
		},
		statement{
			Sid:      "AllowRegionalReadActions",
			Effect:   allow,
			Resource: "*",
			Action: []string{
				"ec2:DescribeCapacityReservations", "ec2:DescribeImages", "ec2:DescribeInstances",
				"ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes", "ec2:DescribeLaunchTemplates",
				"ec2:DescribeSecurityGroups", "ec2:DescribeSpotPriceHistory", "ec2:DescribeSubnets",
				"ec2:DescribeAvailabilityZones",
			},
			Condition: map[string]any{stringEquals: map[string]any{"aws:RequestedRegion": region}},
		},
		statement{
			Sid:      "AllowSSMReadActions",
			Effect:   allow,
			Resource: fmt.Sprintf("arn:%s:ssm:%s::parameter/aws/service/*", pa, region),
			Action:   "ssm:GetParameter",
		},
		statement{
			Sid:      "AllowPricingReadActions",
			Effect:   allow,
			Resource: "*",
			Action:   "pricing:GetProducts",
		},
		statement{
			Sid:      "AllowInterruptionQueueActions",
			Effect:   allow,
			Resource: fmt.Sprintf("arn:%s:sqs:%s:%s:%s", pa, region, acct, interruptionQueueName(cluster)),
			Action:   []string{"sqs:DeleteMessage", "sqs:GetQueueUrl", "sqs:ReceiveMessage"},
		},
		statement{
			Sid:       "AllowPassingInstanceRole",
			Effect:    allow,
			Resource:  p.roleARN(karpenterNodeRoleName(cluster)),
			Action:    "iam:PassRole",
			Condition: map[string]any{stringEquals: map[string]any{"iam:PassedToService": p.servicePrincipal("ec2")}},
		},
		statement{
			Sid:      "AllowScopedInstanceProfileCreationActions",
			Effect:   allow,
			Resource: instanceProfiles,
			Action:   "iam:CreateInstanceProfile",
			Condition: map[string]any{
				stringEquals: profileRequested,
				stringLike:   map[string]any{"aws:RequestTag/karpenter.k8s.aws/ec2nodeclass": "*"},
			},
		},
		statement{
			Sid:      "AllowScopedInstanceProfileTagActions",
			Effect:   allow,
			Resource: instanceProfiles,
			Action:   "iam:TagInstanceProfile",
			Condition: map[string]any{
				stringEquals: mergeAny(profileOwned, profileRequested),
				stringLike: map[string]any{
					"aws:ResourceTag/karpenter.k8s.aws/ec2nodeclass": "*",
					"aws:RequestTag/karpenter.k8s.aws/ec2nodeclass":  "*",
				},
			},
		},
		statement{
			Sid:      "AllowScopedInstanceProfileActions",
			Effect:   allow,
			Resource: instanceProfiles,
			Action:   []string{"iam:AddRoleToInstanceProfile", "iam:RemoveRoleFromInstanceProfile", "iam:DeleteInstanceProfile"},
			Condition: map[string]any{
				stringEquals: profileOwned,
				stringLike:   map[string]any{"aws:ResourceTag/karpenter.k8s.aws/ec2nodeclass": "*"},
			},
		},
		statement{
			Sid:      "AllowInstanceProfileReadActions",
			Effect:   allow,
			Resource: instanceProfiles,
			Action:   "iam:GetInstanceProfile",
		},
		statement{
			Sid:      "AllowUnscopedInstanceProfileListAction",
			Effect:   allow,
			Resource: "*",
			Action:   "iam:ListInstanceProfiles",
		},
		statement{
			Sid:      "AllowAPIServerEndpointDiscovery",
			Effect:   allow,
			Resource: fmt.Sprintf("arn:%s:eks:%s:%s:cluster/%s", pa, region, acct, cluster),
			Action:   "eks:DescribeCluster",
		},
	).String()
}

func mergeAny(ms ...map[string]any) map[string]any {
	out := map[string]any{}
	for _, m := range ms {
		maps.Copy(out, m)
	}
	return out
}
