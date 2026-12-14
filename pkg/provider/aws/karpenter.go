package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	ebtypes "github.com/aws/aws-sdk-go-v2/service/eventbridge/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	sqstypes "github.com/aws/aws-sdk-go-v2/service/sqs/types"

	"hyperspike.io/crucible/api/v1alpha1"
)

// Karpenter on AWS needs, besides its controller's own permissions (the
// Karpenter built-in policy on an Identity):
//
//   - an IAM role for its nodes, which its EC2NodeClass names, and an EKS
//     access entry of type EC2_LINUX so nodes with that role can join;
//   - an SQS queue, fed by EventBridge rules, through which it hears about
//     spot interruptions and scheduled maintenance;
//   - a karpenter.sh/discovery tag on the subnets and security group its
//     EC2NodeClass selects.
//
// The Cluster owns all of them, and removes them if spec.aws.karpenter is
// unset.

// interruptionTarget is the ID of the queue target on each rule.
const interruptionTarget = "karpenter-interruption-queue"

// interruptionRule is one EventBridge rule that feeds the queue.
type interruptionRule struct {
	suffix  string
	pattern map[string]any
}

var interruptionRules = []interruptionRule{
	{"scheduled-change", events("aws.health", "AWS Health Event")},
	{"spot-interruption", events("aws.ec2", "EC2 Spot Instance Interruption Warning")},
	{"rebalance", events("aws.ec2", "EC2 Instance Rebalance Recommendation")},
	{"instance-state-change", events("aws.ec2", "EC2 Instance State-change Notification")},
}

// events is an EventBridge pattern matching one source's events of one
// type.
func events(source, detailType string) map[string]any {
	return map[string]any{"source": []string{source}, "detail-type": []string{detailType}}
}

func (ir interruptionRule) name(cluster string) string {
	return limitName("crucible-"+cluster+"-"+ir.suffix, 64)
}

func (ir interruptionRule) eventPattern() string {
	b, _ := json.Marshal(ir.pattern)
	return string(b)
}

// karpenterOf returns the Cluster's Karpenter settings, or nil.
func karpenterOf(cl *v1alpha1.Cluster) *v1alpha1.AWSKarpenter {
	if cl.Spec.AWS == nil {
		return nil
	}
	return cl.Spec.AWS.Karpenter
}

// karpenterState is which of Karpenter's resources exist.
type karpenterState struct {
	nodeRole    *roleState
	accessEntry bool
	queueURL    string
	queueAttrs  map[string]string
	// rules by name: whether the rule exists with the right pattern and
	// target.
	rules map[string]bool
	// untagged lists the subnets and security groups that lack the
	// discovery tag; tagged those that have it.
	untagged, tagged []string
}

// any reports whether any of Karpenter's resources exist.
func (k *karpenterState) any() bool {
	return k.nodeRole != nil || k.accessEntry || k.queueURL != "" || len(k.rules) > 0 || len(k.tagged) > 0
}

func (c *clusters) loadKarpenter(ctx context.Context, r *regional, cl *v1alpha1.Cluster, region string, ekc *ekstypes.Cluster) (*karpenterState, error) {
	k := &karpenterState{rules: map[string]bool{}}
	var err error
	if k.nodeRole, err = c.p.observeRole(ctx, karpenterNodeRoleName(cl.Name), cl); err != nil {
		return nil, err
	}
	if ekc != nil {
		_, err := r.eks.DescribeAccessEntry(ctx, &eks.DescribeAccessEntryInput{
			ClusterName: aws.String(cl.Name), PrincipalArn: aws.String(c.p.roleARN(karpenterNodeRoleName(cl.Name))),
		})
		switch {
		case err == nil:
			k.accessEntry = true
		case !isCode(err, "ResourceNotFoundException"):
			return nil, fmt.Errorf("describe Karpenter node access entry: %w", err)
		}
	}

	q, err := r.sqs.GetQueueUrl(ctx, &sqs.GetQueueUrlInput{QueueName: aws.String(interruptionQueueName(cl.Name))})
	switch {
	case err == nil:
		tagsOut, err := r.sqs.ListQueueTags(ctx, &sqs.ListQueueTagsInput{QueueUrl: q.QueueUrl})
		if err != nil {
			return nil, fmt.Errorf("tags of Karpenter interruption queue: %w", err)
		}
		if !owns(tagsOut.Tags, cl) {
			return nil, errNotOurs("SQS queue", interruptionQueueName(cl.Name), cl)
		}
		k.queueURL = aws.ToString(q.QueueUrl)
		attrs, err := r.sqs.GetQueueAttributes(ctx, &sqs.GetQueueAttributesInput{
			QueueUrl: q.QueueUrl, AttributeNames: []sqstypes.QueueAttributeName{sqstypes.QueueAttributeNameAll},
		})
		if err != nil {
			return nil, fmt.Errorf("attributes of Karpenter interruption queue: %w", err)
		}
		k.queueAttrs = attrs.Attributes
	case !isCode(err, "QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue"):
		return nil, fmt.Errorf("find Karpenter interruption queue: %w", err)
	}

	for _, ir := range interruptionRules {
		name := ir.name(cl.Name)
		rule, err := r.events.DescribeRule(ctx, &eventbridge.DescribeRuleInput{Name: aws.String(name)})
		if isCode(err, "ResourceNotFoundException") {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("describe EventBridge rule %s: %w", name, err)
		}
		tagsOut, err := r.events.ListTagsForResource(ctx, &eventbridge.ListTagsForResourceInput{ResourceARN: rule.Arn})
		if err != nil {
			return nil, fmt.Errorf("tags of EventBridge rule %s: %w", name, err)
		}
		if !owns(ebTagMap(tagsOut.Tags), cl) {
			return nil, errNotOurs("EventBridge rule", name, cl)
		}
		targets, err := r.events.ListTargetsByRule(ctx, &eventbridge.ListTargetsByRuleInput{Rule: aws.String(name)})
		if err != nil {
			return nil, fmt.Errorf("targets of EventBridge rule %s: %w", name, err)
		}
		ok := sameJSON(aws.ToString(rule.EventPattern), ir.eventPattern()) && rule.State == ebtypes.RuleStateEnabled
		ok = ok && slices.ContainsFunc(targets.Targets, func(t ebtypes.Target) bool {
			return aws.ToString(t.Arn) == c.queueARN(cl, region)
		})
		k.rules[name] = ok
	}

	if ekc != nil {
		subnets, err := privateSubnets(ctx, r, cl.Spec.NetworkRef.Name)
		if err != nil {
			return nil, err
		}
		for _, s := range subnets {
			k.sortTagged(aws.ToString(s.SubnetId), ec2TagMap(s.Tags), cl.Name)
		}
		if sg := clusterSecurityGroup(ekc); sg != "" {
			out, err := r.ec2.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{GroupIds: []string{sg}})
			if err != nil {
				return nil, fmt.Errorf("describe cluster security group %s: %w", sg, err)
			}
			for _, g := range out.SecurityGroups {
				k.sortTagged(aws.ToString(g.GroupId), ec2TagMap(g.Tags), cl.Name)
			}
		}
	}
	return k, nil
}

func (k *karpenterState) sortTagged(id string, t map[string]string, cluster string) {
	if t[tagKarpenterDiscovery] == cluster {
		k.tagged = append(k.tagged, id)
	} else {
		k.untagged = append(k.untagged, id)
	}
}

// drift lists what differs from the spec's Karpenter settings.
func (k *karpenterState) drift(p *Provider, cl *v1alpha1.Cluster) []string {
	want := karpenterOf(cl)
	if want == nil {
		if k.any() {
			return []string{"Karpenter resources left after spec.aws.karpenter was removed"}
		}
		return nil
	}
	var d []string
	if k.nodeRole == nil {
		d = append(d, "Karpenter node role missing")
	} else if rd := k.nodeRole.diff(karpenterNodeRole(p, cl)); len(rd) > 0 {
		d = append(d, "Karpenter node role")
	}
	if !k.accessEntry {
		d = append(d, "Karpenter node access entry missing")
	}
	if len(k.untagged) > 0 {
		d = append(d, "karpenter.sh/discovery tags missing")
	}
	if want.InterruptionQueueEnabled() {
		if k.queueURL == "" {
			d = append(d, "interruption queue missing")
		}
		for _, ir := range interruptionRules {
			if !k.rules[ir.name(cl.Name)] {
				d = append(d, "EventBridge rule "+ir.suffix)
			}
		}
	} else if k.queueURL != "" || len(k.rules) > 0 {
		d = append(d, "interruption queue left after it was turned off")
	}
	return d
}

func karpenterNodeRole(p *Provider, cl *v1alpha1.Cluster) roleSpec {
	return roleSpec{
		name:        karpenterNodeRoleName(cl.Name),
		description: "Nodes Karpenter launches for crucible Cluster " + cl.Name,
		trust:       p.serviceTrust("ec2"),
		managed:     p.nodePolicies(),
		tags:        tags(cl, cl.Name, tagRole, "karpenter-node"),
	}
}

func (c *clusters) queueARN(cl *v1alpha1.Cluster, region string) string {
	return fmt.Sprintf("arn:%s:sqs:%s:%s:%s", c.p.partition, region, c.p.account, interruptionQueueName(cl.Name))
}

// queuePolicy lets EventBridge send to the queue, and refuses anything
// over plain HTTP.
func (c *clusters) queuePolicy(arn string) string {
	return policy(
		statement{
			Sid:       "EventBridgeSend",
			Effect:    allow,
			Principal: map[string]any{servicePrincipal: []string{c.p.servicePrincipal("events"), c.p.servicePrincipal("sqs")}},
			Action:    "sqs:SendMessage",
			Resource:  arn,
		},
		statement{
			Sid:       "DenyHTTP",
			Effect:    deny,
			Principal: "*",
			Action:    "sqs:*",
			Resource:  arn,
			Condition: map[string]any{"Bool": map[string]any{"aws:SecureTransport": false}},
		},
	).String()
}

func (c *clusters) ensureKarpenter(ctx context.Context, r *regional, cl *v1alpha1.Cluster, region string, st *clusterState) error {
	want := karpenterOf(cl)
	if want == nil {
		return c.deleteKarpenter(ctx, r, cl, st)
	}
	k := st.karpenter
	roleARN, err := c.p.ensureRole(ctx, karpenterNodeRole(c.p, cl), cl)
	if err != nil {
		return err
	}
	if !k.accessEntry {
		_, err := r.eks.CreateAccessEntry(ctx, &eks.CreateAccessEntryInput{
			ClusterName:  aws.String(cl.Name),
			PrincipalArn: aws.String(roleARN),
			Type:         aws.String("EC2_LINUX"),
			Tags:         tags(cl, cl.Name, tagRole, "karpenter-node"),
		})
		if err != nil && !isCode(err, "ResourceInUseException") {
			return fmt.Errorf("access entry for Karpenter nodes: %w", err)
		}
	}
	if len(k.untagged) > 0 {
		if _, err := r.ec2.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: k.untagged,
			Tags:      []ec2types.Tag{{Key: aws.String(tagKarpenterDiscovery), Value: aws.String(cl.Name)}},
		}); err != nil {
			return fmt.Errorf("tag subnets and security group for Karpenter discovery: %w", err)
		}
	}
	if !want.InterruptionQueueEnabled() {
		return c.deleteInterruption(ctx, r, k)
	}
	return c.ensureInterruption(ctx, r, cl, region, k)
}

func (c *clusters) ensureInterruption(ctx context.Context, r *regional, cl *v1alpha1.Cluster, region string, k *karpenterState) error {
	arn := c.queueARN(cl, region)
	attrs := map[string]string{
		string(sqstypes.QueueAttributeNameMessageRetentionPeriod): "300",
		string(sqstypes.QueueAttributeNameSqsManagedSseEnabled):   "true",
		string(sqstypes.QueueAttributeNamePolicy):                 c.queuePolicy(arn),
	}
	if k.queueURL == "" {
		out, err := r.sqs.CreateQueue(ctx, &sqs.CreateQueueInput{
			QueueName:  aws.String(interruptionQueueName(cl.Name)),
			Attributes: attrs,
			Tags:       tags(cl, cl.Name, tagRole, "karpenter-interruption"),
		})
		if err != nil {
			return fmt.Errorf("create Karpenter interruption queue: %w", err)
		}
		k.queueURL = aws.ToString(out.QueueUrl)
	} else if !sameJSON(k.queueAttrs[string(sqstypes.QueueAttributeNamePolicy)], attrs[string(sqstypes.QueueAttributeNamePolicy)]) ||
		k.queueAttrs[string(sqstypes.QueueAttributeNameMessageRetentionPeriod)] != attrs[string(sqstypes.QueueAttributeNameMessageRetentionPeriod)] {
		if _, err := r.sqs.SetQueueAttributes(ctx, &sqs.SetQueueAttributesInput{
			QueueUrl: aws.String(k.queueURL), Attributes: attrs,
		}); err != nil {
			return fmt.Errorf("update Karpenter interruption queue: %w", err)
		}
	}
	for _, ir := range interruptionRules {
		name := ir.name(cl.Name)
		if k.rules[name] {
			continue
		}
		// PutRule and PutTargets create or replace, so they also repair a
		// rule someone changed.
		if _, err := r.events.PutRule(ctx, &eventbridge.PutRuleInput{
			Name:         aws.String(name),
			Description:  aws.String("Feeds Karpenter's interruption queue for crucible Cluster " + cl.Name),
			EventPattern: aws.String(ir.eventPattern()),
			State:        ebtypes.RuleStateEnabled,
			Tags:         ebTags(tags(cl, cl.Name, tagRole, "karpenter-interruption")),
		}); err != nil {
			return fmt.Errorf("put EventBridge rule %s: %w", name, err)
		}
		if _, err := r.events.PutTargets(ctx, &eventbridge.PutTargetsInput{
			Rule:    aws.String(name),
			Targets: []ebtypes.Target{{Id: aws.String(interruptionTarget), Arn: aws.String(arn)}},
		}); err != nil {
			return fmt.Errorf("target EventBridge rule %s at the interruption queue: %w", name, err)
		}
	}
	return nil
}

func (c *clusters) deleteKarpenter(ctx context.Context, r *regional, cl *v1alpha1.Cluster, st *clusterState) error {
	k := st.karpenter
	if err := c.deleteInterruption(ctx, r, k); err != nil {
		return err
	}
	if len(k.tagged) > 0 {
		if _, err := r.ec2.DeleteTags(ctx, &ec2.DeleteTagsInput{
			Resources: k.tagged,
			Tags:      []ec2types.Tag{{Key: aws.String(tagKarpenterDiscovery), Value: aws.String(cl.Name)}},
		}); err != nil {
			return fmt.Errorf("remove Karpenter discovery tags: %w", err)
		}
	}
	if k.accessEntry {
		if _, err := r.eks.DeleteAccessEntry(ctx, &eks.DeleteAccessEntryInput{
			ClusterName: aws.String(cl.Name), PrincipalArn: aws.String(c.p.roleARN(karpenterNodeRoleName(cl.Name))),
		}); err != nil && !isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("delete Karpenter node access entry: %w", err)
		}
	}
	if k.nodeRole != nil {
		return c.p.deleteRole(ctx, karpenterNodeRoleName(cl.Name), cl, cl.Name)
	}
	return nil
}

func (c *clusters) deleteInterruption(ctx context.Context, r *regional, k *karpenterState) error {
	for name := range k.rules {
		if _, err := r.events.RemoveTargets(ctx, &eventbridge.RemoveTargetsInput{
			Rule: aws.String(name), Ids: []string{interruptionTarget},
		}); err != nil && !isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("remove targets of EventBridge rule %s: %w", name, err)
		}
		if _, err := r.events.DeleteRule(ctx, &eventbridge.DeleteRuleInput{Name: aws.String(name)}); err != nil &&
			!isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("delete EventBridge rule %s: %w", name, err)
		}
	}
	if k.queueURL != "" {
		if _, err := r.sqs.DeleteQueue(ctx, &sqs.DeleteQueueInput{QueueUrl: aws.String(k.queueURL)}); err != nil &&
			!isCode(err, "QueueDoesNotExist", "AWS.SimpleQueueService.NonExistentQueue") {
			return fmt.Errorf("delete Karpenter interruption queue: %w", err)
		}
	}
	return nil
}

func clusterSecurityGroup(ekc *ekstypes.Cluster) string {
	if ekc.ResourcesVpcConfig == nil {
		return ""
	}
	return aws.ToString(ekc.ResourcesVpcConfig.ClusterSecurityGroupId)
}

func ebTags(m map[string]string) []ebtypes.Tag {
	out := make([]ebtypes.Tag, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, ebtypes.Tag{Key: aws.String(k), Value: aws.String(m[k])})
	}
	return out
}

func ebTagMap(ts []ebtypes.Tag) map[string]string {
	m := make(map[string]string, len(ts))
	for _, t := range ts {
		m[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return m
}
