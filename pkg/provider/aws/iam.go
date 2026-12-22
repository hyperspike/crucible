package aws

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"hyperspike.io/crucible/api/v1alpha1"
)

// roleSpec is an IAM role as crucible wants it. crucible owns the whole
// role: policies attached or written by hand are removed.
type roleSpec struct {
	name        string
	description string
	// trust is the assume-role policy document.
	trust string
	// managed are the ARNs of managed policies to attach.
	managed []string
	// inline are inline policy documents by policy name.
	inline map[string]string
	tags   map[string]string
}

// roleState is a role as it is.
type roleState struct {
	arn     string
	trust   string
	managed []string
	inline  map[string]string
}

// observeRole returns the role, or nil if there's none. A role with the
// name but without obj's tags is an error: crucible won't adopt it.
func (p *Provider) observeRole(ctx context.Context, name string, obj v1alpha1.Managed) (*roleState, error) {
	return p.observeRoleOf(ctx, name, resourceTag(obj))
}

// observeRoleOf is observeRole for a role whose crucible resource tag is
// owner, which needn't be a Managed object's (the seed function's role,
// say).
func (p *Provider) observeRoleOf(ctx context.Context, name, owner string) (*roleState, error) {
	out, err := p.iam.GetRole(ctx, &iam.GetRoleInput{RoleName: aws.String(name)})
	if isCode(err, "NoSuchEntity") {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get IAM role %s: %w", name, err)
	}
	if t := iamTagMap(out.Role.Tags); t[v1alpha1.TagManagedBy] != managedBy || t[v1alpha1.TagResource] != owner {
		return nil, fmt.Errorf("IAM role %s exists but is not tagged %s=crucible, %s=%s; crucible will not adopt it",
			name, v1alpha1.TagManagedBy, v1alpha1.TagResource, owner)
	}
	st := &roleState{arn: aws.ToString(out.Role.Arn), inline: map[string]string{}}
	if st.trust, err = url.QueryUnescape(aws.ToString(out.Role.AssumeRolePolicyDocument)); err != nil {
		return nil, fmt.Errorf("IAM role %s trust policy: %w", name, err)
	}

	attached := iam.NewListAttachedRolePoliciesPaginator(p.iam, &iam.ListAttachedRolePoliciesInput{RoleName: aws.String(name)})
	for attached.HasMorePages() {
		page, err := attached.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list policies of IAM role %s: %w", name, err)
		}
		for _, ap := range page.AttachedPolicies {
			st.managed = append(st.managed, aws.ToString(ap.PolicyArn))
		}
	}
	inline := iam.NewListRolePoliciesPaginator(p.iam, &iam.ListRolePoliciesInput{RoleName: aws.String(name)})
	for inline.HasMorePages() {
		page, err := inline.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("list inline policies of IAM role %s: %w", name, err)
		}
		for _, pn := range page.PolicyNames {
			doc, err := p.iam.GetRolePolicy(ctx, &iam.GetRolePolicyInput{RoleName: aws.String(name), PolicyName: aws.String(pn)})
			if err != nil {
				return nil, fmt.Errorf("get inline policy %s of IAM role %s: %w", pn, name, err)
			}
			if st.inline[pn], err = url.QueryUnescape(aws.ToString(doc.PolicyDocument)); err != nil {
				return nil, fmt.Errorf("inline policy %s of IAM role %s: %w", pn, name, err)
			}
		}
	}
	return st, nil
}

// diff lists what differs between the role and spec.
func (st *roleState) diff(spec roleSpec) []string {
	var d []string
	if !sameJSON(st.trust, spec.trust) {
		d = append(d, "trust policy")
	}
	have, want := slices.Sorted(slices.Values(st.managed)), slices.Sorted(slices.Values(spec.managed))
	if !slices.Equal(have, want) {
		d = append(d, "attached policies")
	}
	for name, doc := range spec.inline {
		if !sameJSON(st.inline[name], doc) {
			d = append(d, "inline policy "+name)
		}
	}
	for name := range st.inline {
		if _, ok := spec.inline[name]; !ok {
			d = append(d, "extra inline policy "+name)
		}
	}
	return d
}

// ensureRole creates the role or brings it in line with spec, and
// returns its ARN.
func (p *Provider) ensureRole(ctx context.Context, spec roleSpec, obj v1alpha1.Managed) (string, error) {
	return p.ensureRoleOf(ctx, spec, resourceTag(obj))
}

// ensureRoleOf is ensureRole for a role whose crucible resource tag is
// owner.
func (p *Provider) ensureRoleOf(ctx context.Context, spec roleSpec, owner string) (string, error) {
	st, err := p.observeRoleOf(ctx, spec.name, owner)
	if err != nil {
		return "", err
	}
	if st == nil {
		out, err := p.iam.CreateRole(ctx, &iam.CreateRoleInput{
			RoleName:                 aws.String(spec.name),
			AssumeRolePolicyDocument: aws.String(spec.trust),
			Description:              aws.String(spec.description),
			Tags:                     iamTags(spec.tags),
		})
		if err != nil {
			return "", fmt.Errorf("create IAM role %s: %w", spec.name, err)
		}
		st = &roleState{arn: aws.ToString(out.Role.Arn), trust: spec.trust, inline: map[string]string{}}
	}
	if !sameJSON(st.trust, spec.trust) {
		if _, err := p.iam.UpdateAssumeRolePolicy(ctx, &iam.UpdateAssumeRolePolicyInput{
			RoleName: aws.String(spec.name), PolicyDocument: aws.String(spec.trust),
		}); err != nil {
			return "", fmt.Errorf("update trust policy of IAM role %s: %w", spec.name, err)
		}
	}
	for _, arn := range spec.managed {
		if slices.Contains(st.managed, arn) {
			continue
		}
		if _, err := p.iam.AttachRolePolicy(ctx, &iam.AttachRolePolicyInput{
			RoleName: aws.String(spec.name), PolicyArn: aws.String(arn),
		}); err != nil {
			return "", fmt.Errorf("attach %s to IAM role %s: %w", arn, spec.name, err)
		}
	}
	for _, arn := range st.managed {
		if slices.Contains(spec.managed, arn) {
			continue
		}
		if _, err := p.iam.DetachRolePolicy(ctx, &iam.DetachRolePolicyInput{
			RoleName: aws.String(spec.name), PolicyArn: aws.String(arn),
		}); err != nil && !isCode(err, "NoSuchEntity") {
			return "", fmt.Errorf("detach %s from IAM role %s: %w", arn, spec.name, err)
		}
	}
	for _, name := range sortedKeys(spec.inline) {
		if sameJSON(st.inline[name], spec.inline[name]) {
			continue
		}
		if _, err := p.iam.PutRolePolicy(ctx, &iam.PutRolePolicyInput{
			RoleName: aws.String(spec.name), PolicyName: aws.String(name), PolicyDocument: aws.String(spec.inline[name]),
		}); err != nil {
			return "", fmt.Errorf("put inline policy %s on IAM role %s: %w", name, spec.name, err)
		}
	}
	for name := range st.inline {
		if _, ok := spec.inline[name]; ok {
			continue
		}
		if _, err := p.iam.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{
			RoleName: aws.String(spec.name), PolicyName: aws.String(name),
		}); err != nil && !isCode(err, "NoSuchEntity") {
			return "", fmt.Errorf("delete inline policy %s from IAM role %s: %w", name, spec.name, err)
		}
	}
	return st.arn, nil
}

// deleteRole deletes a role crucible made for obj, with its policies. A
// role must be out of every instance profile before it can be deleted;
// instance profiles that Karpenter made for cluster are deleted too.
func (p *Provider) deleteRole(ctx context.Context, name string, obj v1alpha1.Managed, cluster string) error {
	st, err := p.observeRole(ctx, name, obj)
	if err != nil || st == nil {
		return err
	}
	for _, arn := range st.managed {
		if _, err := p.iam.DetachRolePolicy(ctx, &iam.DetachRolePolicyInput{
			RoleName: aws.String(name), PolicyArn: aws.String(arn),
		}); err != nil && !isCode(err, "NoSuchEntity") {
			return fmt.Errorf("detach %s from IAM role %s: %w", arn, name, err)
		}
	}
	for pn := range st.inline {
		if _, err := p.iam.DeleteRolePolicy(ctx, &iam.DeleteRolePolicyInput{
			RoleName: aws.String(name), PolicyName: aws.String(pn),
		}); err != nil && !isCode(err, "NoSuchEntity") {
			return fmt.Errorf("delete inline policy %s from IAM role %s: %w", pn, name, err)
		}
	}
	profiles := iam.NewListInstanceProfilesForRolePaginator(p.iam, &iam.ListInstanceProfilesForRoleInput{RoleName: aws.String(name)})
	for profiles.HasMorePages() {
		page, err := profiles.NextPage(ctx)
		if err != nil {
			return fmt.Errorf("list instance profiles of IAM role %s: %w", name, err)
		}
		for _, ip := range page.InstanceProfiles {
			if _, err := p.iam.RemoveRoleFromInstanceProfile(ctx, &iam.RemoveRoleFromInstanceProfileInput{
				RoleName: aws.String(name), InstanceProfileName: ip.InstanceProfileName,
			}); err != nil && !isCode(err, "NoSuchEntity") {
				return fmt.Errorf("remove IAM role %s from instance profile %s: %w", name, aws.ToString(ip.InstanceProfileName), err)
			}
			ipTags, err := p.iam.ListInstanceProfileTags(ctx, &iam.ListInstanceProfileTagsInput{InstanceProfileName: ip.InstanceProfileName})
			if err != nil {
				return fmt.Errorf("tags of instance profile %s: %w", aws.ToString(ip.InstanceProfileName), err)
			}
			if iamTagMap(ipTags.Tags)["kubernetes.io/cluster/"+cluster] != tagOwned {
				continue
			}
			if _, err := p.iam.DeleteInstanceProfile(ctx, &iam.DeleteInstanceProfileInput{
				InstanceProfileName: ip.InstanceProfileName,
			}); err != nil && !isCode(err, "NoSuchEntity") {
				return fmt.Errorf("delete instance profile %s: %w", aws.ToString(ip.InstanceProfileName), err)
			}
		}
	}
	if _, err := p.iam.DeleteRole(ctx, &iam.DeleteRoleInput{RoleName: aws.String(name)}); err != nil && !isCode(err, "NoSuchEntity") {
		return fmt.Errorf("delete IAM role %s: %w", name, err)
	}
	return nil
}

// IAM policy vocabulary.
const (
	allow            = "Allow"
	deny             = "Deny"
	stringEquals     = "StringEquals"
	stringLike       = "StringLike"
	servicePrincipal = "Service"

	actAssumeRole             = "sts:AssumeRole"
	actPassRole               = "iam:PassRole"
	actRunInstances           = "ec2:RunInstances"
	actTerminateInstances     = "ec2:TerminateInstances"
	actDescribeInstances      = "ec2:DescribeInstances"
	actDescribeSecurityGroups = "ec2:DescribeSecurityGroups"
	keyCreateAction           = "ec2:CreateAction"
)

// policyDoc is an IAM policy document.
type policyDoc struct {
	Version   string      `json:"Version"`
	Statement []statement `json:"Statement"`
}

type statement struct {
	Sid       string         `json:"Sid,omitempty"`
	Effect    string         `json:"Effect"`
	Principal any            `json:"Principal,omitempty"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource,omitempty"`
	Condition map[string]any `json:"Condition,omitempty"`
}

func (d policyDoc) String() string {
	b, err := json.Marshal(d)
	if err != nil {
		panic(err) // only plain values go in a policyDoc
	}
	return string(b)
}

func policy(stmts ...statement) policyDoc {
	return policyDoc{Version: "2012-10-17", Statement: stmts}
}

// serviceTrust lets an AWS service assume a role.
func (p *Provider) serviceTrust(service string, actions ...string) string {
	if len(actions) == 0 {
		actions = []string{actAssumeRole}
	}
	return policy(statement{
		Effect:    allow,
		Principal: map[string]any{servicePrincipal: p.servicePrincipal(service)},
		Action:    actions,
	}).String()
}

// nodePolicies are the managed policies a node's role needs to join a
// cluster and pull images. The CNI's own permissions are not here: with
// no EKS add-ons, the CNI is installed from git and gets its permissions
// from an Identity.
func (p *Provider) nodePolicies() []string {
	return []string{
		p.policyARN("AmazonEKSWorkerNodePolicy"),
		p.policyARN("AmazonEC2ContainerRegistryPullOnly"),
		p.policyARN("AmazonSSMManagedInstanceCore"),
	}
}

// sameJSON compares two JSON documents by value. IAM returns documents
// reformatted, so comparing text would always see drift.
func sameJSON(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return strings.TrimSpace(a) == strings.TrimSpace(b)
	}
	var av, bv any
	if json.Unmarshal([]byte(a), &av) != nil || json.Unmarshal([]byte(b), &bv) != nil {
		return a == b
	}
	return normalize(av) == normalize(bv)
}

// normalize renders a decoded IAM document canonically. IAM lets a
// one-element list be written as its element, and returns whichever it
// likes, so lists of one are unwrapped.
func normalize(v any) string {
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case map[string]any:
			for k, e := range t {
				t[k] = walk(e)
			}
			return t
		case []any:
			if len(t) == 1 {
				return walk(t[0])
			}
			for i, e := range t {
				t[i] = walk(e)
			}
			return t
		}
		return v
	}
	b, _ := json.Marshal(walk(v))
	return string(b)
}

func iamTags(m map[string]string) []iamtypes.Tag {
	out := make([]iamtypes.Tag, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, iamtypes.Tag{Key: aws.String(k), Value: aws.String(m[k])})
	}
	return out
}

func iamTagMap(ts []iamtypes.Tag) map[string]string {
	m := make(map[string]string, len(ts))
	for _, t := range ts {
		m[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return m
}
