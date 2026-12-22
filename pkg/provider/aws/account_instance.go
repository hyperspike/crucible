package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// InstanceAccountOptions are what `crucible account init aws --method
// Instance` sets a workload account up with.
type InstanceAccountOptions struct {
	// Region the seed instances run in.
	Region string
	// AccountID, when set, must be the credentials' account.
	AccountID string
	// HubRole is the ARN of the hub's crucible-operator role, the one
	// principal allowed to assume the launcher role.
	HubRole string
	// AMIs are the seed AMIs the hub may launch, in Region. A Seed's
	// spec.image must be one of them.
	AMIs []string
	// Subnet is where seed instances run. It must reach the internet (a
	// public subnet with public addresses, or a private one with a NAT
	// gateway): the seed calls AWS's APIs and the new cluster's endpoint.
	Subnet string
	// InstanceType is the seed instance's type; empty means
	// DefaultSeedInstanceType.
	InstanceType string
}

// InstanceAccountResult is what the hub needs to launch seed instances in
// the account.
type InstanceAccountResult struct {
	// LauncherRoleARN is the role the hub assumes to launch seeds.
	LauncherRoleARN string
	// RoleARN is the seed instance's own role.
	RoleARN string
	// PublicKey is the seed's public key, for each Seed's spec.publicKey.
	PublicKey string
	// HubPolicy is the IAM statement the hub's role needs in its own
	// account to assume the launcher role.
	HubPolicy string
}

type instanceProfileAPI interface {
	GetInstanceProfile(context.Context, *iam.GetInstanceProfileInput, ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error)
	CreateInstanceProfile(context.Context, *iam.CreateInstanceProfileInput, ...func(*iam.Options)) (*iam.CreateInstanceProfileOutput, error)
	AddRoleToInstanceProfile(context.Context, *iam.AddRoleToInstanceProfileInput, ...func(*iam.Options)) (*iam.AddRoleToInstanceProfileOutput, error)
	RemoveRoleFromInstanceProfile(context.Context, *iam.RemoveRoleFromInstanceProfileInput, ...func(*iam.Options)) (*iam.RemoveRoleFromInstanceProfileOutput, error)
}

type accountEC2API interface {
	DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	CreateSecurityGroup(context.Context, *ec2.CreateSecurityGroupInput, ...func(*ec2.Options)) (*ec2.CreateSecurityGroupOutput, error)
	CreateTags(context.Context, *ec2.CreateTagsInput, ...func(*ec2.Options)) (*ec2.CreateTagsOutput, error)
}

type accountSSMAPI interface {
	GetParameter(context.Context, *ssm.GetParameterInput, ...func(*ssm.Options)) (*ssm.GetParameterOutput, error)
	PutParameter(context.Context, *ssm.PutParameterInput, ...func(*ssm.Options)) (*ssm.PutParameterOutput, error)
}

// instanceAccountInit sets up one account for seed instances. Its
// clients are swapped out in tests.
type instanceAccountInit struct {
	p        *Provider
	profiles instanceProfileAPI
	ec2      accountEC2API
	ssm      accountSSMAPI
}

// InitInstanceAccount sets up the account the default credential chain
// is for to run seed instances: the seed instance's role and instance
// profile, the seed key in SSM (a new one unless it has one), a security
// group with no inbound rules, and the launcher role, which only
// opts.HubRole can assume and which can launch only the seed. It can be
// run again: it brings each piece in line with opts and keeps the seed
// key.
func InitInstanceAccount(ctx context.Context, opts InstanceAccountOptions) (*InstanceAccountResult, error) {
	if opts.Region == "" {
		return nil, errors.New("a region is required")
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(opts.Region))
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("aws credentials: %w", err)
	}
	account := aws.ToString(id.Account)
	if opts.AccountID != "" && opts.AccountID != account {
		return nil, fmt.Errorf("the credentials are for account %s, not %s", account, opts.AccountID)
	}
	iamc := iam.NewFromConfig(cfg)
	a := &instanceAccountInit{
		p: &Provider{
			cfg: cfg, region: opts.Region, account: account,
			partition: partitionOf(aws.ToString(id.Arn)), iam: iamc,
		},
		profiles: iamc,
		ec2:      ec2.NewFromConfig(cfg),
		ssm:      ssm.NewFromConfig(cfg),
	}
	return a.run(ctx, opts)
}

var (
	amiID    = regexp.MustCompile(`^ami-[0-9a-f]+$`)
	subnetID = regexp.MustCompile(`^subnet-[0-9a-f]+$`)
)

func (a *instanceAccountInit) run(ctx context.Context, opts InstanceAccountOptions) (*InstanceAccountResult, error) {
	if opts.InstanceType == "" {
		opts.InstanceType = DefaultSeedInstanceType
	}
	if err := checkInstanceOptions(opts); err != nil {
		return nil, err
	}
	t := map[string]string{v1alpha1.TagManagedBy: managedBy, v1alpha1.TagResource: seedInstanceOwner}

	roleARN, err := a.p.ensureRoleOf(ctx, roleSpec{
		name:        SeedInstanceName,
		description: "crucible seed instances: create the account's clusters",
		trust:       a.p.serviceTrust("ec2"),
		inline: map[string]string{
			seedPolicyName: a.p.seedPolicy(),
			"crucible-seed-key": policy(statement{
				Sid: "SeedKey", Effect: allow, Action: "ssm:GetParameter", Resource: a.keyParameterARN(),
			}).String(),
		},
		tags: t,
	}, seedInstanceOwner)
	if err != nil {
		return nil, err
	}
	profileARN, err := a.ensureInstanceProfile(ctx, t)
	if err != nil {
		return nil, err
	}
	key, err := a.ensureSeedKey(ctx, t)
	if err != nil {
		return nil, err
	}
	sg, err := a.ensureSecurityGroup(ctx, opts, t)
	if err != nil {
		return nil, err
	}
	launcherARN, err := a.p.ensureRoleOf(ctx, roleSpec{
		name:        SeedLauncherRole,
		description: "crucible hub: launches seed instances, and nothing else",
		trust: policy(statement{
			Effect: allow, Principal: map[string]any{"AWS": opts.HubRole}, Action: actAssumeRole,
		}).String(),
		inline: map[string]string{
			"crucible-seed-launcher": a.launcherPolicy(opts, sg, profileARN, roleARN),
		},
		tags: t,
	}, seedInstanceOwner)
	if err != nil {
		return nil, err
	}
	hub := policy(statement{Effect: allow, Action: actAssumeRole, Resource: launcherARN})
	b, err := json.MarshalIndent(hub, "", "  ")
	if err != nil {
		return nil, err
	}
	return &InstanceAccountResult{LauncherRoleARN: launcherARN, RoleARN: roleARN, PublicKey: key.PublicKey(), HubPolicy: string(b)}, nil
}

func checkInstanceOptions(opts InstanceAccountOptions) error {
	if err := checkHubRole(opts.HubRole); err != nil {
		return err
	}
	if len(opts.AMIs) == 0 {
		return errors.New("at least one seed AMI is required")
	}
	for _, ami := range opts.AMIs {
		if !amiID.MatchString(ami) {
			return fmt.Errorf("%q is not an AMI ID", ami)
		}
	}
	if !subnetID.MatchString(opts.Subnet) {
		return fmt.Errorf("%q is not a subnet ID", opts.Subnet)
	}
	return nil
}

func (a *instanceAccountInit) keyParameterARN() string {
	return fmt.Sprintf("arn:%s:ssm:%s:%s:parameter%s", a.p.partition, a.p.region, a.p.account, SeedKeyParameter)
}

// ensureInstanceProfile makes the seed instance's instance profile, with
// the seed instance's role and no other.
func (a *instanceAccountInit) ensureInstanceProfile(ctx context.Context, t map[string]string) (string, error) {
	name := aws.String(SeedInstanceName)
	out, err := a.profiles.GetInstanceProfile(ctx, &iam.GetInstanceProfileInput{InstanceProfileName: name})
	if isCode(err, "NoSuchEntity") {
		created, err := a.profiles.CreateInstanceProfile(ctx, &iam.CreateInstanceProfileInput{
			InstanceProfileName: name, Tags: iamTags(t),
		})
		if err != nil {
			return "", fmt.Errorf("create instance profile %s: %w", SeedInstanceName, err)
		}
		if _, err := a.profiles.AddRoleToInstanceProfile(ctx, &iam.AddRoleToInstanceProfileInput{
			InstanceProfileName: name, RoleName: name,
		}); err != nil {
			return "", fmt.Errorf("add role %s to instance profile %s: %w", SeedInstanceName, SeedInstanceName, err)
		}
		return aws.ToString(created.InstanceProfile.Arn), nil
	}
	if err != nil {
		return "", fmt.Errorf("instance profile %s: %w", SeedInstanceName, err)
	}
	ip := out.InstanceProfile
	if !owned(iamTagMap(ip.Tags), seedInstanceOwner) {
		return "", fmt.Errorf("instance profile %s exists but is not tagged %s=crucible, %s=%s; crucible will not adopt it",
			SeedInstanceName, v1alpha1.TagManagedBy, v1alpha1.TagResource, seedInstanceOwner)
	}
	has := false
	for _, r := range ip.Roles {
		if aws.ToString(r.RoleName) == SeedInstanceName {
			has = true
			continue
		}
		if _, err := a.profiles.RemoveRoleFromInstanceProfile(ctx, &iam.RemoveRoleFromInstanceProfileInput{
			InstanceProfileName: name, RoleName: r.RoleName,
		}); err != nil {
			return "", fmt.Errorf("remove role %s from instance profile %s: %w", aws.ToString(r.RoleName), SeedInstanceName, err)
		}
	}
	if !has {
		if _, err := a.profiles.AddRoleToInstanceProfile(ctx, &iam.AddRoleToInstanceProfileInput{
			InstanceProfileName: name, RoleName: name,
		}); err != nil {
			return "", fmt.Errorf("add role %s to instance profile %s: %w", SeedInstanceName, SeedInstanceName, err)
		}
	}
	return aws.ToString(ip.Arn), nil
}

// ensureSeedKey keeps the seed key in SSM, or writes a new one.
func (a *instanceAccountInit) ensureSeedKey(ctx context.Context, t map[string]string) (*seed.SeedKey, error) {
	out, err := a.ssm.GetParameter(ctx, &ssm.GetParameterInput{Name: aws.String(SeedKeyParameter), WithDecryption: aws.Bool(true)})
	switch {
	case err == nil && out.Parameter != nil:
		if key, err := seed.ParseSeedKey(aws.ToString(out.Parameter.Value)); err == nil {
			return key, nil
		}
	case err != nil && !isCode(err, "ParameterNotFound"):
		return nil, fmt.Errorf("seed key %s: %w", SeedKeyParameter, err)
	}
	exists := err == nil
	key, err := seed.GenerateSeedKey()
	if err != nil {
		return nil, err
	}
	in := &ssm.PutParameterInput{
		Name:        aws.String(SeedKeyParameter),
		Type:        ssmtypes.ParameterTypeSecureString,
		Value:       aws.String(key.String()),
		Description: aws.String("crucible seed instances' private key: opens what the hub seals to them"),
	}
	if exists {
		// A broken key is replaced; Seeds must then name the new public
		// key. SSM takes no tags with Overwrite.
		in.Overwrite = aws.Bool(true)
	} else {
		in.Tags = ssmTags(t)
	}
	if _, err := a.ssm.PutParameter(ctx, in); err != nil {
		return nil, fmt.Errorf("write seed key %s: %w", SeedKeyParameter, err)
	}
	return key, nil
}

// ensureSecurityGroup makes the seed instances' security group, in the
// subnet's VPC, with no inbound rules (a new group allows all outbound
// traffic), and records the subnet and instance type on it for the
// launcher.
func (a *instanceAccountInit) ensureSecurityGroup(ctx context.Context, opts InstanceAccountOptions, t map[string]string) (string, error) {
	subnets, err := a.ec2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{SubnetIds: []string{opts.Subnet}})
	if err != nil {
		return "", fmt.Errorf("subnet %s: %w", opts.Subnet, err)
	}
	if len(subnets.Subnets) != 1 {
		return "", fmt.Errorf("subnet %s not found in %s", opts.Subnet, a.p.region)
	}
	vpc := aws.ToString(subnets.Subnets[0].VpcId)
	want := merge(t, map[string]string{tagRole: roleSeedInstance, tagSeedSubnet: opts.Subnet, tagSeedInstanceType: opts.InstanceType})

	sgs, err := a.ec2.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{Filters: []ec2types.Filter{
		tagFilter(v1alpha1.TagManagedBy, managedBy),
		tagFilter(v1alpha1.TagResource, seedInstanceOwner),
	}})
	if err != nil {
		return "", fmt.Errorf("seed instance security group: %w", err)
	}
	if len(sgs.SecurityGroups) > 1 {
		return "", fmt.Errorf("%d security groups are tagged %s=%s; delete all but one", len(sgs.SecurityGroups), v1alpha1.TagResource, seedInstanceOwner)
	}
	if len(sgs.SecurityGroups) == 0 {
		out, err := a.ec2.CreateSecurityGroup(ctx, &ec2.CreateSecurityGroupInput{
			GroupName:         aws.String(SeedInstanceName),
			Description:       aws.String("crucible seed instances: no inbound traffic"),
			VpcId:             aws.String(vpc),
			TagSpecifications: tagSpec(ec2types.ResourceTypeSecurityGroup, want, SeedInstanceName),
		})
		if err != nil {
			return "", fmt.Errorf("create security group %s in %s: %w", SeedInstanceName, vpc, err)
		}
		return aws.ToString(out.GroupId), nil
	}
	sg := sgs.SecurityGroups[0]
	if got := aws.ToString(sg.VpcId); got != vpc {
		return "", fmt.Errorf("the seed instance security group %s is in %s, but subnet %s is in %s: delete the group to move seeds to another VPC",
			aws.ToString(sg.GroupId), got, opts.Subnet, vpc)
	}
	have := ec2TagMap(sg.Tags)
	stale := map[string]string{}
	for k, v := range want {
		if have[k] != v {
			stale[k] = v
		}
	}
	if len(stale) > 0 {
		if _, err := a.ec2.CreateTags(ctx, &ec2.CreateTagsInput{Resources: []string{aws.ToString(sg.GroupId)}, Tags: ec2Tags(stale)}); err != nil {
			return "", fmt.Errorf("tag security group %s: %w", aws.ToString(sg.GroupId), err)
		}
	}
	return aws.ToString(sg.GroupId), nil
}

// launcherPolicy is all the hub can do in the workload account: launch
// one of the seed AMIs, as the seed instance's type, with the seed
// instance profile, in the seed subnet and security group, with no key
// pair, IMDSv2 only and crucible's tags; tag only what it launches, as
// it launches it; terminate only seed instances; and describe. The seed
// AMI only ever reads its user data as a payload, so the most the hub can
// do with the seed's role is ask it for a cluster, as with a seed
// function.
func (a *instanceAccountInit) launcherPolicy(opts InstanceAccountOptions, sg, profileARN, roleARN string) string {
	pa, region, acct := a.p.partition, a.p.region, a.p.account
	ec2ARN := func(res string) string { return fmt.Sprintf("arn:%s:ec2:%s:%s:%s", pa, region, acct, res) }
	from := make([]string, 0, len(opts.AMIs)+3)
	for _, ami := range opts.AMIs {
		from = append(from, fmt.Sprintf("arn:%s:ec2:%s::image/%s", pa, region, ami))
	}
	slices.Sort(from)
	from = append(from, ec2ARN("subnet/"+opts.Subnet), ec2ARN("security-group/"+sg), ec2ARN("volume/*"))
	seedTags := map[string]any{
		"aws:ResourceTag/" + v1alpha1.TagManagedBy: managedBy,
		"aws:ResourceTag/" + tagRole:               roleSeedInstance,
	}
	return policy(
		statement{
			Sid:      "LaunchSeed",
			Effect:   allow,
			Action:   actRunInstances,
			Resource: ec2ARN("instance/*"),
			Condition: map[string]any{stringEquals: map[string]any{
				"ec2:InstanceProfile":                     profileARN,
				"ec2:InstanceType":                        opts.InstanceType,
				"ec2:MetadataHttpTokens":                  "required",
				"aws:RequestTag/" + v1alpha1.TagManagedBy: managedBy,
				"aws:RequestTag/" + tagRole:               roleSeedInstance,
			}},
		},
		statement{
			Sid:      "LaunchSeedFrom",
			Effect:   allow,
			Action:   actRunInstances,
			Resource: from,
		},
		statement{
			// The instance's interface, which must be in the seed subnet, so
			// the hub can't move the seed elsewhere with an interface of
			// its choosing.
			Sid:      "LaunchSeedInterface",
			Effect:   allow,
			Action:   actRunInstances,
			Resource: ec2ARN("network-interface/*"),
			Condition: map[string]any{stringEquals: map[string]any{
				"ec2:Subnet": ec2ARN("subnet/" + opts.Subnet),
			}},
		},
		statement{
			Sid:      "TagSeedAtLaunch",
			Effect:   allow,
			Action:   ec2CreateTags,
			Resource: []string{ec2ARN("instance/*"), ec2ARN("volume/*")},
			Condition: map[string]any{stringEquals: map[string]any{
				keyCreateAction: "RunInstances",
			}},
		},
		statement{
			Sid:       "PassSeedRole",
			Effect:    allow,
			Action:    actPassRole,
			Resource:  roleARN,
			Condition: map[string]any{stringEquals: map[string]any{"iam:PassedToService": a.p.servicePrincipal("ec2")}},
		},
		statement{
			Sid:       "TerminateSeed",
			Effect:    allow,
			Action:    actTerminateInstances,
			Resource:  ec2ARN("instance/*"),
			Condition: map[string]any{stringEquals: seedTags},
		},
		statement{
			Sid:      "Describe",
			Effect:   allow,
			Action:   []string{actDescribeInstances, actDescribeSecurityGroups},
			Resource: "*",
		},
	).String()
}

func owned(t map[string]string, owner string) bool {
	return t[v1alpha1.TagManagedBy] == managedBy && t[v1alpha1.TagResource] == owner
}

func ssmTags(m map[string]string) []ssmtypes.Tag {
	out := make([]ssmtypes.Tag, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, ssmtypes.Tag{Key: aws.String(k), Value: aws.String(m[k])})
	}
	return out
}
