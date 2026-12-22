package aws

import (
	"context"
	"maps"
	"net/url"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// fakeProfiles is IAM's instance profiles.
type fakeProfiles struct {
	profiles map[string]*iamtypes.InstanceProfile
	calls    int
}

func (f *fakeProfiles) GetInstanceProfile(_ context.Context, in *iam.GetInstanceProfileInput, _ ...func(*iam.Options)) (*iam.GetInstanceProfileOutput, error) {
	p, ok := f.profiles[*in.InstanceProfileName]
	if !ok {
		return nil, apiErr("NoSuchEntity")
	}
	cp := *p
	return &iam.GetInstanceProfileOutput{InstanceProfile: &cp}, nil
}

func (f *fakeProfiles) CreateInstanceProfile(_ context.Context, in *iam.CreateInstanceProfileInput, _ ...func(*iam.Options)) (*iam.CreateInstanceProfileOutput, error) {
	f.calls++
	p := &iamtypes.InstanceProfile{InstanceProfileName: in.InstanceProfileName, Tags: in.Tags,
		Arn: aws.String("arn:aws:iam::111111111111:instance-profile/" + *in.InstanceProfileName)}
	f.profiles[*in.InstanceProfileName] = p
	return &iam.CreateInstanceProfileOutput{InstanceProfile: p}, nil
}

func (f *fakeProfiles) AddRoleToInstanceProfile(_ context.Context, in *iam.AddRoleToInstanceProfileInput, _ ...func(*iam.Options)) (*iam.AddRoleToInstanceProfileOutput, error) {
	f.calls++
	p := f.profiles[*in.InstanceProfileName]
	p.Roles = append(p.Roles, iamtypes.Role{RoleName: in.RoleName})
	return &iam.AddRoleToInstanceProfileOutput{}, nil
}

func (f *fakeProfiles) RemoveRoleFromInstanceProfile(_ context.Context, in *iam.RemoveRoleFromInstanceProfileInput, _ ...func(*iam.Options)) (*iam.RemoveRoleFromInstanceProfileOutput, error) {
	f.calls++
	p := f.profiles[*in.InstanceProfileName]
	var keep []iamtypes.Role
	for _, r := range p.Roles {
		if *r.RoleName != *in.RoleName {
			keep = append(keep, r)
		}
	}
	p.Roles = keep
	return &iam.RemoveRoleFromInstanceProfileOutput{}, nil
}

// fakeAccountEC2 is the subnet seed instances run in, and their security
// group.
type fakeAccountEC2 struct {
	sgs   []ec2types.SecurityGroup
	calls int
}

func (f *fakeAccountEC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	if len(in.SubnetIds) != 1 || in.SubnetIds[0] != testSeedSubnet {
		return nil, apiErr("InvalidSubnetID.NotFound")
	}
	return &ec2.DescribeSubnetsOutput{Subnets: []ec2types.Subnet{{SubnetId: aws.String(testSeedSubnet), VpcId: aws.String("vpc-seed")}}}, nil
}

func (f *fakeAccountEC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	out := &ec2.DescribeSecurityGroupsOutput{}
	for _, sg := range f.sgs {
		if matches(in.Filters, sg.Tags, "") {
			out.SecurityGroups = append(out.SecurityGroups, sg)
		}
	}
	return out, nil
}

func (f *fakeAccountEC2) CreateSecurityGroup(_ context.Context, in *ec2.CreateSecurityGroupInput, _ ...func(*ec2.Options)) (*ec2.CreateSecurityGroupOutput, error) {
	f.calls++
	f.sgs = append(f.sgs, ec2types.SecurityGroup{GroupId: aws.String(testSeedSG), GroupName: in.GroupName, VpcId: in.VpcId, Tags: tagsOf(in.TagSpecifications)})
	return &ec2.CreateSecurityGroupOutput{GroupId: aws.String(testSeedSG)}, nil
}

func (f *fakeAccountEC2) CreateTags(_ context.Context, in *ec2.CreateTagsInput, _ ...func(*ec2.Options)) (*ec2.CreateTagsOutput, error) {
	f.calls++
	m := ec2TagMap(f.sgs[0].Tags)
	maps.Copy(m, ec2TagMap(in.Tags))
	f.sgs[0].Tags = ec2Tags(m)
	return &ec2.CreateTagsOutput{}, nil
}

const testMedium = "t3.medium"

func instanceAccountOptions() InstanceAccountOptions {
	return InstanceAccountOptions{Region: testRegion, HubRole: testHubRole, AMIs: []string{testAMI}, Subnet: testSeedSubnet}
}

// TestInitInstanceAccount: account init makes the seed instance's role,
// profile, key and security group, and a launcher role only the hub can
// assume, which can launch only the seed. A second run changes nothing
// and keeps the key.
func TestInitInstanceAccount(t *testing.T) {
	ctx := context.Background()
	f := newFakeAWS()
	profiles := &fakeProfiles{profiles: map[string]*iamtypes.InstanceProfile{}}
	ec2c := &fakeAccountEC2{}
	params := &fakeSSM{params: map[string]string{}}
	a := &instanceAccountInit{p: f.provider(), profiles: profiles, ec2: ec2c, ssm: params}
	res, err := a.run(ctx, instanceAccountOptions())
	if err != nil {
		t.Fatal(err)
	}

	role := f.iam.roles[SeedInstanceName]
	if role == nil || !strings.Contains(*role.role.AssumeRolePolicyDocument, "ec2.amazonaws.com") {
		t.Fatalf("seed instance role %+v", role)
	}
	if !strings.Contains(role.inline["crucible-seed-key"], "parameter/crucible/seed-instance/key") || role.inline[seedPolicyName] == "" {
		t.Errorf("seed instance policies %v", role.inline)
	}
	p := profiles.profiles[SeedInstanceName]
	if p == nil || len(p.Roles) != 1 || *p.Roles[0].RoleName != SeedInstanceName {
		t.Fatalf("instance profile %+v", p)
	}
	key, err := seed.ParseSeedKey(params.params[SeedKeyParameter])
	if err != nil || key.PublicKey() != res.PublicKey {
		t.Fatalf("seed key: %v", err)
	}
	sg := ec2TagMap(ec2c.sgs[0].Tags)
	if aws.ToString(ec2c.sgs[0].VpcId) != "vpc-seed" || sg[tagSeedSubnet] != testSeedSubnet || sg[tagSeedInstanceType] != DefaultSeedInstanceType {
		t.Errorf("security group %+v", ec2c.sgs[0])
	}

	launcher := f.iam.roles[SeedLauncherRole]
	if launcher == nil {
		t.Fatal("no launcher role")
	}
	if trust, _ := url.QueryUnescape(*launcher.role.AssumeRolePolicyDocument); !strings.Contains(trust, testHubRole) {
		t.Errorf("the launcher role trusts %s", trust)
	}
	if !strings.Contains(res.HubPolicy, actAssumeRole) || !strings.Contains(res.HubPolicy, res.LauncherRoleARN) {
		t.Errorf("hub policy %s", res.HubPolicy)
	}
	checkLauncherPolicy(t, launcher.inline["crucible-seed-launcher"])

	calls := profiles.calls + ec2c.calls
	again, err := a.run(ctx, instanceAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	if again.PublicKey != res.PublicKey || profiles.calls+ec2c.calls != calls {
		t.Errorf("a second run changed things (%d calls) or the key", profiles.calls+ec2c.calls-calls)
	}

	// Moving seeds to another instance type retags the group.
	opts := instanceAccountOptions()
	opts.InstanceType = testMedium
	if _, err := a.run(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if got := ec2TagMap(ec2c.sgs[0].Tags)[tagSeedInstanceType]; got != testMedium {
		t.Errorf("instance type tag %q", got)
	}
}

// checkLauncherPolicy: the hub can launch the seed AMI as the seed, and
// nothing else.
func checkLauncherPolicy(t *testing.T, doc string) {
	t.Helper()
	const arn = "arn:aws:ec2:us-east-1:111111111111:"
	instance := map[string]string{
		"ec2:InstanceProfile":                     "arn:aws:iam::111111111111:instance-profile/" + SeedInstanceName,
		"ec2:InstanceType":                        DefaultSeedInstanceType,
		"ec2:MetadataHttpTokens":                  "required",
		"aws:RequestTag/" + v1alpha1.TagManagedBy: managedBy,
		"aws:RequestTag/" + tagRole:               roleSeedInstance,
	}
	with := func(k, v string) map[string]string {
		m := maps.Clone(instance)
		if v == "" {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	const run = actRunInstances
	for _, c := range []struct {
		name, action, resource string
		keys                   map[string]string
		want                   bool
	}{
		{"the seed", run, arn + "instance/*", instance, true},
		{"the seed AMI", run, "arn:aws:ec2:us-east-1::image/" + testAMI, nil, true},
		{"another AMI", run, "arn:aws:ec2:us-east-1::image/ami-0bad", nil, false},
		{"the seed subnet", run, arn + "subnet/" + testSeedSubnet, nil, true},
		{"another subnet", run, arn + "subnet/subnet-0bad", nil, false},
		{"the seed security group", run, arn + "security-group/" + testSeedSG, nil, true},
		{"another security group", run, arn + "security-group/sg-0bad", nil, false},
		{"a key pair", run, arn + "key-pair/mine", nil, false},
		{"its interface", run, arn + "network-interface/*", map[string]string{"ec2:Subnet": arn + "subnet/" + testSeedSubnet}, true},
		{"an interface elsewhere", run, arn + "network-interface/eni-1", map[string]string{"ec2:Subnet": arn + "subnet/subnet-0bad"}, false},
		{"a launch template", run, arn + "launch-template/lt-0", nil, false},
		{"another instance profile", run, arn + "instance/*", with("ec2:InstanceProfile", "arn:aws:iam::111111111111:instance-profile/admin"), false},
		{"no instance profile", run, arn + "instance/*", with("ec2:InstanceProfile", ""), false},
		{"a bigger instance", run, arn + "instance/*", with("ec2:InstanceType", "p5.48xlarge"), false},
		{"IMDSv1", run, arn + "instance/*", with("ec2:MetadataHttpTokens", "optional"), false},
		{"untagged", run, arn + "instance/*", with("aws:RequestTag/"+tagRole, ""), false},
		{"tag at launch", ec2CreateTags, arn + "instance/i-1", map[string]string{keyCreateAction: "RunInstances"}, true},
		{"tag afterwards", ec2CreateTags, arn + "instance/i-1", nil, false},
		{"pass the seed role", actPassRole, "arn:aws:iam::111111111111:role/" + SeedInstanceName,
			map[string]string{"iam:PassedToService": "ec2.amazonaws.com"}, true},
		{"pass another role", actPassRole, "arn:aws:iam::111111111111:role/admin",
			map[string]string{"iam:PassedToService": "ec2.amazonaws.com"}, false},
		{"terminate a seed", actTerminateInstances, arn + "instance/i-1",
			map[string]string{"aws:ResourceTag/" + v1alpha1.TagManagedBy: managedBy, "aws:ResourceTag/" + tagRole: roleSeedInstance}, true},
		{"terminate a node", actTerminateInstances, arn + "instance/i-2",
			map[string]string{"aws:ResourceTag/" + v1alpha1.TagManagedBy: managedBy}, false},
		{"read user data", "ec2:DescribeInstanceAttribute", arn + "instance/i-1", nil, false},
		{"change user data", "ec2:ModifyInstanceAttribute", arn + "instance/i-1", nil, false},
		{"describe", actDescribeInstances, "*", nil, true},
		{"read the seed key", "ssm:GetParameter", "arn:aws:ssm:us-east-1:111111111111:parameter" + SeedKeyParameter, nil, false},
	} {
		if got := allows(t, doc, c.action, c.resource, c.keys); got != c.want {
			t.Errorf("%s: allowed %v, want %v", c.name, got, c.want)
		}
	}
}

func TestInitInstanceAccountRefuses(t *testing.T) {
	ctx := context.Background()
	for name, mutate := range map[string]func(*InstanceAccountOptions){
		"no AMI":       func(o *InstanceAccountOptions) { o.AMIs = nil },
		"a bad AMI":    func(o *InstanceAccountOptions) { o.AMIs = []string{"ubuntu"} },
		"a bad subnet": func(o *InstanceAccountOptions) { o.Subnet = "vpc-1" },
		"a bad hub":    func(o *InstanceAccountOptions) { o.HubRole = "hub" },
	} {
		f := newFakeAWS()
		a := &instanceAccountInit{p: f.provider(), profiles: &fakeProfiles{profiles: map[string]*iamtypes.InstanceProfile{}},
			ec2: &fakeAccountEC2{}, ssm: &fakeSSM{params: map[string]string{}}}
		opts := instanceAccountOptions()
		mutate(&opts)
		if _, err := a.run(ctx, opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if len(f.iam.roles) != 0 {
			t.Errorf("%s: made roles", name)
		}
	}

	// An instance profile someone else made isn't adopted.
	f := newFakeAWS()
	profiles := &fakeProfiles{profiles: map[string]*iamtypes.InstanceProfile{
		SeedInstanceName: {InstanceProfileName: aws.String(SeedInstanceName)},
	}}
	a := &instanceAccountInit{p: f.provider(), profiles: profiles, ec2: &fakeAccountEC2{}, ssm: &fakeSSM{params: map[string]string{}}}
	if _, err := a.run(ctx, instanceAccountOptions()); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("an untagged instance profile: %v", err)
	}
}
