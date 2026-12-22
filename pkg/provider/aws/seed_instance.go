package aws

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// A seed instance (method Instance) is an EC2 instance from the seed AMI
// that runs `crucible seed --ec2` once. `crucible account init aws
// --method Instance` sets up what it needs in the workload account; these
// are the names it gives them.
const (
	// SeedInstanceName names the seed instance's role, its instance
	// profile and its security group.
	SeedInstanceName = "crucible-seed-instance"
	// SeedLauncherRole is the role in the workload account that the hub
	// assumes to launch seed instances, and do nothing else.
	SeedLauncherRole = "crucible-seed-launcher"
	// SeedKeyParameter is the SSM parameter, a SecureString, holding the
	// seed instance's private key. Only the seed instance's role (and the
	// account's administrators) can read it.
	SeedKeyParameter = "/crucible/seed-instance/key"
	// DefaultSeedInstanceType is the seed instance's type. The seed is one
	// Go process that calls APIs and applies manifests.
	DefaultSeedInstanceType = "t3.small"

	// seedInstanceOwner is the TagResource value of what account init
	// makes for seed instances.
	seedInstanceOwner = "SeedInstance/" + SeedInstanceName
	// roleSeedInstance is the tagRole value on seed instances and their
	// security group.
	roleSeedInstance = "seed-instance"
	// tagSeedLaunch marks a seed instance with its seed.LaunchKey, so the
	// launcher finds it again.
	tagSeedLaunch = "crucible.hyperspike.io/seed-launch"
	// The seed tags its own instance with its outcome when it finishes,
	// and a failure with the error, cut to what a tag value holds.
	tagSeedOutcome   = "crucible.hyperspike.io/seed-outcome"
	tagSeedError     = "crucible.hyperspike.io/seed-error"
	outcomeSucceeded = "succeeded"
	outcomeFailed    = "failed"
	// Account init records the seed instance's subnet and type on its
	// security group, where the launcher, which can only describe it,
	// reads them. The launcher role's policy allows only these values,
	// whatever the tags say.
	tagSeedSubnet       = "crucible.hyperspike.io/seed-subnet"
	tagSeedInstanceType = "crucible.hyperspike.io/seed-instance-type"

	// maxUserData is the most user data EC2 takes, before base64.
	maxUserData = 16 * 1024
)

// seedEC2API is what the launcher calls, as the launcher role.
type seedEC2API interface {
	DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	RunInstances(context.Context, *ec2.RunInstancesInput, ...func(*ec2.Options)) (*ec2.RunInstancesOutput, error)
	TerminateInstances(context.Context, *ec2.TerminateInstancesInput, ...func(*ec2.Options)) (*ec2.TerminateInstancesOutput, error)
}

// launchInstance launches the Seed's seed instance from spec.image, with
// the payload as its user data, and returns its ID. If one already runs
// this launch, it returns that one.
func (l *Launcher) launchInstance(ctx context.Context, s *v1alpha1.Seed, p seed.Payload) (string, error) {
	if s.Spec.Image == "" {
		return "", errors.New("spec.image is required for method Instance: the seed AMI's ID")
	}
	if s.Spec.PublicKey == "" {
		// The user data can be read back by anyone in the workload account
		// who can describe the instance's attributes, and by anything on
		// it, so the agent's key must be sealed.
		return "", errors.New("spec.publicKey is required for method Instance on AWS: " +
			"the seed's public key, as `crucible account init aws --method Instance` printed it")
	}
	ud, err := instanceUserData(p)
	if err != nil {
		return "", err
	}
	c := l.newEC2(l.region)
	key := string(seed.LaunchKey(s))
	if i, err := l.findInstance(ctx, c, key); err != nil || i != nil {
		if i != nil {
			return aws.ToString(i.InstanceId), nil
		}
		return "", err
	}
	sg, err := seedSecurityGroup(ctx, c)
	if err != nil {
		return "", err
	}
	sgTags := ec2TagMap(sg.Tags)
	subnet, instanceType := sgTags[tagSeedSubnet], sgTags[tagSeedInstanceType]
	if subnet == "" || instanceType == "" {
		return "", fmt.Errorf("security group %s lacks the %s and %s tags `crucible account init` gives it; run it again",
			aws.ToString(sg.GroupId), tagSeedSubnet, tagSeedInstanceType)
	}
	t := map[string]string{
		v1alpha1.TagManagedBy: managedBy,
		v1alpha1.TagResource:  "Seed/" + s.Namespace + "/" + s.Name,
		v1alpha1.TagCluster:   s.Spec.Cluster,
		tagRole:               roleSeedInstance,
		tagSeedLaunch:         key,
	}
	out, err := c.RunInstances(ctx, &ec2.RunInstancesInput{
		ImageId:            aws.String(s.Spec.Image),
		InstanceType:       ec2types.InstanceType(instanceType),
		MinCount:           aws.Int32(1),
		MaxCount:           aws.Int32(1),
		SubnetId:           aws.String(subnet),
		SecurityGroupIds:   []string{aws.ToString(sg.GroupId)},
		IamInstanceProfile: &ec2types.IamInstanceProfileSpecification{Name: aws.String(SeedInstanceName)},
		UserData:           aws.String(ud),
		// The seed reads its user data with IMDSv2 only, and no one else
		// on the instance needs the metadata service.
		MetadataOptions: &ec2types.InstanceMetadataOptionsRequest{
			HttpTokens:              ec2types.HttpTokensStateRequired,
			HttpEndpoint:            ec2types.InstanceMetadataEndpointStateEnabled,
			HttpPutResponseHopLimit: aws.Int32(1),
		},
		// Stopping a seed (as by a shutdown inside it) keeps it for
		// inspection; the hub terminates it once the seed has succeeded.
		InstanceInitiatedShutdownBehavior: ec2types.ShutdownBehaviorStop,
		// The same launch key twice is one instance, even if two
		// reconciles race past findInstance.
		ClientToken: aws.String(key),
		TagSpecifications: []ec2types.TagSpecification{
			{ResourceType: ec2types.ResourceTypeInstance, Tags: ec2Tags(merge(t, map[string]string{tagName: seedInstanceTagName(s.Spec.Cluster)}))},
			{ResourceType: ec2types.ResourceTypeVolume, Tags: ec2Tags(t)},
		},
	})
	if err != nil {
		return "", fmt.Errorf("launch the seed instance (is %s one of the AMIs `crucible account init` allowed?): %w", s.Spec.Image, err)
	}
	if len(out.Instances) == 0 {
		return "", errors.New("RunInstances returned no instance")
	}
	return aws.ToString(out.Instances[0].InstanceId), nil
}

// seedInstanceTagName is the seed instance's Name tag.
func seedInstanceTagName(cluster string) string { return limitName("crucible-seed-"+cluster, 255) }

// instanceUserData is the payload, gzipped (EC2 takes 16 KiB of user
// data, and manifests compress well) and base64-encoded, as RunInstances
// takes it.
func instanceUserData(p seed.Payload) (string, error) {
	raw, err := p.Marshal()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	if buf.Len() > maxUserData {
		return "", fmt.Errorf("the seed's user data is %d bytes gzipped, but EC2 takes at most %d", buf.Len(), maxUserData)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// readUserData undoes instanceUserData, after IMDS has decoded the base64.
func readUserData(raw []byte) ([]byte, error) {
	if !bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		return raw, nil
	}
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("user data: %w", err)
	}
	defer func() { _ = zr.Close() }()
	b, err := io.ReadAll(io.LimitReader(zr, 1<<24))
	if err != nil {
		return nil, fmt.Errorf("user data: %w", err)
	}
	return b, nil
}

// seedSecurityGroup is the security group account init made for seed
// instances.
func seedSecurityGroup(ctx context.Context, c seedEC2API) (*ec2types.SecurityGroup, error) {
	out, err := c.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{Filters: []ec2types.Filter{
		tagFilter(v1alpha1.TagManagedBy, managedBy),
		tagFilter(v1alpha1.TagResource, seedInstanceOwner),
	}})
	if err != nil {
		return nil, fmt.Errorf("find the seed instance's security group: %w", err)
	}
	switch len(out.SecurityGroups) {
	case 0:
		return nil, errors.New("this account has no seed instance security group: run `crucible account init aws --method Instance` in it")
	case 1:
		return &out.SecurityGroups[0], nil
	}
	return nil, fmt.Errorf("%d security groups are tagged %s=%s; there should be one", len(out.SecurityGroups), v1alpha1.TagResource, seedInstanceOwner)
}

// findInstance is the live seed instance with the launch key, or nil.
func (l *Launcher) findInstance(ctx context.Context, c seedEC2API, key string) (*ec2types.Instance, error) {
	out, err := c.DescribeInstances(ctx, &ec2.DescribeInstancesInput{Filters: []ec2types.Filter{
		tagFilter(v1alpha1.TagManagedBy, managedBy),
		tagFilter(tagSeedLaunch, key),
		{Name: aws.String("instance-state-name"), Values: []string{"pending", "running", "stopping", "stopped"}},
	}})
	if err != nil {
		return nil, fmt.Errorf("find the seed instance: %w", err)
	}
	for _, r := range out.Reservations {
		for i := range r.Instances {
			return &r.Instances[i], nil
		}
	}
	return nil, nil
}

// pollInstance reads the outcome the seed tagged its instance with. An
// instance that's gone is lost, and the hub launches another.
func (l *Launcher) pollInstance(ctx context.Context, s *v1alpha1.Seed) (seed.LaunchState, string, error) {
	id := s.Status.LaunchID
	if id == "" {
		return seed.LaunchLost, "", nil
	}
	out, err := l.newEC2(l.region).DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{id}})
	if isCode(err, "InvalidInstanceID.NotFound") {
		return seed.LaunchLost, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("seed instance %s: %w", id, err)
	}
	var inst *ec2types.Instance
	for _, r := range out.Reservations {
		for i := range r.Instances {
			inst = &r.Instances[i]
		}
	}
	if inst == nil || inst.State == nil {
		return seed.LaunchLost, "", nil
	}
	state, msg := l.instanceState(inst)
	return state, msg, nil
}

func (l *Launcher) instanceState(i *ec2types.Instance) (seed.LaunchState, string) {
	t := ec2TagMap(i.Tags)
	failed := func(why string) (seed.LaunchState, string) {
		return seed.LaunchFailed, fmt.Sprintf("seed instance %s %s; its console output (aws ec2 get-console-output) has the seed's log. "+
			"The hub leaves it for you to look at: terminate it when you're done", aws.ToString(i.InstanceId), why)
	}
	switch t[tagSeedOutcome] {
	case outcomeSucceeded:
		return seed.LaunchSucceeded, ""
	case outcomeFailed:
		if e := t[tagSeedError]; e != "" {
			return failed("failed: " + e)
		}
		return failed("failed")
	}
	switch i.State.Name {
	case ec2types.InstanceStateNameShuttingDown, ec2types.InstanceStateNameTerminated:
		return seed.LaunchLost, ""
	case ec2types.InstanceStateNameStopping, ec2types.InstanceStateNameStopped:
		return failed("stopped before the seed finished")
	}
	if i.LaunchTime != nil && l.now().Sub(*i.LaunchTime) > l.deadline {
		return failed(fmt.Sprintf("didn't finish within %s", l.deadline))
	}
	return seed.LaunchRunning, ""
}

// cleanupInstance terminates the launch's seed instance.
func (l *Launcher) cleanupInstance(ctx context.Context, s *v1alpha1.Seed) error {
	c := l.newEC2(l.region)
	var ids []string
	out, err := c.DescribeInstances(ctx, &ec2.DescribeInstancesInput{Filters: []ec2types.Filter{
		tagFilter(v1alpha1.TagManagedBy, managedBy),
		tagFilter(tagSeedLaunch, string(seed.LaunchKey(s))),
	}})
	if err != nil {
		return fmt.Errorf("find the seed instance: %w", err)
	}
	for _, r := range out.Reservations {
		for _, i := range r.Instances {
			if i.State != nil && i.State.Name != ec2types.InstanceStateNameTerminated {
				ids = append(ids, aws.ToString(i.InstanceId))
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	if _, err := c.TerminateInstances(ctx, &ec2.TerminateInstancesInput{InstanceIds: ids}); err != nil &&
		!isCode(err, "InvalidInstanceID.NotFound") {
		return fmt.Errorf("terminate seed instance %v: %w", ids, err)
	}
	return nil
}

// launcherRoleARN is the role the hub assumes to launch seed instances.
func launcherRoleARN(region, account string) string {
	return fmt.Sprintf("arn:%s:iam::%s:role/%s", partitionOfRegion(region), account, SeedLauncherRole)
}
