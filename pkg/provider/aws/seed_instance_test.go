package aws

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/fake"
	"hyperspike.io/crucible/pkg/seed"
)

const (
	testAMI         = "ami-0123456789abcdef0"
	testSeedSubnet  = "subnet-0aaa"
	testSeedSG      = "sg-0seed"
	testSeedPubKey  = "crucible-seed-public-1:abc"
	testInstanceID  = "i-0seed"
	testFakeCluster = "hub"
)

// fakeSeedEC2 is EC2 as the launcher role and a seed instance see it:
// security groups to read, and instances to launch, tag and terminate.
type fakeSeedEC2 struct {
	mu        sync.Mutex
	sgs       []ec2types.SecurityGroup
	instances map[string]*ec2types.Instance
	runs      []*ec2.RunInstancesInput
	next      int
}

func newFakeSeedEC2() *fakeSeedEC2 {
	return &fakeSeedEC2{
		sgs: []ec2types.SecurityGroup{{GroupId: aws.String(testSeedSG), Tags: ec2Tags(map[string]string{
			v1alpha1.TagManagedBy: managedBy, v1alpha1.TagResource: seedInstanceOwner,
			tagSeedSubnet: testSeedSubnet, tagSeedInstanceType: DefaultSeedInstanceType,
		})}},
		instances: map[string]*ec2types.Instance{},
	}
}

func (f *fakeSeedEC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeSecurityGroupsOutput{}
	for _, sg := range f.sgs {
		if matches(in.Filters, sg.Tags, "") {
			out.SecurityGroups = append(out.SecurityGroups, sg)
		}
	}
	return out, nil
}

func (f *fakeSeedEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeInstancesOutput{}
	for _, id := range in.InstanceIds {
		if _, ok := f.instances[id]; !ok {
			return nil, apiErr("InvalidInstanceID.NotFound")
		}
	}
	for _, id := range sortedKeys(mapKeys(f.instances)) {
		i := f.instances[id]
		if len(in.InstanceIds) > 0 && !slices.Contains(in.InstanceIds, id) {
			continue
		}
		ok := matches(in.Filters, i.Tags, "")
		for _, flt := range in.Filters {
			if aws.ToString(flt.Name) == "instance-state-name" && !slices.Contains(flt.Values, string(i.State.Name)) {
				ok = false
			}
		}
		if ok {
			cp := *i
			cp.Tags = slices.Clone(i.Tags)
			out.Reservations = append(out.Reservations, ec2types.Reservation{Instances: []ec2types.Instance{cp}})
		}
	}
	return out, nil
}

func (f *fakeSeedEC2) RunInstances(_ context.Context, in *ec2.RunInstancesInput, _ ...func(*ec2.Options)) (*ec2.RunInstancesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, in)
	f.next++
	now := time.Now()
	i := &ec2types.Instance{
		InstanceId: aws.String(fmt.Sprintf("i-%04d", f.next)), LaunchTime: &now,
		State: &ec2types.InstanceState{Name: ec2types.InstanceStateNamePending},
	}
	for _, ts := range in.TagSpecifications {
		if ts.ResourceType == ec2types.ResourceTypeInstance {
			i.Tags = ts.Tags
		}
	}
	f.instances[*i.InstanceId] = i
	return &ec2.RunInstancesOutput{Instances: []ec2types.Instance{*i}}, nil
}

func (f *fakeSeedEC2) TerminateInstances(_ context.Context, in *ec2.TerminateInstancesInput, _ ...func(*ec2.Options)) (*ec2.TerminateInstancesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range in.InstanceIds {
		f.instances[id].State = &ec2types.InstanceState{Name: ec2types.InstanceStateNameTerminated}
	}
	return &ec2.TerminateInstancesOutput{}, nil
}

func (f *fakeSeedEC2) CreateTags(_ context.Context, in *ec2.CreateTagsInput, _ ...func(*ec2.Options)) (*ec2.CreateTagsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range in.Resources {
		m := ec2TagMap(f.instances[id].Tags)
		maps.Copy(m, ec2TagMap(in.Tags))
		f.instances[id].Tags = ec2Tags(m)
	}
	return &ec2.CreateTagsOutput{}, nil
}

func (f *fakeSeedEC2) DeleteTags(_ context.Context, in *ec2.DeleteTagsInput, _ ...func(*ec2.Options)) (*ec2.DeleteTagsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range in.Resources {
		m := ec2TagMap(f.instances[id].Tags)
		for _, t := range in.Tags {
			delete(m, aws.ToString(t.Key))
		}
		f.instances[id].Tags = ec2Tags(m)
	}
	return &ec2.DeleteTagsOutput{}, nil
}

func (f *fakeSeedEC2) setState(id string, name ec2types.InstanceStateName) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances[id].State = &ec2types.InstanceState{Name: name}
}

func instanceLauncher(f *fakeSeedEC2) *Launcher {
	return &Launcher{
		accountID: workloadAccount, region: testRegion,
		newEC2:   func(string) seedEC2API { return f },
		deadline: time.Hour, now: time.Now,
	}
}

func instanceSeed() *v1alpha1.Seed {
	return &v1alpha1.Seed{
		Name: seedCluster, Namespace: testNamespace, UID: types.UID("uid-instance"),
		Spec: v1alpha1.SeedSpec{Method: v1alpha1.SeedInstance, Image: testAMI, PublicKey: testSeedPubKey, Cluster: seedCluster},
	}
}

// TestLaunchInstance: the launcher runs one seed instance per launch,
// as the launcher role's policy allows, with the payload as its user data.
func TestLaunchInstance(t *testing.T) {
	ctx := context.Background()
	f := newFakeSeedEC2()
	l := instanceLauncher(f)
	s := instanceSeed()
	p := seed.Payload{Cluster: seedCluster, Manifests: strings.Repeat("kind: Network\n", 2000)}

	id, err := l.Launch(ctx, s, p)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := l.Launch(ctx, s, p); err != nil || again != id || len(f.runs) != 1 {
		t.Fatalf("a second launch: %s, %v, %d runs", again, err, len(f.runs))
	}
	in := f.runs[0]
	if aws.ToString(in.ImageId) != testAMI || in.InstanceType != DefaultSeedInstanceType ||
		aws.ToString(in.SubnetId) != testSeedSubnet || !slices.Equal(in.SecurityGroupIds, []string{testSeedSG}) ||
		aws.ToString(in.IamInstanceProfile.Name) != SeedInstanceName || in.KeyName != nil ||
		in.MetadataOptions.HttpTokens != ec2types.HttpTokensStateRequired || aws.ToString(in.ClientToken) != string(s.UID) {
		t.Errorf("RunInstances: %+v", in)
	}
	tags := ec2TagMap(f.instances[id].Tags)
	if tags[tagRole] != roleSeedInstance || tags[tagSeedLaunch] != string(s.UID) || tags[v1alpha1.TagManagedBy] != managedBy {
		t.Errorf("instance tags %v", tags)
	}
	raw, err := base64.StdEncoding.DecodeString(aws.ToString(in.UserData))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > maxUserData {
		t.Errorf("user data is %d bytes", len(raw))
	}
	got, err := readUserData(raw)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := p.Marshal()
	if !bytes.Equal(got, want) {
		t.Error("the user data isn't the payload")
	}

	// A renewal is a launch of its own.
	s.Status.Phase = v1alpha1.SeedRenewing
	s.Status.AgentCertificate = &v1alpha1.SeedAgentCertificate{Renewals: 1}
	if renewal, err := l.Launch(ctx, s, p); err != nil || renewal == id {
		t.Errorf("renewal launched %s, %v", renewal, err)
	}
}

func TestLaunchInstanceRefuses(t *testing.T) {
	ctx := context.Background()
	f := newFakeSeedEC2()
	l := instanceLauncher(f)
	s := instanceSeed()
	s.Spec.PublicKey = ""
	if _, err := l.Launch(ctx, s, seed.Payload{}); err == nil || !strings.Contains(err.Error(), "publicKey is required") {
		t.Errorf("without a public key: %v", err)
	}
	f.sgs = nil
	if _, err := l.Launch(ctx, instanceSeed(), seed.Payload{}); err == nil || !strings.Contains(err.Error(), "account init") {
		t.Errorf("an account without account init: %v", err)
	}
	big := seed.Payload{Manifests: randomText(32 * 1024)}
	if _, err := l.Launch(ctx, instanceSeed(), big); err == nil || !strings.Contains(err.Error(), "at most") {
		t.Errorf("too big a payload: %v", err)
	}
	if len(f.runs) != 0 {
		t.Errorf("launched %d instances", len(f.runs))
	}
}

// randomText doesn't compress.
func randomText(n int) string {
	b := make([]byte, n)
	x := uint32(1)
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = 'a' + byte(x>>24)%26
	}
	return string(b)
}

// TestPollInstance: the hub reads the seed's outcome from its instance's
// tags, and terminates it once it has succeeded.
func TestPollInstance(t *testing.T) {
	ctx := context.Background()
	f := newFakeSeedEC2()
	l := instanceLauncher(f)
	s := instanceSeed()
	poll := func() (seed.LaunchState, string) {
		t.Helper()
		state, msg, err := l.Poll(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		return state, msg
	}
	if state, _ := poll(); state != seed.LaunchLost {
		t.Errorf("never launched: %s", state)
	}
	id, err := l.Launch(ctx, s, seed.Payload{})
	if err != nil {
		t.Fatal(err)
	}
	s.Status.LaunchID = id
	if state, _ := poll(); state != seed.LaunchRunning {
		t.Errorf("pending: %s", state)
	}
	f.setState(id, ec2types.InstanceStateNameStopped)
	if state, msg := poll(); state != seed.LaunchFailed || !strings.Contains(msg, "stopped") {
		t.Errorf("stopped: %s %s", state, msg)
	}
	f.setState(id, ec2types.InstanceStateNameRunning)
	l.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if state, msg := poll(); state != seed.LaunchFailed || !strings.Contains(msg, "didn't finish") {
		t.Errorf("late: %s %s", state, msg)
	}
	l.now = time.Now
	_, _ = f.CreateTags(ctx, &ec2.CreateTagsInput{Resources: []string{id},
		Tags: ec2Tags(map[string]string{tagSeedOutcome: outcomeFailed, tagSeedError: "network Network/main: boom"})})
	if state, msg := poll(); state != seed.LaunchFailed || !strings.Contains(msg, "boom") || !strings.Contains(msg, id) {
		t.Errorf("failed: %s %s", state, msg)
	}
	_, _ = f.CreateTags(ctx, &ec2.CreateTagsInput{Resources: []string{id},
		Tags: ec2Tags(map[string]string{tagSeedOutcome: outcomeSucceeded})})
	if state, _ := poll(); state != seed.LaunchSucceeded {
		t.Errorf("succeeded: %s", state)
	}

	// Someone else's instance, untagged, is left alone.
	f.instances["i-theirs"] = &ec2types.Instance{InstanceId: aws.String("i-theirs"),
		State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning}}
	if err := l.Cleanup(ctx, s); err != nil {
		t.Fatal(err)
	}
	if f.instances[id].State.Name != ec2types.InstanceStateNameTerminated ||
		f.instances["i-theirs"].State.Name != ec2types.InstanceStateNameRunning {
		t.Error("cleanup terminated the wrong instances")
	}
	if state, _ := poll(); state != seed.LaunchSucceeded {
		t.Errorf("a terminated instance that succeeded: %s", state)
	}
	f.setState(id, ec2types.InstanceStateNameTerminated)
	f.instances[id].Tags = nil
	if state, _ := poll(); state != seed.LaunchLost {
		t.Errorf("terminated without an outcome: %s", state)
	}
	if err := l.Cleanup(ctx, s); err != nil {
		t.Errorf("cleaning up twice: %v", err)
	}
}

// --- inside the seed instance ---

type fakeIMDS struct {
	userData []byte
	found    bool
}

func (f *fakeIMDS) GetUserData(context.Context, *imds.GetUserDataInput, ...func(*imds.Options)) (*imds.GetUserDataOutput, error) {
	if !f.found {
		return &imds.GetUserDataOutput{Content: io.NopCloser(strings.NewReader(""))}, nil
	}
	return &imds.GetUserDataOutput{Content: io.NopCloser(bytes.NewReader(f.userData))}, nil
}

func (f *fakeIMDS) GetInstanceIdentityDocument(context.Context, *imds.GetInstanceIdentityDocumentInput, ...func(*imds.Options)) (*imds.GetInstanceIdentityDocumentOutput, error) {
	out := &imds.GetInstanceIdentityDocumentOutput{}
	out.InstanceID, out.Region = testInstanceID, testRegion
	return out, nil
}

type fakeSSM struct {
	params map[string]string
	gets   int
}

func (f *fakeSSM) GetParameter(_ context.Context, in *ssm.GetParameterInput, _ ...func(*ssm.Options)) (*ssm.GetParameterOutput, error) {
	f.gets++
	v, ok := f.params[*in.Name]
	if !ok || !aws.ToBool(in.WithDecryption) {
		return nil, apiErr("ParameterNotFound")
	}
	return &ssm.GetParameterOutput{Parameter: &ssmtypes.Parameter{Value: aws.String(v)}}, nil
}

func (f *fakeSSM) PutParameter(_ context.Context, in *ssm.PutParameterInput, _ ...func(*ssm.Options)) (*ssm.PutParameterOutput, error) {
	if _, ok := f.params[*in.Name]; ok && !aws.ToBool(in.Overwrite) {
		return nil, apiErr("ParameterAlreadyExists")
	}
	if in.Type != ssmtypes.ParameterTypeSecureString {
		return nil, errors.New("the seed key must be a SecureString")
	}
	f.params[*in.Name] = *in.Value
	return &ssm.PutParameterOutput{}, nil
}

func gzipped(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestSeedInstanceRun: the seed instance runs the payload in its user
// data with the seed key from SSM, tags itself with the outcome, and
// doesn't run again once it has succeeded.
func TestSeedInstanceRun(t *testing.T) {
	ctx := context.Background()
	manifests, err := os.ReadFile("../../../examples/fake/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	key, err := seed.GenerateSeedKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := seed.Payload{Cluster: testFakeCluster, Manifests: string(manifests)}.Marshal()

	f := newFakeSeedEC2()
	f.instances[testInstanceID] = &ec2types.Instance{InstanceId: aws.String(testInstanceID),
		State: &ec2types.InstanceState{Name: ec2types.InstanceStateNameRunning}}
	params := &fakeSSM{params: map[string]string{SeedKeyParameter: key.String()}}
	si := &SeedInstance{IMDS: &fakeIMDS{userData: gzipped(t, raw), found: true}, EC2: f, SSM: params}
	cloud := fake.NewCloud()
	opts := seed.Options{
		Provider: func(context.Context, *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return fake.New(cloud), nil
		},
		PollInterval: time.Millisecond, Timeout: 5 * time.Second, Log: logr.Discard(),
	}
	if err := si.Run(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if got := ec2TagMap(f.instances[testInstanceID].Tags)[tagSeedOutcome]; got != outcomeSucceeded || cloud.Len() == 0 || params.gets != 1 {
		t.Fatalf("outcome %q, %d resources, %d key reads", got, cloud.Len(), params.gets)
	}
	if err := si.Run(ctx, opts); err != nil || params.gets != 1 {
		t.Errorf("ran again after succeeding: %v, %d key reads", err, params.gets)
	}

	// A seed that fails says why on its instance, and runs again.
	f.instances[testInstanceID].Tags = nil
	bad, _ := seed.Payload{Cluster: "nowhere", Manifests: string(manifests)}.Marshal()
	si.IMDS = &fakeIMDS{userData: bad, found: true}
	if err := si.Run(ctx, opts); err == nil {
		t.Fatal("a bad payload succeeded")
	}
	tags := ec2TagMap(f.instances[testInstanceID].Tags)
	if tags[tagSeedOutcome] != outcomeFailed || !strings.Contains(tags[tagSeedError], "nowhere") {
		t.Errorf("failure tags %v", tags)
	}
	si.IMDS = &fakeIMDS{userData: raw, found: true}
	if err := si.Run(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if tags := ec2TagMap(f.instances[testInstanceID].Tags); tags[tagSeedOutcome] != outcomeSucceeded || tags[tagSeedError] != "" {
		t.Errorf("after a retry: %v", tags)
	}

	// Without user data, as on the instance the AMI is built on, there's
	// nothing to do, and nothing is called.
	empty := &SeedInstance{IMDS: &fakeIMDS{}}
	if err := empty.Run(ctx, opts); err != nil {
		t.Errorf("no user data: %v", err)
	}
}

func TestTagValue(t *testing.T) {
	long := strings.Repeat("é", 300)
	if got := tagValue(long); len([]rune(got)) != 256 {
		t.Errorf("%d characters", len([]rune(got)))
	}
	if tagValue("short") != "short" {
		t.Error("changed a short value")
	}
}
