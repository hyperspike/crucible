package aws

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// fakeFunctions is Lambda's function management, for one account.
type fakeFunctions struct {
	mu          sync.Mutex
	fns         map[string]*lambda.GetFunctionOutput
	concurrency map[string]int32
	policies    map[string]map[string]string // function -> sid -> principal
	// pending makes GetFunctionConfiguration report an update in progress
	// this many times.
	pending int
	updates []string
}

func newFakeFunctions() *fakeFunctions {
	return &fakeFunctions{
		fns:         map[string]*lambda.GetFunctionOutput{},
		concurrency: map[string]int32{},
		policies:    map[string]map[string]string{},
	}
}

func (f *fakeFunctions) GetFunction(_ context.Context, in *lambda.GetFunctionInput, _ ...func(*lambda.Options)) (*lambda.GetFunctionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn, ok := f.fns[*in.FunctionName]
	if !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	cp := *fn
	conf := *fn.Configuration
	conf.Environment = &lambdatypes.EnvironmentResponse{Variables: maps.Clone(fn.Configuration.Environment.Variables)}
	cp.Configuration = &conf
	return &cp, nil
}

func (f *fakeFunctions) GetFunctionConfiguration(_ context.Context, in *lambda.GetFunctionConfigurationInput, _ ...func(*lambda.Options)) (*lambda.GetFunctionConfigurationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.fns[*in.FunctionName]; !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	out := &lambda.GetFunctionConfigurationOutput{State: lambdatypes.StateActive, LastUpdateStatus: lambdatypes.LastUpdateStatusSuccessful}
	if f.pending > 0 {
		f.pending--
		out.LastUpdateStatus = lambdatypes.LastUpdateStatusInProgress
	}
	return out, nil
}

func (f *fakeFunctions) CreateFunction(_ context.Context, in *lambda.CreateFunctionInput, _ ...func(*lambda.Options)) (*lambda.CreateFunctionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.fns[*in.FunctionName]; ok {
		return nil, apiErr("ResourceConflictException")
	}
	arn := "arn:aws:lambda:us-east-1:111111111111:function:" + *in.FunctionName
	f.fns[*in.FunctionName] = &lambda.GetFunctionOutput{
		Configuration: &lambdatypes.FunctionConfiguration{
			FunctionArn: aws.String(arn), Role: in.Role, Timeout: in.Timeout, MemorySize: in.MemorySize,
			PackageType: in.PackageType,
			Environment: &lambdatypes.EnvironmentResponse{Variables: maps.Clone(in.Environment.Variables)},
		},
		Code: &lambdatypes.FunctionCodeLocation{ImageUri: in.Code.ImageUri},
		Tags: maps.Clone(in.Tags),
	}
	f.updates = append(f.updates, "create")
	return &lambda.CreateFunctionOutput{FunctionArn: aws.String(arn)}, nil
}

func (f *fakeFunctions) UpdateFunctionConfiguration(_ context.Context, in *lambda.UpdateFunctionConfigurationInput, _ ...func(*lambda.Options)) (*lambda.UpdateFunctionConfigurationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.fns[*in.FunctionName].Configuration
	c.Role, c.Timeout, c.MemorySize = in.Role, in.Timeout, in.MemorySize
	c.Environment = &lambdatypes.EnvironmentResponse{Variables: maps.Clone(in.Environment.Variables)}
	f.updates = append(f.updates, "configuration")
	return &lambda.UpdateFunctionConfigurationOutput{}, nil
}

func (f *fakeFunctions) UpdateFunctionCode(_ context.Context, in *lambda.UpdateFunctionCodeInput, _ ...func(*lambda.Options)) (*lambda.UpdateFunctionCodeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fns[*in.FunctionName].Code.ImageUri = in.ImageUri
	f.updates = append(f.updates, "code")
	return &lambda.UpdateFunctionCodeOutput{}, nil
}

func (f *fakeFunctions) PutFunctionConcurrency(_ context.Context, in *lambda.PutFunctionConcurrencyInput, _ ...func(*lambda.Options)) (*lambda.PutFunctionConcurrencyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.concurrency[*in.FunctionName] = *in.ReservedConcurrentExecutions
	return &lambda.PutFunctionConcurrencyOutput{}, nil
}

func (f *fakeFunctions) GetPolicy(_ context.Context, in *lambda.GetPolicyInput, _ ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sids := f.policies[*in.FunctionName]
	if len(sids) == 0 {
		return nil, apiErr("ResourceNotFoundException")
	}
	var doc struct{ Statement []map[string]any }
	for sid, principal := range sids {
		doc.Statement = append(doc.Statement, map[string]any{
			"Sid": sid, "Effect": "Allow", "Principal": map[string]string{"AWS": principal}, "Action": "lambda:InvokeFunction",
		})
	}
	b, _ := json.Marshal(doc)
	return &lambda.GetPolicyOutput{Policy: aws.String(string(b))}, nil
}

func (f *fakeFunctions) AddPermission(_ context.Context, in *lambda.AddPermissionInput, _ ...func(*lambda.Options)) (*lambda.AddPermissionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.policies[*in.FunctionName] == nil {
		f.policies[*in.FunctionName] = map[string]string{}
	}
	if _, ok := f.policies[*in.FunctionName][*in.StatementId]; ok {
		return nil, apiErr("ResourceConflictException")
	}
	f.policies[*in.FunctionName][*in.StatementId] = *in.Principal
	return &lambda.AddPermissionOutput{}, nil
}

func (f *fakeFunctions) RemovePermission(_ context.Context, in *lambda.RemovePermissionInput, _ ...func(*lambda.Options)) (*lambda.RemovePermissionOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.policies[*in.FunctionName], *in.StatementId)
	return &lambda.RemovePermissionOutput{}, nil
}

const (
	testImage   = "111111111111.dkr.ecr.us-east-1.amazonaws.com/crucible-seed:v1"
	testHubRole = "arn:aws:iam::333333333333:role/crucible-hub-id-crucible-operator"
)

func testAccountInit(f *fakeAWS, fns *fakeFunctions) *accountInit {
	return &accountInit{p: f.provider(), lambda: fns}
}

func testAccountOptions() AccountOptions {
	return AccountOptions{Region: testRegion, Image: testImage, HubRole: testHubRole}
}

// TestInitAccount: a first run makes the role, the function with a seed
// key, reserved concurrency and the hub's permission; a second run
// changes nothing and keeps the key.
func TestInitAccount(t *testing.T) {
	ctx := context.Background()
	f, fns := newFakeAWS(), newFakeFunctions()
	res, err := testAccountInit(f, fns).run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}

	role := f.iam.roles[DefaultSeedFunction]
	if role == nil {
		t.Fatal("no seed role")
	}
	if !strings.Contains(*role.role.AssumeRolePolicyDocument, "lambda.amazonaws.com") {
		t.Errorf("the role trusts %s", *role.role.AssumeRolePolicyDocument)
	}
	doc := role.inline[seedPolicyName]
	for _, want := range []string{`"eks:*"`, `"arn:aws:iam::111111111111:role/crucible-*"`, `"iam:PassRole"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("seed policy lacks %s", want)
		}
	}

	fn := fns.fns[DefaultSeedFunction]
	c := fn.Configuration
	if *c.Timeout != 900 || *c.Role != res.RoleARN || *fn.Code.ImageUri != testImage {
		t.Errorf("function %+v", c)
	}
	key, err := seed.ParseSeedKey(c.Environment.Variables[seed.SeedKeyEnv])
	if err != nil {
		t.Fatal(err)
	}
	if key.PublicKey() != res.PublicKey {
		t.Error("the public key printed isn't the function's")
	}
	if fns.concurrency[DefaultSeedFunction] != 1 {
		t.Errorf("reserved concurrency %d", fns.concurrency[DefaultSeedFunction])
	}
	if got := fns.policies[DefaultSeedFunction][hubStatementID]; got != testHubRole {
		t.Errorf("the hub's permission names %q", got)
	}
	if !strings.Contains(res.HubPolicy, res.FunctionARN) || !strings.Contains(res.HubPolicy, "lambda:InvokeFunction") {
		t.Errorf("hub policy %s", res.HubPolicy)
	}

	// Again, with nothing to change.
	fns.updates = nil
	again, err := testAccountInit(f, fns).run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	if again.PublicKey != res.PublicKey {
		t.Error("running again changed the seed key: every Seed's publicKey would break")
	}
	if len(fns.updates) != 0 {
		t.Errorf("running again made updates %v", fns.updates)
	}
}

// TestInitAccountUpdates: a new image, memory or hub are applied in place,
// after waiting out an update in progress; the key stays.
func TestInitAccountUpdates(t *testing.T) {
	ctx := context.Background()
	f, fns := newFakeAWS(), newFakeFunctions()
	res, err := testAccountInit(f, fns).run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	opts := testAccountOptions()
	opts.Image = strings.Replace(testImage, ":v1", ":v2", 1)
	opts.MemoryMB = 2048
	opts.HubRole = "arn:aws:iam::444444444444:role/crucible-hub2-id-crucible-operator"
	fns.updates, fns.pending = nil, 2
	again, err := testAccountInit(f, fns).run(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if again.PublicKey != res.PublicKey {
		t.Error("the seed key changed")
	}
	fn := fns.fns[DefaultSeedFunction]
	if *fn.Code.ImageUri != opts.Image || *fn.Configuration.MemorySize != 2048 {
		t.Errorf("function not updated: image %s, memory %d", *fn.Code.ImageUri, *fn.Configuration.MemorySize)
	}
	if got := fns.updates; len(got) != 2 || got[0] != "code" || got[1] != "configuration" {
		t.Errorf("updates %v", got)
	}
	if got := fns.policies[DefaultSeedFunction]; len(got) != 1 || got[hubStatementID] != opts.HubRole {
		t.Errorf("function policy %v: only the new hub may invoke it", got)
	}
}

func TestInitAccountRefuses(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		mutate func(*AccountOptions, *fakeFunctions)
		want   string
	}{
		"an image in another account": {
			mutate: func(o *AccountOptions, _ *fakeFunctions) {
				o.Image = "999999999999.dkr.ecr.us-east-1.amazonaws.com/crucible-seed:v1"
			},
			want: "this account's ECR",
		},
		"an image outside ECR": {
			mutate: func(o *AccountOptions, _ *fakeFunctions) { o.Image = "ghcr.io/hyperspike/crucible-seed:v1" },
			want:   "this account's ECR",
		},
		"a hub that isn't a role": {
			mutate: func(o *AccountOptions, _ *fakeFunctions) { o.HubRole = "arn:aws:iam::333333333333:user/me" },
			want:   "not an IAM role",
		},
		"a function crucible didn't make": {
			mutate: func(_ *AccountOptions, fns *fakeFunctions) {
				fns.fns[DefaultSeedFunction] = &lambda.GetFunctionOutput{
					Configuration: &lambdatypes.FunctionConfiguration{Environment: &lambdatypes.EnvironmentResponse{}},
					Tags:          map[string]string{"team": "other"},
				}
			},
			want: "will not adopt",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, fns := newFakeAWS(), newFakeFunctions()
			opts := testAccountOptions()
			tc.mutate(&opts, fns)
			_, err := testAccountInit(f, fns).run(ctx, opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
	// A role of the seed's name that crucible didn't make isn't adopted.
	f := newFakeAWS()
	f.iam.roles[DefaultSeedFunction] = &fakeRole{inline: map[string]string{}}
	f.iam.roles[DefaultSeedFunction].role.RoleName = aws.String(DefaultSeedFunction)
	if _, err := testAccountInit(f, newFakeFunctions()).run(ctx, testAccountOptions()); err == nil ||
		!strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("an untagged role: %v", err)
	}
}

func TestCiliumENIPolicy(t *testing.T) {
	p := testProvider()
	doc, err := p.builtinPolicy(v1alpha1.AWSPolicyCiliumENI, "prod", testRegion)
	if err != nil {
		t.Fatal(err)
	}
	var parsed policyDoc
	if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"ec2:CreateNetworkInterface"`, `"ec2:AssignPrivateIpAddresses"`, `"ec2:DescribeInstanceTypes"`,
		`"arn:aws:ec2:us-east-1:111111111111:network-interface/*"`,
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("policy lacks %s", want)
		}
	}
}
