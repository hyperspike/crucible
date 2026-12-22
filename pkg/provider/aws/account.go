package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// Seed function settings `crucible account init` applies.
const (
	// DefaultSeedFunction is the seed function's name, and its role's.
	DefaultSeedFunction = "crucible-seed"
	// seedTimeout is Lambda's maximum, 15 minutes.
	seedTimeout = 900
	// defaultSeedMemory is enough for the seed's clients and the manifests
	// it applies.
	defaultSeedMemory = 1024
	// hubStatementID is the function policy statement that lets the hub
	// invoke the function.
	hubStatementID = "crucible-hub"
	// seedPolicyName is the seed role's inline policy.
	seedPolicyName = "crucible-seed"
)

type accountLambdaAPI interface {
	GetFunction(context.Context, *lambda.GetFunctionInput, ...func(*lambda.Options)) (*lambda.GetFunctionOutput, error)
	GetFunctionConfiguration(context.Context, *lambda.GetFunctionConfigurationInput, ...func(*lambda.Options)) (*lambda.GetFunctionConfigurationOutput, error)
	CreateFunction(context.Context, *lambda.CreateFunctionInput, ...func(*lambda.Options)) (*lambda.CreateFunctionOutput, error)
	UpdateFunctionConfiguration(context.Context, *lambda.UpdateFunctionConfigurationInput, ...func(*lambda.Options)) (*lambda.UpdateFunctionConfigurationOutput, error)
	UpdateFunctionCode(context.Context, *lambda.UpdateFunctionCodeInput, ...func(*lambda.Options)) (*lambda.UpdateFunctionCodeOutput, error)
	PutFunctionConcurrency(context.Context, *lambda.PutFunctionConcurrencyInput, ...func(*lambda.Options)) (*lambda.PutFunctionConcurrencyOutput, error)
	GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error)
	AddPermission(context.Context, *lambda.AddPermissionInput, ...func(*lambda.Options)) (*lambda.AddPermissionOutput, error)
	RemovePermission(context.Context, *lambda.RemovePermissionInput, ...func(*lambda.Options)) (*lambda.RemovePermissionOutput, error)
}

// AccountOptions are what `crucible account init` sets up a workload
// account's seed function with.
type AccountOptions struct {
	// Region the function runs in.
	Region string
	// AccountID, when set, must be the credentials' account.
	AccountID string
	// Function is the function's name, and its role's; empty means
	// DefaultSeedFunction.
	Function string
	// Image is the seed image's URI in this account's ECR: Lambda runs
	// images from ECR only.
	Image string
	// HubRole is the ARN of the hub's crucible-operator role, the one
	// principal allowed to invoke the function.
	HubRole string
	// MemoryMB is the function's memory; 0 means 1024.
	MemoryMB int32
}

// AccountResult is what the hub needs to launch seeds in the account.
type AccountResult struct {
	FunctionARN string
	RoleARN     string
	// PublicKey is the seed's public key, for each Seed's
	// spec.publicKey.
	PublicKey string
	// HubPolicy is the IAM statement the hub's role needs in its own
	// account to invoke the function.
	HubPolicy string
}

// accountInit sets up one account. Its clients are swapped out in tests.
type accountInit struct {
	p      *Provider
	lambda accountLambdaAPI
	// wait is how often a function that's being updated is checked.
	wait time.Duration
}

// InitAccount installs the seed function in the account the default
// credential chain is for: its IAM role, the function, with a new seed
// key unless it already has one, reserved concurrency of 1, and a
// resource policy that lets opts.HubRole invoke it and nothing else. It
// can be run again: it brings each piece in line with opts and keeps the
// seed key, so Seeds that name its public key keep working.
func InitAccount(ctx context.Context, opts AccountOptions) (*AccountResult, error) {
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
	a := &accountInit{
		p: &Provider{
			cfg: cfg, region: opts.Region, account: account,
			partition: partitionOf(aws.ToString(id.Arn)), iam: iam.NewFromConfig(cfg),
		},
		lambda: lambda.NewFromConfig(cfg),
		wait:   2 * time.Second,
	}
	return a.run(ctx, opts)
}

func (a *accountInit) run(ctx context.Context, opts AccountOptions) (*AccountResult, error) {
	if opts.Function == "" {
		opts.Function = DefaultSeedFunction
	}
	if opts.MemoryMB == 0 {
		opts.MemoryMB = defaultSeedMemory
	}
	if err := a.check(opts); err != nil {
		return nil, err
	}
	owner := "SeedFunction/" + opts.Function
	roleARN, err := a.p.ensureRoleOf(ctx, roleSpec{
		name:        limitName(opts.Function, 64),
		description: "crucible seed function " + opts.Function + ": creates the account's clusters",
		trust:       a.p.serviceTrust("lambda", actAssumeRole),
		managed:     []string{a.p.policyARN("service-role/AWSLambdaBasicExecutionRole")},
		inline:      map[string]string{seedPolicyName: a.p.seedPolicy()},
		tags: map[string]string{
			v1alpha1.TagManagedBy: managedBy,
			v1alpha1.TagResource:  owner,
		},
	}, owner)
	if err != nil {
		return nil, err
	}
	fnARN, key, err := a.ensureFunction(ctx, opts, roleARN, owner)
	if err != nil {
		return nil, err
	}
	if _, err := a.lambda.PutFunctionConcurrency(ctx, &lambda.PutFunctionConcurrencyInput{
		FunctionName: aws.String(opts.Function), ReservedConcurrentExecutions: aws.Int32(1),
	}); err != nil {
		return nil, fmt.Errorf("reserved concurrency of %s: %w", opts.Function, err)
	}
	if err := a.ensureHubPermission(ctx, opts); err != nil {
		return nil, err
	}
	hub := policy(statement{
		Effect: allow, Action: "lambda:InvokeFunction", Resource: fnARN,
	})
	b, err := json.MarshalIndent(hub, "", "  ")
	if err != nil {
		return nil, err
	}
	return &AccountResult{FunctionARN: fnARN, RoleARN: roleARN, PublicKey: key.PublicKey(), HubPolicy: string(b)}, nil
}

// checkHubRole checks that the hub's role is an IAM role's ARN.
func checkHubRole(role string) error {
	if !arn.IsARN(role) {
		return fmt.Errorf("the hub's role %q is not an ARN", role)
	}
	if r, _ := arn.Parse(role); r.Service != "iam" || !strings.HasPrefix(r.Resource, "role/") {
		return fmt.Errorf("%s is not an IAM role", role)
	}
	return nil
}

func (a *accountInit) check(opts AccountOptions) error {
	if err := checkHubRole(opts.HubRole); err != nil {
		return err
	}
	// <account>.dkr.ecr.<region>.amazonaws.com/<repo>[:tag|@digest]
	host, _, _ := strings.Cut(opts.Image, "/")
	if !strings.HasPrefix(host, a.p.account+".dkr.ecr."+a.p.region+".") {
		return fmt.Errorf("image %q must be in this account's ECR in %s (%s.dkr.ecr.%s.amazonaws.com/...): Lambda runs images from there only",
			opts.Image, a.p.region, a.p.account, a.p.region)
	}
	return nil
}

// ensureFunction creates the function, or brings its image, role and
// settings in line, keeping its seed key.
func (a *accountInit) ensureFunction(ctx context.Context, opts AccountOptions, roleARN, owner string) (string, *seed.SeedKey, error) {
	name := aws.String(opts.Function)
	out, err := a.lambda.GetFunction(ctx, &lambda.GetFunctionInput{FunctionName: name})
	if isCode(err, "ResourceNotFoundException") {
		key, err := seed.GenerateSeedKey()
		if err != nil {
			return "", nil, err
		}
		in := &lambda.CreateFunctionInput{
			FunctionName: name,
			PackageType:  lambdatypes.PackageTypeImage,
			Code:         &lambdatypes.FunctionCode{ImageUri: aws.String(opts.Image)},
			Role:         aws.String(roleARN),
			Timeout:      aws.Int32(seedTimeout),
			MemorySize:   aws.Int32(opts.MemoryMB),
			Environment:  &lambdatypes.Environment{Variables: map[string]string{seed.SeedKeyEnv: key.String()}},
			Description:  aws.String("crucible seed: bootstraps workload clusters the hub asks for"),
			Tags:         map[string]string{v1alpha1.TagManagedBy: managedBy, v1alpha1.TagResource: owner},
		}
		var created *lambda.CreateFunctionOutput
		err = retryLambdaRole(ctx, func() error {
			var err error
			created, err = a.lambda.CreateFunction(ctx, in)
			return err
		})
		if err != nil {
			return "", nil, fmt.Errorf("create function %s: %w", opts.Function, err)
		}
		return aws.ToString(created.FunctionArn), key, a.waitIdle(ctx, opts.Function)
	}
	if err != nil {
		return "", nil, fmt.Errorf("get function %s: %w", opts.Function, err)
	}
	if out.Tags[v1alpha1.TagManagedBy] != managedBy || out.Tags[v1alpha1.TagResource] != owner {
		return "", nil, fmt.Errorf("function %s exists but is not tagged %s=crucible, %s=%s; crucible will not adopt it",
			opts.Function, v1alpha1.TagManagedBy, v1alpha1.TagResource, owner)
	}
	conf := out.Configuration
	env := map[string]string{}
	if conf.Environment != nil {
		env = maps.Clone(conf.Environment.Variables)
	}
	key, err := seed.ParseSeedKey(env[seed.SeedKeyEnv])
	if err != nil {
		// A function without a key, or with a broken one, gets a new
		// one; Seeds must then name the new public key.
		if key, err = seed.GenerateSeedKey(); err != nil {
			return "", nil, err
		}
		env[seed.SeedKeyEnv] = key.String()
	}
	if err := a.waitIdle(ctx, opts.Function); err != nil {
		return "", nil, err
	}
	if out.Code == nil || aws.ToString(out.Code.ImageUri) != opts.Image {
		if _, err := a.lambda.UpdateFunctionCode(ctx, &lambda.UpdateFunctionCodeInput{
			FunctionName: name, ImageUri: aws.String(opts.Image),
		}); err != nil {
			return "", nil, fmt.Errorf("update image of function %s: %w", opts.Function, err)
		}
		if err := a.waitIdle(ctx, opts.Function); err != nil {
			return "", nil, err
		}
	}
	if aws.ToString(conf.Role) != roleARN || aws.ToInt32(conf.Timeout) != seedTimeout ||
		aws.ToInt32(conf.MemorySize) != opts.MemoryMB || conf.Environment == nil ||
		!maps.Equal(conf.Environment.Variables, env) {
		if _, err := a.lambda.UpdateFunctionConfiguration(ctx, &lambda.UpdateFunctionConfigurationInput{
			FunctionName: name,
			Role:         aws.String(roleARN),
			Timeout:      aws.Int32(seedTimeout),
			MemorySize:   aws.Int32(opts.MemoryMB),
			Environment:  &lambdatypes.Environment{Variables: env},
		}); err != nil {
			return "", nil, fmt.Errorf("update function %s: %w", opts.Function, err)
		}
		if err := a.waitIdle(ctx, opts.Function); err != nil {
			return "", nil, err
		}
	}
	return aws.ToString(conf.FunctionArn), key, nil
}

// waitIdle waits for a function to finish creating or updating: Lambda
// refuses another change until then.
func (a *accountInit) waitIdle(ctx context.Context, fn string) error {
	for {
		c, err := a.lambda.GetFunctionConfiguration(ctx, &lambda.GetFunctionConfigurationInput{FunctionName: aws.String(fn)})
		if err != nil {
			return fmt.Errorf("get function %s: %w", fn, err)
		}
		switch {
		case c.State == lambdatypes.StateFailed:
			return fmt.Errorf("function %s failed: %s", fn, aws.ToString(c.StateReason))
		case c.LastUpdateStatus == lambdatypes.LastUpdateStatusFailed:
			return fmt.Errorf("update of function %s failed: %s", fn, aws.ToString(c.LastUpdateStatusReason))
		case c.State != lambdatypes.StatePending && c.LastUpdateStatus != lambdatypes.LastUpdateStatusInProgress:
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.wait):
		}
	}
}

// ensureHubPermission makes the function's resource policy let the hub's
// role, and only it, invoke the function.
func (a *accountInit) ensureHubPermission(ctx context.Context, opts AccountOptions) error {
	name := aws.String(opts.Function)
	out, err := a.lambda.GetPolicy(ctx, &lambda.GetPolicyInput{FunctionName: name})
	if err != nil && !isCode(err, "ResourceNotFoundException") {
		return fmt.Errorf("policy of function %s: %w", opts.Function, err)
	}
	var doc struct{ Statement []lambdaStatement }
	if out != nil && out.Policy != nil {
		if err := json.Unmarshal([]byte(aws.ToString(out.Policy)), &doc); err != nil {
			return fmt.Errorf("policy of function %s: %w", opts.Function, err)
		}
	}
	i := slices.IndexFunc(doc.Statement, func(s lambdaStatement) bool { return s.Sid == hubStatementID })
	if i >= 0 {
		if doc.Statement[i].Principal.AWS == opts.HubRole {
			return nil
		}
		if _, err := a.lambda.RemovePermission(ctx, &lambda.RemovePermissionInput{
			FunctionName: name, StatementId: aws.String(hubStatementID),
		}); err != nil && !isCode(err, "ResourceNotFoundException") {
			return fmt.Errorf("remove the old hub's permission on %s: %w", opts.Function, err)
		}
	}
	if _, err := a.lambda.AddPermission(ctx, &lambda.AddPermissionInput{
		FunctionName: name,
		StatementId:  aws.String(hubStatementID),
		Action:       aws.String("lambda:InvokeFunction"),
		Principal:    aws.String(opts.HubRole),
	}); err != nil {
		return fmt.Errorf("let %s invoke %s: %w", opts.HubRole, opts.Function, err)
	}
	return nil
}

// lambdaStatement is the part of a function policy statement
// ensureHubPermission reads.
type lambdaStatement struct {
	Sid       string
	Principal struct{ AWS string }
}

// retryLambdaRole retries fn while Lambda says the function's role can't
// be assumed yet: a role made a moment ago often isn't, for a few
// seconds.
func retryLambdaRole(ctx context.Context, fn func() error) error {
	const attempts = 10
	for i := 0; ; i++ {
		err := fn()
		if err == nil || i == attempts-1 || !isCode(err, "InvalidParameterValueException") ||
			!strings.Contains(strings.ToLower(err.Error()), "role") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(3 * time.Second):
		}
	}
}

// seedPolicy is the seed function's own policy: what creating a cluster's
// resources takes (see docs/aws.md, "What crucible creates"). IAM, SQS
// and EventBridge are limited to the crucible-* names crucible gives what
// it makes. EC2 and EKS calls mostly can't be scoped by name, so they
// aren't.
func (p *Provider) seedPolicy() string {
	pa, acct := p.partition, p.account
	return policy(
		statement{
			Sid:      "Network",
			Effect:   allow,
			Action:   "ec2:*",
			Resource: "*",
		},
		statement{
			Sid:      "Clusters",
			Effect:   allow,
			Action:   "eks:*",
			Resource: "*",
		},
		statement{
			Sid:    "Roles",
			Effect: allow,
			Action: []string{
				"iam:GetRole", "iam:CreateRole", "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
				"iam:UpdateAssumeRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
				"iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
				"iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "iam:ListInstanceProfilesForRole",
				"iam:RemoveRoleFromInstanceProfile", actPassRole,
			},
			Resource: fmt.Sprintf("arn:%s:iam::%s:role/crucible-*", pa, acct),
		},
		statement{
			Sid:      "InstanceProfiles",
			Effect:   allow,
			Action:   []string{"iam:ListInstanceProfileTags", "iam:DeleteInstanceProfile"},
			Resource: fmt.Sprintf("arn:%s:iam::%s:instance-profile/*", pa, acct),
		},
		statement{
			// EKS and its node groups make these on first use in an
			// account.
			Sid:      "ServiceLinkedRoles",
			Effect:   allow,
			Action:   "iam:CreateServiceLinkedRole",
			Resource: "*",
			Condition: map[string]any{stringEquals: map[string]any{"iam:AWSServiceName": []string{
				"eks.amazonaws.com", "eks-nodegroup.amazonaws.com", "autoscaling.amazonaws.com",
			}}},
		},
		statement{
			Sid:      "InterruptionQueues",
			Effect:   allow,
			Action:   "sqs:*",
			Resource: fmt.Sprintf("arn:%s:sqs:*:%s:crucible-*", pa, acct),
		},
		statement{
			Sid:      "InterruptionRules",
			Effect:   allow,
			Action:   "events:*",
			Resource: fmt.Sprintf("arn:%s:events:*:%s:rule/crucible-*", pa, acct),
		},
	).String()
}
