package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

func init() {
	seed.RegisterLauncher(v1alpha1.ProviderAWS, NewLauncher)
}

// The seed launcher's defaults.
const (
	// DefaultSeedDeadline bounds a seed from its launch: past it, the hub
	// stops invoking the function and marks the seed Failed. Each
	// invocation is at most 15 minutes, and EKS takes 10-20 to create a
	// control plane, so a seed usually needs two or three.
	DefaultSeedDeadline = 2 * time.Hour
	// defaultInvokeWait is the pause before invoking again, after an
	// invocation that ran out of time or a transient error.
	defaultInvokeWait = 15 * time.Second
)

type lambdaAPI interface {
	Invoke(context.Context, *lambda.InvokeInput, ...func(*lambda.Options)) (*lambda.InvokeOutput, error)
}

// Launcher runs seeds as a Lambda function installed in the workload
// account (method Function), or as an EC2 instance from the seed AMI
// (method Instance; see launchInstance). The hub's credentials need lambda:InvokeFunction on that
// function and nothing else, granted by the function's resource policy;
// the function's own role creates the cluster.
//
// Invocations are synchronous, from a goroutine, because an asynchronous
// invocation's outcome can't be read back without more permissions in
// the workload account. A run that outlasts the function's 15 minutes
// returns early (seed.RunFunction), and the launcher invokes it again
// until the seed is done or DefaultSeedDeadline passes. The function
// should have a reserved concurrency of 1, so that a second invocation,
// such as one made after the hub restarted, is throttled rather than run
// alongside the first.
type Launcher struct {
	accountID string
	region    string
	newClient func(region string) lambdaAPI
	// newEC2 builds an EC2 client with the launcher role's credentials,
	// for method Instance.
	newEC2   func(region string) seedEC2API
	runs     *lambdaRuns
	deadline time.Duration
	wait     time.Duration
	now      func() time.Time
}

var _ seed.Launcher = (*Launcher)(nil)

// runs outlive any one Launcher: the hub builds a Launcher for every
// reconcile, and a seed's invocations span many.
var defaultRuns = &lambdaRuns{m: map[types.UID]*lambdaRun{}}

type lambdaRuns struct {
	mu sync.Mutex
	m  map[types.UID]*lambdaRun
}

type lambdaRun struct {
	cancel context.CancelFunc
	// done is closed once state and msg are final.
	done  chan struct{}
	state seed.LaunchState
	msg   string
}

// NewLauncher builds the seed launcher for a ProviderConfig. It uses the
// SDK's default credential chain, like the provider, but doesn't require
// the credentials to belong to spec.aws.accountID: the hub's identity
// lives in the hub's account, and invokes a function in the workload
// account through the function's resource policy. The function must be in
// spec.aws.accountID instead.
func NewLauncher(ctx context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (seed.Launcher, error) {
	if pc.Spec.AWS == nil {
		return nil, fmt.Errorf("providerConfig %s: spec.aws is required for AWS", pc.Name)
	}
	if creds.Source == v1alpha1.CredentialsSecret {
		return nil, fmt.Errorf("providerConfig %s: AWS does not take a token from a Secret; use WorkloadIdentity or Environment", pc.Name)
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	// A seed instance is launched in the workload account, which takes a
	// role there: EC2 has no resource policies to let another account's
	// role launch instances. The role can launch only the seed.
	launcherCfg := cfg.Copy()
	launcherCfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(
		sts.NewFromConfig(cfg), launcherRoleARN(pc.Spec.Region, pc.Spec.AWS.AccountID),
		func(o *stscreds.AssumeRoleOptions) { o.RoleSessionName = "crucible-hub" }))
	return &Launcher{
		accountID: pc.Spec.AWS.AccountID,
		region:    pc.Spec.Region,
		newClient: func(region string) lambdaAPI {
			c := cfg.Copy()
			c.Region = region
			return lambda.NewFromConfig(c)
		},
		newEC2: func(region string) seedEC2API {
			c := launcherCfg.Copy()
			c.Region = region
			return ec2.NewFromConfig(c)
		},
		runs:     defaultRuns,
		deadline: DefaultSeedDeadline,
		wait:     defaultInvokeWait,
		now:      time.Now,
	}, nil
}

// Launch implements seed.Launcher. It returns the function's ARN, or the
// seed instance's ID.
func (l *Launcher) Launch(ctx context.Context, s *v1alpha1.Seed, p seed.Payload) (string, error) {
	switch s.Spec.Method {
	case v1alpha1.SeedFunction, "":
	case v1alpha1.SeedInstance:
		return l.launchInstance(ctx, s, p)
	default:
		return "", fmt.Errorf("seed method %s isn't supported on AWS; use Function or Instance", s.Spec.Method)
	}
	fn, err := l.functionARN(s.Spec.Function)
	if err != nil {
		return "", err
	}
	raw, err := p.Marshal()
	if err != nil {
		return "", err
	}

	l.runs.mu.Lock()
	defer l.runs.mu.Unlock()
	if _, ok := l.runs.m[seed.LaunchKey(s)]; ok {
		return fn.String(), nil
	}
	// The seed outlives the reconcile that launched it.
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.deadline)
	run := &lambdaRun{cancel: cancel, done: make(chan struct{})}
	l.runs.m[seed.LaunchKey(s)] = run
	client := l.newClient(fn.Region)
	go func() {
		defer cancel()
		state, msg := l.invoke(runCtx, client, fn.String(), raw)
		run.state, run.msg = state, msg
		close(run.done)
	}()
	return fn.String(), nil
}

// invoke invokes the function until the seed is done, fails, or runs out
// of time.
func (l *Launcher) invoke(ctx context.Context, client lambdaAPI, fn string, raw []byte) (seed.LaunchState, string) {
	log := logr.FromContextOrDiscard(ctx).WithValues("function", fn)
	var last string
	for attempt := 1; ; attempt++ {
		out, err := client.Invoke(ctx, &lambda.InvokeInput{
			FunctionName:   aws.String(fn),
			InvocationType: lambdatypes.InvocationTypeRequestResponse,
			Payload:        raw,
		})
		switch {
		case err != nil && ctx.Err() == nil && permanent(err):
			return seed.LaunchFailed, fmt.Sprintf("invoke %s: %v", fn, err)
		case err != nil:
			// Throttled (an earlier invocation is still running), or a
			// dropped connection: the seed may have made progress, and
			// invoking again adopts it.
			last = err.Error()
			log.Info("seed invocation failed; invoking again", "attempt", attempt, "error", last)
		case out.FunctionError != nil:
			msg := functionError(out)
			if !strings.Contains(msg, "Task timed out") {
				return seed.LaunchFailed, msg
			}
			// Killed at the function's timeout before it could return,
			// which seed.RunFunction's margin should prevent. Like running
			// out of time, it isn't a failure.
			last = msg
			log.Info("seed function timed out; invoking again", "attempt", attempt)
		default:
			var res seed.FunctionResult
			if err := json.Unmarshal(out.Payload, &res); err != nil {
				return seed.LaunchFailed, fmt.Sprintf("seed function %s returned %q, not a seed result: %v", fn, out.Payload, err)
			}
			if res.Done {
				return seed.LaunchSucceeded, ""
			}
			last = "the last invocation ran out of time"
			log.Info("seed ran out of time; invoking again", "attempt", attempt)
		}
		select {
		case <-ctx.Done():
			return seed.LaunchFailed, fmt.Sprintf("seed did not finish within %s (%d invocations; last: %s)", l.deadline, attempt, last)
		case <-time.After(l.wait):
		}
	}
}

// permanent reports whether an Invoke error won't go away by invoking
// again: a missing function, denied access, a bad request. Throttling
// (429), a function being updated (409) and server errors are transient.
func permanent(err error) bool {
	re, ok := errors.AsType[*awshttp.ResponseError](err)
	if !ok {
		return false
	}
	code := re.HTTPStatusCode()
	return code >= 400 && code < 500 &&
		code != http.StatusTooManyRequests && code != http.StatusConflict
}

// functionError is the message of a function that failed: Lambda returns
// {"errorMessage": ..., "errorType": ...} as the payload.
func functionError(out *lambda.InvokeOutput) string {
	var body struct {
		Message string `json:"errorMessage"`
		Type    string `json:"errorType"`
	}
	if json.Unmarshal(out.Payload, &body) == nil && body.Message != "" {
		return body.Message
	}
	return fmt.Sprintf("seed function failed (%s): %s", aws.ToString(out.FunctionError), out.Payload)
}

// Poll implements seed.Launcher.
func (l *Launcher) Poll(ctx context.Context, s *v1alpha1.Seed) (seed.LaunchState, string, error) {
	if s.Spec.Method == v1alpha1.SeedInstance {
		return l.pollInstance(ctx, s)
	}
	l.runs.mu.Lock()
	run, ok := l.runs.m[seed.LaunchKey(s)]
	l.runs.mu.Unlock()
	if !ok {
		return seed.LaunchLost, "", nil
	}
	select {
	case <-run.done:
		return run.state, run.msg, nil
	default:
		return seed.LaunchRunning, "", nil
	}
}

// Cleanup implements seed.Launcher. A function leaves nothing behind;
// the launcher only forgets the seed. A seed instance is terminated.
func (l *Launcher) Cleanup(ctx context.Context, s *v1alpha1.Seed) error {
	if s.Spec.Method == v1alpha1.SeedInstance {
		return l.cleanupInstance(ctx, s)
	}
	l.runs.mu.Lock()
	defer l.runs.mu.Unlock()
	if run, ok := l.runs.m[seed.LaunchKey(s)]; ok {
		run.cancel()
		delete(l.runs.m, seed.LaunchKey(s))
	}
	return nil
}

// functionARN resolves spec.function to an ARN in spec.aws.accountID. A
// bare name is taken to be in the ProviderConfig's region.
func (l *Launcher) functionARN(fn string) (arn.ARN, error) {
	if fn == "" {
		return arn.ARN{}, errors.New("spec.function is required for method Function")
	}
	if !arn.IsARN(fn) {
		if strings.Contains(fn, ":") {
			return arn.ARN{}, fmt.Errorf("function %q is neither a function name nor an ARN", fn)
		}
		return arn.ARN{
			Partition: partitionOfRegion(l.region), Service: "lambda",
			Region: l.region, AccountID: l.accountID, Resource: "function:" + fn,
		}, nil
	}
	a, err := arn.Parse(fn)
	if err != nil {
		return a, fmt.Errorf("function %q: %w", fn, err)
	}
	if a.Service != "lambda" || !strings.HasPrefix(a.Resource, "function:") {
		return a, fmt.Errorf("function %q is not a Lambda function ARN", fn)
	}
	if a.AccountID != l.accountID {
		return a, fmt.Errorf("function %s is in account %s, but the ProviderConfig is for account %s", fn, a.AccountID, l.accountID)
	}
	return a, nil
}

// partitionOfRegion is the partition a region belongs to.
func partitionOfRegion(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	}
	return "aws"
}
