package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

const (
	workloadAccount = "222222222222"
	seedARN         = "arn:aws:lambda:us-east-1:222222222222:function:crucible-seed"
	seedCluster     = "prod-use1"
)

// fakeLambda answers each Invoke with the next of its responses, and
// repeats the last.
type fakeLambda struct {
	mu        sync.Mutex
	responses []func() (*lambda.InvokeOutput, error)
	calls     []*lambda.InvokeInput
}

func (f *fakeLambda) Invoke(_ context.Context, in *lambda.InvokeInput, _ ...func(*lambda.Options)) (*lambda.InvokeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, in)
	r := f.responses[min(len(f.calls), len(f.responses))-1]
	return r()
}

func (f *fakeLambda) invocations() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func result(done bool) func() (*lambda.InvokeOutput, error) {
	return func() (*lambda.InvokeOutput, error) {
		b, _ := json.Marshal(seed.FunctionResult{Done: done})
		return &lambda.InvokeOutput{StatusCode: 200, Payload: b}, nil
	}
}

func functionFailed(msg string) func() (*lambda.InvokeOutput, error) {
	return func() (*lambda.InvokeOutput, error) {
		b, _ := json.Marshal(map[string]string{"errorMessage": msg, "errorType": "errorString"})
		return &lambda.InvokeOutput{StatusCode: 200, FunctionError: aws.String("Unhandled"), Payload: b}, nil
	}
}

func httpError(code int) func() (*lambda.InvokeOutput, error) {
	return func() (*lambda.InvokeOutput, error) {
		return nil, &awshttp.ResponseError{ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: code}},
			Err:      errors.New(http.StatusText(code)),
		}}
	}
}

func testLauncher(f *fakeLambda) (*Launcher, *[]string) {
	var regions []string
	return &Launcher{
		accountID: workloadAccount,
		region:    "us-west-2",
		newClient: func(region string) lambdaAPI { regions = append(regions, region); return f },
		runs:      &lambdaRuns{m: map[types.UID]*lambdaRun{}},
		deadline:  time.Second,
		wait:      time.Millisecond,
	}, &regions
}

func testSeed(function string) *v1alpha1.Seed {
	return &v1alpha1.Seed{
		Name: seedCluster, UID: types.UID("uid-" + function),
		Spec: v1alpha1.SeedSpec{Method: v1alpha1.SeedFunction, Function: function, Cluster: seedCluster},
	}
}

// settle polls until the seed is no longer running.
func settle(t *testing.T, l *Launcher, s *v1alpha1.Seed) (seed.LaunchState, string) {
	t.Helper()
	for range 1000 {
		state, msg, err := l.Poll(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		if state != seed.LaunchRunning {
			return state, msg
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("seed still running")
	return "", ""
}

func TestLauncherInvokesUntilDone(t *testing.T) {
	f := &fakeLambda{responses: []func() (*lambda.InvokeOutput, error){
		result(false),
		httpError(http.StatusTooManyRequests), // an earlier invocation still running
		functionFailed("Task timed out after 900.00 seconds"),
		httpError(http.StatusBadGateway),
		result(true),
	}}
	l, regions := testLauncher(f)
	s := testSeed(seedARN)
	p := seed.Payload{Cluster: seedCluster, Manifests: "---"}
	id, err := l.Launch(context.Background(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	if id != seedARN {
		t.Errorf("launch ID %q, want the function ARN", id)
	}
	if state, msg := settle(t, l, s); state != seed.LaunchSucceeded {
		t.Fatalf("got %s (%s), want %s", state, msg, seed.LaunchSucceeded)
	}
	if n := f.invocations(); n != 5 {
		t.Errorf("%d invocations, want 5", n)
	}
	in := f.calls[0]
	if aws.ToString(in.FunctionName) != seedARN || in.InvocationType != lambdatypes.InvocationTypeRequestResponse {
		t.Errorf("invoked %s %s", aws.ToString(in.FunctionName), in.InvocationType)
	}
	var got seed.Payload
	if err := json.Unmarshal(in.Payload, &got); err != nil || got != p {
		t.Errorf("payload %s", in.Payload)
	}
	if len(*regions) != 1 || (*regions)[0] != testRegion {
		t.Errorf("client regions %v, want the function's region", *regions)
	}

	// Launching again doesn't invoke again.
	if _, err := l.Launch(context.Background(), s, p); err != nil {
		t.Fatal(err)
	}
	if n := f.invocations(); n != 5 {
		t.Errorf("a second launch invoked again: %d invocations", n)
	}
	if err := l.Cleanup(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if state, _, _ := l.Poll(context.Background(), s); state != seed.LaunchLost {
		t.Errorf("after cleanup: %s, want %s", state, seed.LaunchLost)
	}
}

func TestLauncherFails(t *testing.T) {
	for name, tc := range map[string]struct {
		responses []func() (*lambda.InvokeOutput, error)
		want      string
	}{
		"function error": {
			[]func() (*lambda.InvokeOutput, error){functionFailed("Cluster prod-use1: AccessDenied")},
			"Cluster prod-use1: AccessDenied",
		},
		"no such function": {
			[]func() (*lambda.InvokeOutput, error){httpError(http.StatusNotFound)},
			"Not Found",
		},
		"not a seed": {
			[]func() (*lambda.InvokeOutput, error){func() (*lambda.InvokeOutput, error) {
				return &lambda.InvokeOutput{Payload: []byte(`"hello"`)}, nil
			}},
			"not a seed result",
		},
		"deadline": {
			[]func() (*lambda.InvokeOutput, error){result(false)},
			"did not finish within",
		},
	} {
		t.Run(name, func(t *testing.T) {
			l, _ := testLauncher(&fakeLambda{responses: tc.responses})
			l.deadline = 50 * time.Millisecond
			s := testSeed(seedARN)
			if _, err := l.Launch(context.Background(), s, seed.Payload{}); err != nil {
				t.Fatal(err)
			}
			state, msg := settle(t, l, s)
			if state != seed.LaunchFailed || !strings.Contains(msg, tc.want) {
				t.Fatalf("got %s %q, want %s containing %q", state, msg, seed.LaunchFailed, tc.want)
			}
		})
	}
}

func TestLauncherFunction(t *testing.T) {
	l, _ := testLauncher(&fakeLambda{responses: []func() (*lambda.InvokeOutput, error){result(true)}})
	for fn, want := range map[string]string{
		"crucible-seed":   "arn:aws:lambda:us-west-2:222222222222:function:crucible-seed",
		seedARN:           seedARN,
		seedARN + ":live": seedARN + ":live",
	} {
		got, err := l.functionARN(fn)
		if err != nil || got.String() != want {
			t.Errorf("functionARN(%q) = %s, %v; want %s", fn, got, err, want)
		}
	}
	for fn, want := range map[string]string{
		"": "required",
		"arn:aws:lambda:us-east-1:333333333333:function:crucible-seed": "account 333333333333",
		"arn:aws:sqs:us-east-1:222222222222:queue":                     "not a Lambda function",
		"a:b": "neither",
	} {
		if _, err := l.functionARN(fn); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("functionARN(%q): got %v, want an error containing %q", fn, err, want)
		}
	}

	s := testSeed(seedARN)
	s.Spec.Method = v1alpha1.SeedInstance
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err == nil || !strings.Contains(err.Error(), "spec.image is required") {
		t.Errorf("method Instance without an image: got %v", err)
	}
	if state, _, _ := l.Poll(context.Background(), testSeed("never")); state != seed.LaunchLost {
		t.Errorf("unknown seed: %s, want %s", state, seed.LaunchLost)
	}
}
