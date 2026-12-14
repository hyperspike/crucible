package seed

import (
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider/fake"
)

func fakePayload(t *testing.T) []byte {
	t.Helper()
	raw, err := Payload{Cluster: hub, Manifests: string(readExample(t, "../../examples/fake/hub.yaml"))}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRunFunction(t *testing.T) {
	cloud := fake.NewCloud()
	res, err := RunFunction(context.Background(), fakePayload(t), fakeOpts(cloud), time.Second)
	if err != nil || !res.Done {
		t.Fatalf("got %+v, %v; want done", res, err)
	}
}

// TestRunFunctionOutOfTime: a function that reaches its deadline isn't
// a failed seed; it returns not done, and the next invocation carries on
// from what this one made.
func TestRunFunctionOutOfTime(t *testing.T) {
	cloud := fake.NewCloud()
	cloud.ReadyAfter = 1 << 30
	opts := fakeOpts(cloud)
	opts.Timeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err := RunFunction(ctx, fakePayload(t), opts, 150*time.Millisecond)
	if err != nil || res.Done {
		t.Fatalf("got %+v, %v; want not done and no error", res, err)
	}
	if cloud.Len() == 0 {
		t.Fatal("the run made nothing for the next one to adopt")
	}

	cloud.ReadyAfter = 0
	res, err = RunFunction(context.Background(), fakePayload(t), fakeOpts(cloud), time.Second)
	if err != nil || !res.Done {
		t.Fatalf("second invocation: got %+v, %v; want done", res, err)
	}
	if got := cloud.Len(); got != 3 {
		t.Fatalf("cloud has %d resources after two runs, want 3", got)
	}
}

func TestRunFunctionFails(t *testing.T) {
	cloud := fake.NewCloud()
	cloud.ReadyAfter = 1 << 30
	opts := fakeOpts(cloud)
	opts.Timeout = 20 * time.Millisecond
	// A resource's own timeout is a failure even with time left on the
	// function: running again wouldn't help.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := RunFunction(ctx, fakePayload(t), opts, time.Second)
	if err == nil || !strings.Contains(err.Error(), "did not become Ready") {
		t.Fatalf("got %v, want the resource's timeout", err)
	}

	if _, err := RunFunction(context.Background(), []byte(`{"cluster":"x"`), opts, time.Second); err == nil {
		t.Fatal("want an error for a bad payload")
	}
}

func TestLocalLauncherLost(t *testing.T) {
	l := &LocalLauncher{}
	state, _, err := l.Poll(context.Background(), &v1alpha1.Seed{UID: types.UID("never")})
	if err != nil || state != LaunchLost {
		t.Fatalf("got %s, %v; want %s", state, err, LaunchLost)
	}
}
