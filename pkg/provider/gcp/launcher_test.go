package gcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/api/googleapi"
	run "google.golang.org/api/run/v2"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

const (
	seedProject = "example-prod"
	seedJob     = "projects/example-prod/locations/us-central1/jobs/crucible-seed"
)

// fakeRun is Cloud Run: each RunJob starts a running execution, with the
// overrides in its template, which tests then finish by editing it.
type fakeRun struct {
	runs  []*run.GoogleCloudRunV2RunJobRequest
	execs map[string]*run.GoogleCloudRunV2Execution
	// runErr fails RunJob.
	runErr error
	// noMetadata answers RunJob with an operation that names no execution.
	noMetadata bool
}

func (f *fakeRun) RunJob(_ context.Context, name string, req *run.GoogleCloudRunV2RunJobRequest) (*run.GoogleLongrunningOperation, error) {
	if f.runErr != nil {
		return nil, f.runErr
	}
	f.runs = append(f.runs, req)
	n := len(f.runs)
	e := &run.GoogleCloudRunV2Execution{
		Name:       name + "/executions/crucible-seed-" + string(rune('a'+n-1)),
		TaskCount:  1,
		CreateTime: time.Date(2026, 12, 14, 12, n, 0, 0, time.UTC).Format(time.RFC3339),
		Template: &run.GoogleCloudRunV2TaskTemplate{Containers: []*run.GoogleCloudRunV2Container{
			{Env: req.Overrides.ContainerOverrides[0].Env},
		}},
	}
	if f.execs == nil {
		f.execs = map[string]*run.GoogleCloudRunV2Execution{}
	}
	f.execs[e.Name] = e
	op := &run.GoogleLongrunningOperation{Name: "projects/example-prod/locations/us-central1/operations/op"}
	if !f.noMetadata {
		op.Metadata, _ = json.Marshal(e)
	}
	return op, nil
}

func (f *fakeRun) ListExecutions(_ context.Context, job string) ([]*run.GoogleCloudRunV2Execution, error) {
	var out []*run.GoogleCloudRunV2Execution
	for name, e := range f.execs {
		if strings.HasPrefix(name, job+"/executions/") {
			out = append(out, e)
		}
	}
	return out, nil
}

func (f *fakeRun) GetExecution(_ context.Context, name string) (*run.GoogleCloudRunV2Execution, error) {
	e, ok := f.execs[name]
	if !ok {
		return nil, &googleapi.Error{Code: 404, Message: "not found"}
	}
	return e, nil
}

func newTestLauncher(f *fakeRun) *Launcher {
	return &Launcher{project: seedProject, region: "us-central1", api: f, timeout: DefaultSeedTimeout}
}

func testSeed(fn string) *v1alpha1.Seed {
	return &v1alpha1.Seed{Spec: v1alpha1.SeedSpec{Method: v1alpha1.SeedFunction, Function: fn, Cluster: testCluster}}
}

func TestLaunchRunsJobWithPayload(t *testing.T) {
	f := &fakeRun{}
	l := newTestLauncher(f)
	s := testSeed("crucible-seed")
	s.UID = "u1"
	p := seed.Payload{Cluster: testCluster, Manifests: "kind: Cluster"}

	id, err := l.Launch(context.Background(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, seedJob+"/executions/") {
		t.Fatalf("launch ID %q is not an execution of %s", id, seedJob)
	}
	o := f.runs[0].Overrides
	if o.TaskCount != 1 || o.Timeout != "7200s" {
		t.Errorf("overrides: tasks %d timeout %q, want 1 and 7200s", o.TaskCount, o.Timeout)
	}
	env := o.ContainerOverrides[0].Env
	want, _ := p.Marshal()
	if env[0].Name != seed.PayloadEnv || env[0].Value != string(want) {
		t.Errorf("env %s=%s, want %s=%s", env[0].Name, env[0].Value, seed.PayloadEnv, want)
	}
	if env[1].Name != seedUIDEnv || env[1].Value != "u1" {
		t.Errorf("env %s=%s, want %s=u1", env[1].Name, env[1].Value, seedUIDEnv)
	}

	// Launching again, from a new Launcher as after the hub restarted or a
	// status write conflicted, adopts the same execution.
	again, err := newTestLauncher(f).Launch(context.Background(), s, p)
	if err != nil || again != id || len(f.runs) != 1 {
		t.Fatalf("second launch: %q, %v, %d runs; want %q and one run", again, err, len(f.runs), id)
	}

	// Another Seed gets an execution of its own.
	other := testSeed("crucible-seed")
	other.UID = "u2"
	if id2, err := l.Launch(context.Background(), other, p); err != nil || id2 == id || len(f.runs) != 2 {
		t.Fatalf("other seed: %q, %v, %d runs; want a new execution", id2, err, len(f.runs))
	}
}

func TestLaunchFindsExecutionWithoutMetadata(t *testing.T) {
	f := &fakeRun{noMetadata: true}
	s := testSeed("crucible-seed")
	s.UID = "u1"
	id, err := newTestLauncher(f).Launch(context.Background(), s, seed.Payload{Cluster: testCluster})
	if err != nil || id == "" || f.execs[id] == nil {
		t.Fatalf("launch: %q, %v; want the execution found by UID", id, err)
	}
}

func TestPoll(t *testing.T) {
	f := &fakeRun{}
	l := newTestLauncher(f)
	s := testSeed("crucible-seed")
	s.UID = "u1"
	id, err := l.Launch(context.Background(), s, seed.Payload{Cluster: testCluster})
	if err != nil {
		t.Fatal(err)
	}
	s.Status.LaunchID = id
	poll := func() (seed.LaunchState, string) {
		t.Helper()
		st, msg, err := l.Poll(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		return st, msg
	}

	if st, _ := poll(); st != seed.LaunchRunning {
		t.Fatalf("new execution: %s, want Running", st)
	}

	e := f.execs[id]
	e.CompletionTime = time.Now().Format(time.RFC3339)
	e.FailedCount = 1
	e.LogUri = "https://console.cloud.google.com/logs/x"
	e.Conditions = []*run.GoogleCloudRunV2Condition{
		{Type: "ResourcesAvailable", State: "CONDITION_SUCCEEDED"},
		{Type: "Completed", State: "CONDITION_FAILED", Message: "Task crucible-seed-a-task0 failed: exit code 1"},
	}
	st, msg := poll()
	if st != seed.LaunchFailed || !strings.Contains(msg, "exit code 1") || !strings.Contains(msg, e.LogUri) {
		t.Fatalf("failed execution: %s %q", st, msg)
	}

	e.FailedCount, e.SucceededCount = 0, 1
	if st, _ := poll(); st != seed.LaunchSucceeded {
		t.Fatalf("succeeded execution: %s", st)
	}

	// An execution that's gone is lost, and the next launch runs the job
	// again.
	delete(f.execs, id)
	if st, _ := poll(); st != seed.LaunchLost {
		t.Fatalf("deleted execution: %s, want Lost", st)
	}
	again, err := l.Launch(context.Background(), s, seed.Payload{Cluster: testCluster})
	if err != nil || again == id || len(f.runs) != 2 {
		t.Fatalf("relaunch: %q, %v, %d runs; want a new execution", again, err, len(f.runs))
	}

	s.Status.LaunchID = ""
	if st, _ := poll(); st != seed.LaunchLost {
		t.Fatalf("no launch ID: %s, want Lost", st)
	}
}

func TestLaunchRunError(t *testing.T) {
	f := &fakeRun{runErr: &googleapi.Error{Code: 403, Message: "permission denied"}}
	l := newTestLauncher(f)
	s := testSeed("crucible-seed")
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("err = %v, want permission denied", err)
	}
	// Nothing was launched, so a retry runs the job.
	f.runErr = nil
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err != nil || len(f.runs) != 1 {
		t.Fatalf("retry: %v, %d runs", err, len(f.runs))
	}
}

func TestLaunchRefusesLargePayload(t *testing.T) {
	f := &fakeRun{}
	l := newTestLauncher(f)
	p := seed.Payload{Cluster: testCluster, Manifests: strings.Repeat("x", maxPayload)}
	if _, err := l.Launch(context.Background(), testSeed("crucible-seed"), p); err == nil || len(f.runs) != 0 {
		t.Fatalf("err = %v, %d runs; want a refusal and no run", err, len(f.runs))
	}
}

func TestJobName(t *testing.T) {
	l := newTestLauncher(&fakeRun{})
	for _, tc := range []struct {
		fn, want, err string
	}{
		{fn: "crucible-seed", want: seedJob},
		{fn: seedJob, want: seedJob},
		{fn: "projects/example-prod/locations/europe-west1/jobs/s", want: "projects/example-prod/locations/europe-west1/jobs/s"},
		{fn: "projects/example-hub/locations/us-central1/jobs/crucible-seed", err: "ProviderConfig is for project example-prod"},
		{fn: "projects/example-prod/jobs/crucible-seed", err: "neither a job name"},
		{fn: "", err: "required"},
	} {
		got, err := l.jobName(tc.fn)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("jobName(%q) error = %v, want %q", tc.fn, err, tc.err)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("jobName(%q) = %q, %v; want %q", tc.fn, got, err, tc.want)
		}
	}
}

func TestLaunchInstanceNeedsInstance(t *testing.T) {
	f := &fakeRun{}
	l := newTestLauncher(f)
	s := testSeed("")
	s.Spec.Method = v1alpha1.SeedInstance
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err == nil || !strings.Contains(err.Error(), "spec.image") || len(f.runs) != 0 {
		t.Fatalf("method Instance without an instance: %v, %d runs", err, len(f.runs))
	}
}

func TestExecutionOf(t *testing.T) {
	resp, _ := json.Marshal(run.GoogleCloudRunV2Execution{Name: "e"})
	for _, tc := range []struct {
		op   *run.GoogleLongrunningOperation
		want string
	}{
		{op: &run.GoogleLongrunningOperation{Done: true, Response: resp}, want: "e"},
		{op: &run.GoogleLongrunningOperation{Name: "op"}},
		{op: &run.GoogleLongrunningOperation{Error: &run.GoogleRpcStatus{Code: 7, Message: "denied"}}},
	} {
		got, err := executionOf(tc.op)
		if got != tc.want || (tc.want == "") != (err != nil) {
			t.Errorf("executionOf(%+v) = %q, %v; want %q", tc.op, got, err, tc.want)
		}
	}
}
