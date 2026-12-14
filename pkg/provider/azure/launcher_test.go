package azure

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appcontainers/armappcontainers/v3"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

const (
	seedGroup = "crucible-seed"
	seedJob   = "crucible-seed"
	seedJobID = "/subscriptions/" + testSubscription + "/resourceGroups/" + seedGroup + "/providers/Microsoft.App/jobs/" + seedJob
)

// fakeJobs is Container Apps: each StartJob starts a running execution
// with the given template, which tests then finish by editing it.
type fakeJobs struct {
	job    *armappcontainers.Job
	starts []armappcontainers.JobExecutionTemplate
	execs  map[string]*armappcontainers.JobExecution
	// startErr fails StartJob.
	startErr error
	// noName answers StartJob without the execution's name.
	noName bool
}

func newSeedJob() *armappcontainers.Job {
	return &armappcontainers.Job{
		Name: new(seedJob),
		Properties: &armappcontainers.JobProperties{
			Configuration: &armappcontainers.JobConfiguration{
				TriggerType:         new(armappcontainers.TriggerTypeManual),
				ReplicaTimeout:      new(int32(7200)),
				ManualTriggerConfig: &armappcontainers.JobConfigurationManualTriggerConfig{Parallelism: new(int32(1)), ReplicaCompletionCount: new(int32(1))},
			},
			Template: &armappcontainers.JobTemplate{Containers: []*armappcontainers.Container{{
				Name:  new("seed"),
				Image: new("example.azurecr.io/crucible/seed:latest"),
				Env: []*armappcontainers.EnvironmentVar{
					{Name: new("AZURE_CLIENT_ID"), Value: new("seed-client")},
					{Name: new(seed.PayloadEnv), Value: new("stale")},
				},
			}}},
		},
	}
}

func (f *fakeJobs) GetJob(_ context.Context, rg, job string) (*armappcontainers.Job, error) {
	if f.job == nil || rg != seedGroup || job != *f.job.Name {
		return nil, notFound()
	}
	return f.job, nil
}

func (f *fakeJobs) StartJob(_ context.Context, rg, job string, t armappcontainers.JobExecutionTemplate) (string, error) {
	if f.startErr != nil {
		return "", f.startErr
	}
	f.starts = append(f.starts, t)
	n := len(f.starts)
	name := fmt.Sprintf("%s-%c", job, 'a'+n-1)
	if f.execs == nil {
		f.execs = map[string]*armappcontainers.JobExecution{}
	}
	f.execs[rg+"/"+job+"/"+name] = &armappcontainers.JobExecution{
		Name: new(name),
		Properties: &armappcontainers.JobExecutionProperties{
			Status:    new(armappcontainers.JobExecutionRunningStateRunning),
			StartTime: new(time.Date(2026, 12, 14, 12, n, 0, 0, time.UTC)),
			Template:  &t,
		},
	}
	if f.noName {
		return "", nil
	}
	return name, nil
}

func (f *fakeJobs) GetExecution(_ context.Context, rg, job, name string) (*armappcontainers.JobExecution, error) {
	e, ok := f.execs[rg+"/"+job+"/"+name]
	if !ok {
		return nil, notFound()
	}
	return e, nil
}

func (f *fakeJobs) ListExecutions(_ context.Context, rg, job string) ([]*armappcontainers.JobExecution, error) {
	var out []*armappcontainers.JobExecution
	for k, e := range f.execs {
		if strings.HasPrefix(k, rg+"/"+job+"/") {
			out = append(out, e)
		}
	}
	return out, nil
}

func newTestLauncher(f *fakeJobs) *Launcher {
	return &Launcher{subscription: testSubscription, resourceGroup: seedGroup, api: f}
}

func testSeed(fn string) *v1alpha1.Seed {
	return &v1alpha1.Seed{Spec: v1alpha1.SeedSpec{Method: v1alpha1.SeedFunction, Function: fn, Cluster: testCluster}}
}

func envOf(c *armappcontainers.JobExecutionContainer) map[string]string {
	m := map[string]string{}
	for _, e := range c.Env {
		m[*e.Name] = *e.Value
	}
	return m
}

func TestLaunchStartsJobWithPayload(t *testing.T) {
	f := &fakeJobs{job: newSeedJob()}
	l := newTestLauncher(f)
	s := testSeed(seedJob)
	s.UID = "u1"
	p := seed.Payload{Cluster: testCluster, Manifests: "kind: Cluster"}

	id, err := l.Launch(context.Background(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, seedJobID+"/executions/") {
		t.Fatalf("launch ID %q is not an execution of %s", id, seedJobID)
	}
	c := f.starts[0].Containers[0]
	if *c.Name != "seed" || *c.Image != "example.azurecr.io/crucible/seed:latest" {
		t.Errorf("container %s %s, want the job's own", *c.Name, *c.Image)
	}
	env := envOf(c)
	want, _ := p.Marshal()
	if env[seed.PayloadEnv] != string(want) || env[seedUIDEnv] != "u1" || env["AZURE_CLIENT_ID"] != "seed-client" {
		t.Errorf("env %v: want the payload, the UID and the job's own variables", env)
	}
	if len(c.Env) != 3 {
		t.Errorf("env has %d variables, want 3: the job's stale payload replaced", len(c.Env))
	}

	// Launching again, from a new Launcher as after the hub restarted or a
	// status write conflicted, adopts the same execution.
	again, err := newTestLauncher(f).Launch(context.Background(), s, p)
	if err != nil || again != id || len(f.starts) != 1 {
		t.Fatalf("second launch: %q, %v, %d starts; want %q and one start", again, err, len(f.starts), id)
	}

	// Another Seed gets an execution of its own.
	other := testSeed(seedJobID)
	other.UID = "u2"
	if id2, err := l.Launch(context.Background(), other, p); err != nil || id2 == id || len(f.starts) != 2 {
		t.Fatalf("other seed: %q, %v, %d starts; want a new execution", id2, err, len(f.starts))
	}
}

func TestLaunchFindsUnnamedExecution(t *testing.T) {
	f := &fakeJobs{job: newSeedJob(), noName: true}
	s := testSeed(seedJob)
	s.UID = "u1"
	id, err := newTestLauncher(f).Launch(context.Background(), s, seed.Payload{Cluster: testCluster})
	if err != nil || id != seedJobID+"/executions/"+seedJob+"-a" {
		t.Fatalf("launch: %q, %v; want the execution found by UID", id, err)
	}
}

func TestLaunchChecksJob(t *testing.T) {
	for name, edit := range map[string]func(*armappcontainers.Job){
		"Manual": func(j *armappcontainers.Job) {
			j.Properties.Configuration.TriggerType = new(armappcontainers.TriggerTypeSchedule)
		},
		"one replica": func(j *armappcontainers.Job) {
			j.Properties.Configuration.ManualTriggerConfig.Parallelism = new(int32(2))
		},
		"replica timeout": func(j *armappcontainers.Job) { j.Properties.Configuration.ReplicaTimeout = new(int32(1800)) },
		"one container": func(j *armappcontainers.Job) {
			j.Properties.Template.Containers = append(j.Properties.Template.Containers, &armappcontainers.Container{})
		},
		"no configuration": func(j *armappcontainers.Job) { j.Properties.Configuration = nil },
	} {
		f := &fakeJobs{job: newSeedJob()}
		edit(f.job)
		_, err := newTestLauncher(f).Launch(context.Background(), testSeed(seedJob), seed.Payload{})
		if err == nil || !strings.Contains(err.Error(), name) || len(f.starts) != 0 {
			t.Errorf("%s: err = %v, %d starts; want a refusal and no start", name, err, len(f.starts))
		}
	}
}

func TestPoll(t *testing.T) {
	f := &fakeJobs{job: newSeedJob()}
	l := newTestLauncher(f)
	s := testSeed(seedJob)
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

	e := f.execs[seedGroup+"/"+seedJob+"/"+seedJob+"-a"]
	e.Properties.Status = new(armappcontainers.JobExecutionRunningStateFailed)
	if st, msg := poll(); st != seed.LaunchFailed || !strings.Contains(msg, "crucible-seed-a") {
		t.Fatalf("failed execution: %s %q", st, msg)
	}
	e.Properties.Status = new(armappcontainers.JobExecutionRunningStateStopped)
	if st, msg := poll(); st != seed.LaunchFailed || !strings.Contains(msg, "stopped") {
		t.Fatalf("stopped execution: %s %q", st, msg)
	}
	e.Properties.Status = new(armappcontainers.JobExecutionRunningStateSucceeded)
	if st, _ := poll(); st != seed.LaunchSucceeded {
		t.Fatalf("succeeded execution: %s", st)
	}

	// An execution that's gone is lost, and the next launch starts the job
	// again.
	clear(f.execs)
	if st, _ := poll(); st != seed.LaunchLost {
		t.Fatalf("deleted execution: %s, want Lost", st)
	}
	again, err := l.Launch(context.Background(), s, seed.Payload{Cluster: testCluster})
	if err != nil || again == id || len(f.starts) != 2 {
		t.Fatalf("relaunch: %q, %v, %d starts; want a new execution", again, err, len(f.starts))
	}

	s.Status.LaunchID = ""
	if st, _ := poll(); st != seed.LaunchLost {
		t.Fatalf("no launch ID: %s, want Lost", st)
	}

	s.Status.LaunchID = "/subscriptions/00000000-0000-0000-0000-000000000009/resourceGroups/g/providers/Microsoft.App/jobs/j/executions/e"
	if _, _, err := l.Poll(context.Background(), s); err == nil {
		t.Fatal("polled an execution in another subscription")
	}
}

func TestLaunchStartError(t *testing.T) {
	f := &fakeJobs{job: newSeedJob(), startErr: apiErr(403, "AuthorizationFailed")}
	l := newTestLauncher(f)
	s := testSeed(seedJob)
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err == nil || !strings.Contains(err.Error(), "AuthorizationFailed") {
		t.Fatalf("err = %v, want AuthorizationFailed", err)
	}
	// Nothing was started, so a retry starts the job.
	f.startErr = nil
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err != nil || len(f.starts) != 1 {
		t.Fatalf("retry: %v, %d starts", err, len(f.starts))
	}
}

func TestJobRef(t *testing.T) {
	l := newTestLauncher(&fakeJobs{})
	for _, tc := range []struct {
		fn, rg, name, err string
	}{
		{fn: seedJob, rg: seedGroup, name: seedJob},
		{fn: seedJobID, rg: seedGroup, name: seedJob},
		{fn: "/subscriptions/" + testSubscription + "/resourceGroups/other/providers/Microsoft.App/jobs/s", rg: "other", name: "s"},
		{fn: "/subscriptions/00000000-0000-0000-0000-000000000009/resourceGroups/g/providers/Microsoft.App/jobs/s", err: "ProviderConfig is for subscription"},
		{fn: "/subscriptions/" + testSubscription + "/resourceGroups/g/providers/Microsoft.App/containerApps/s", err: "neither a job name"},
		{fn: "g/" + seedJob, err: "neither a job name"},
		{fn: "", err: "required"},
	} {
		got, err := l.jobRef(tc.fn)
		if tc.err != "" {
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("jobRef(%q) error = %v, want %q", tc.fn, err, tc.err)
			}
			continue
		}
		if err != nil || got.resourceGroup != tc.rg || got.name != tc.name {
			t.Errorf("jobRef(%q) = %+v, %v; want %s/%s", tc.fn, got, err, tc.rg, tc.name)
		}
	}
}

func TestLaunchRefusesInstance(t *testing.T) {
	l := newTestLauncher(&fakeJobs{job: newSeedJob()})
	s := testSeed("")
	s.Spec.Method = v1alpha1.SeedInstance
	if _, err := l.Launch(context.Background(), s, seed.Payload{}); err == nil {
		t.Fatal("method Instance launched")
	}
}
