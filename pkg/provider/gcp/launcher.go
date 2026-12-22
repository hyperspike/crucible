package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/oauth2/google"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
	run "google.golang.org/api/run/v2"
	"google.golang.org/api/secretmanager/v1"
	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

func init() {
	seed.RegisterLauncher(v1alpha1.ProviderGCP, NewLauncher)
}

// DefaultSeedTimeout bounds a seed's execution: the launcher sets it as
// the task's timeout, and Cloud Run kills the seed past it. A GKE cluster
// takes 5-15 minutes, and its node pools a few more.
const DefaultSeedTimeout = 2 * time.Hour

// maxPayload is the longest payload an environment variable holds: Cloud
// Run caps a variable at 32 KB.
const maxPayload = 32_000

// seedUIDEnv marks an execution with the Seed it runs, so the launcher can
// find it again. The seed itself ignores it.
const seedUIDEnv = "CRUCIBLE_SEED_UID"

// runAPI is the part of the Cloud Run Admin API the launcher calls.
type runAPI interface {
	// RunJob starts an execution of a job. Its operation's metadata is the
	// new execution.
	RunJob(ctx context.Context, name string, req *run.GoogleCloudRunV2RunJobRequest) (*run.GoogleLongrunningOperation, error)
	GetExecution(ctx context.Context, name string) (*run.GoogleCloudRunV2Execution, error)
	// ListExecutions lists every execution of a job.
	ListExecutions(ctx context.Context, job string) ([]*run.GoogleCloudRunV2Execution, error)
}

// Launcher runs seeds as a Cloud Run job installed in the workload
// project. The hub's identity needs to run the job with overrides
// (roles/run.jobsExecutorWithOverrides) and read its executions
// (roles/run.viewer), both granted on the job, and nothing else; the
// job's own service account creates the cluster.
//
// Unlike a Lambda function, a Cloud Run job runs for hours, so one
// execution carries the whole seed: the payload goes in as an environment
// override, and Poll reads the execution back by the name Launch returned.
// Each execution also carries the Seed's UID, so Launch finds one it
// started before rather than starting another. The hub keeps nothing in
// memory: Cloud Run is the record, and survives the hub restarting.
//
// With method Instance, the seed runs on the seed instance account init
// made instead; see instance.go and launchInstance.
type Launcher struct {
	project string
	region  string
	api     runAPI
	timeout time.Duration

	// instances and secrets start and read the seed instance, and write
	// its payload secret, for method Instance.
	instances instancesAPI
	secrets   secretsAPI
	now       func() time.Time
}

var _ seed.Launcher = (*Launcher)(nil)

// NewLauncher builds the seed launcher for a ProviderConfig. Like the
// provider it uses Application Default Credentials, which on the hub are
// the hub's own (Workload Identity Federation for GKE); it doesn't read
// the project, which the hub may not be allowed to see. The job must be in
// spec.gcp.project.
func NewLauncher(ctx context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (seed.Launcher, error) {
	if pc.Spec.GCP == nil {
		return nil, fmt.Errorf("providerConfig %s: spec.gcp is required for GCP", pc.Name)
	}
	if creds.Source == v1alpha1.CredentialsSecret {
		return nil, fmt.Errorf("providerConfig %s: GCP does not take a key from a Secret; use WorkloadIdentity or Environment", pc.Name)
	}
	ts, err := google.DefaultTokenSource(ctx, cloudPlatformScope)
	if err != nil {
		return nil, fmt.Errorf("gcp credentials: %w", err)
	}
	o := option.WithTokenSource(ts)
	rs, err := run.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("cloud run client: %w", err)
	}
	cs, err := compute.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("compute client: %w", err)
	}
	ss, err := secretmanager.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("secret manager client: %w", err)
	}
	return &Launcher{
		project:   pc.Spec.GCP.Project,
		region:    pc.Spec.Region,
		api:       &sdkRun{rs.Projects.Locations.Jobs},
		timeout:   DefaultSeedTimeout,
		instances: &sdkInstances{&sdkCompute{cs}},
		secrets:   &sdkSecrets{ss.Projects.Secrets},
		now:       time.Now,
	}, nil
}

// Launch implements seed.Launcher. It runs the job once, with the payload
// in seed.PayloadEnv, and returns the execution's name. If the job already
// has an execution for this Seed, as when a status write after the last
// Launch conflicted, it returns that one instead.
func (l *Launcher) Launch(ctx context.Context, s *v1alpha1.Seed, p seed.Payload) (string, error) {
	switch s.Spec.Method {
	case v1alpha1.SeedFunction:
	case v1alpha1.SeedInstance:
		return l.launchInstance(ctx, s, p)
	default:
		return "", fmt.Errorf("seed method %s isn't supported on GCP", s.Spec.Method)
	}
	job, err := l.jobName(s.Spec.Function)
	if err != nil {
		return "", err
	}
	raw, err := p.Marshal()
	if err != nil {
		return "", err
	}
	if len(raw) > maxPayload {
		return "", fmt.Errorf("payload is %d bytes, but a Cloud Run environment variable holds at most %d", len(raw), maxPayload)
	}

	if exec, err := l.findExecution(ctx, job, seed.LaunchKey(s)); err != nil || exec != "" {
		return exec, err
	}
	op, err := l.api.RunJob(ctx, job, &run.GoogleCloudRunV2RunJobRequest{
		Overrides: &run.GoogleCloudRunV2Overrides{
			// The job's one container: an override without a name applies
			// to it.
			ContainerOverrides: []*run.GoogleCloudRunV2ContainerOverride{{
				Env: []*run.GoogleCloudRunV2EnvVar{
					{Name: seed.PayloadEnv, Value: string(raw)},
					{Name: seedUIDEnv, Value: string(seed.LaunchKey(s))},
				},
			}},
			// One seed is one task: two would race to create the same
			// cluster.
			TaskCount: 1,
			Timeout:   fmt.Sprintf("%ds", int64(l.timeout/time.Second)),
		},
	})
	if err != nil {
		return "", fmt.Errorf("run job %s: %w", job, err)
	}
	exec, err := executionOf(op)
	if err == nil {
		return exec, nil
	}
	if op.Error == nil {
		// The job ran, but the operation doesn't name the execution yet:
		// find it by the Seed's UID.
		if found, ferr := l.findExecution(ctx, job, seed.LaunchKey(s)); ferr == nil && found != "" {
			return found, nil
		}
	}
	return "", fmt.Errorf("run job %s: %w", job, err)
}

// findExecution is the newest execution of job that runs the Seed with
// this UID, or "" if there is none.
func (l *Launcher) findExecution(ctx context.Context, job string, uid types.UID) (string, error) {
	execs, err := l.api.ListExecutions(ctx, job)
	if err != nil {
		return "", fmt.Errorf("list executions of %s: %w", job, err)
	}
	var newest *run.GoogleCloudRunV2Execution
	for _, e := range execs {
		// One being deleted is as good as gone, as Poll would find.
		if e.DeleteTime != "" || !runsSeed(e, uid) {
			continue
		}
		if newest == nil || createdAfter(e, newest) {
			newest = e
		}
	}
	if newest == nil {
		return "", nil
	}
	return newest.Name, nil
}

// runsSeed reports whether an execution's template carries the Seed's UID.
// Overrides are applied to the execution's template, so it does when this
// launcher started it.
func runsSeed(e *run.GoogleCloudRunV2Execution, uid types.UID) bool {
	if e.Template == nil {
		return false
	}
	for _, c := range e.Template.Containers {
		for _, env := range c.Env {
			if env.Name == seedUIDEnv && env.Value == string(uid) {
				return true
			}
		}
	}
	return false
}

func createdAfter(a, b *run.GoogleCloudRunV2Execution) bool {
	ta, errA := time.Parse(time.RFC3339Nano, a.CreateTime)
	tb, errB := time.Parse(time.RFC3339Nano, b.CreateTime)
	if errA != nil || errB != nil {
		return a.CreateTime > b.CreateTime
	}
	return ta.After(tb)
}

// executionOf is the name of the execution a jobs.run operation started.
// The operation's metadata is the execution from the start; its response
// is the same execution, once it's done.
func executionOf(op *run.GoogleLongrunningOperation) (string, error) {
	if op.Error != nil {
		return "", fmt.Errorf("%s (code %d)", op.Error.Message, op.Error.Code)
	}
	for _, raw := range []json.RawMessage{json.RawMessage(op.Metadata), json.RawMessage(op.Response)} {
		var e run.GoogleCloudRunV2Execution
		if len(raw) > 0 && json.Unmarshal(raw, &e) == nil && e.Name != "" {
			return e.Name, nil
		}
	}
	return "", fmt.Errorf("operation %s names no execution", op.Name)
}

// Poll implements seed.Launcher. It reads the execution in
// status.launchID; one that no longer exists is lost, and the hub runs
// the job again.
func (l *Launcher) Poll(ctx context.Context, s *v1alpha1.Seed) (seed.LaunchState, string, error) {
	if s.Spec.Method == v1alpha1.SeedInstance {
		return l.pollInstance(ctx, s)
	}
	name := s.Status.LaunchID
	if name == "" {
		return seed.LaunchLost, "", nil
	}
	e, err := l.api.GetExecution(ctx, name)
	if isNotFound(err) {
		return seed.LaunchLost, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("execution %s: %w", name, err)
	}
	state, msg := executionState(e)
	return state, msg, nil
}

// executionState reads an execution's outcome. It is complete once it has
// a completion time; with one task, it succeeded if that task did.
func executionState(e *run.GoogleCloudRunV2Execution) (seed.LaunchState, string) {
	if e.CompletionTime == "" {
		return seed.LaunchRunning, ""
	}
	if e.SucceededCount > 0 && e.FailedCount == 0 && e.CancelledCount == 0 {
		return seed.LaunchSucceeded, ""
	}
	msg := fmt.Sprintf("execution %s did not succeed", e.Name)
	for _, c := range e.Conditions {
		if c.State == "CONDITION_FAILED" && c.Message != "" {
			msg = c.Message
			break
		}
	}
	if e.CancelledCount > 0 {
		msg = "cancelled: " + msg
	}
	if e.LogUri != "" {
		msg += "; logs: " + e.LogUri
	}
	return seed.LaunchFailed, msg
}

// Cleanup implements seed.Launcher. An execution leaves nothing running
// once it completes, and Cloud Run keeps its record and logs. The seed
// instance powers itself off and is used again for the next seed.
func (l *Launcher) Cleanup(context.Context, *v1alpha1.Seed) error { return nil }

// jobName resolves spec.function to a job's full name in
// spec.gcp.project. A bare name is taken to be in the ProviderConfig's
// region.
func (l *Launcher) jobName(fn string) (string, error) {
	if fn == "" {
		return "", errors.New("spec.function is required for method Function")
	}
	if !strings.Contains(fn, "/") {
		return fmt.Sprintf("projects/%s/locations/%s/jobs/%s", l.project, l.region, fn), nil
	}
	parts := strings.Split(fn, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "jobs" ||
		parts[1] == "" || parts[3] == "" || parts[5] == "" {
		return "", fmt.Errorf("function %q is neither a job name nor projects/<project>/locations/<region>/jobs/<job>", fn)
	}
	if parts[1] != l.project {
		return "", fmt.Errorf("job %s is in project %s, but the ProviderConfig is for project %s", fn, parts[1], l.project)
	}
	return fn, nil
}

// --- Cloud Run ---

type sdkRun struct {
	s *run.ProjectsLocationsJobsService
}

func (r *sdkRun) RunJob(ctx context.Context, name string, req *run.GoogleCloudRunV2RunJobRequest) (*run.GoogleLongrunningOperation, error) {
	return r.s.Run(name, req).Context(ctx).Do()
}

func (r *sdkRun) ListExecutions(ctx context.Context, job string) ([]*run.GoogleCloudRunV2Execution, error) {
	var all []*run.GoogleCloudRunV2Execution
	err := r.s.Executions.List(job).Context(ctx).Pages(ctx, func(page *run.GoogleCloudRunV2ListExecutionsResponse) error {
		all = append(all, page.Executions...)
		return nil
	})
	return all, err
}

func (r *sdkRun) GetExecution(ctx context.Context, name string) (*run.GoogleCloudRunV2Execution, error) {
	return r.s.Executions.Get(name).Context(ctx).Do()
}
