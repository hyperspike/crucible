package azure

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appcontainers/armappcontainers/v3"
	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

func init() {
	seed.RegisterLauncher(v1alpha1.ProviderAzure, NewLauncher)
}

// minReplicaTimeout is the shortest replica timeout the launcher accepts
// on a seed job. Unlike Cloud Run, Container Apps can't override the
// timeout per execution, so it is the job's: an AKS cluster takes 5-10
// minutes and its agent pools a few more, and a seed killed part way has
// to start over.
const minReplicaTimeout = time.Hour

// seedUIDEnv marks an execution with the Seed it runs, so the launcher can
// find it again. The seed itself ignores it.
const seedUIDEnv = "CRUCIBLE_SEED_UID"

// startTimeout bounds the wait for a job's start operation, which ends
// once the execution exists, not when it finishes.
const startTimeout = 2 * time.Minute

// jobsAPI is the part of the Container Apps API the launcher calls.
type jobsAPI interface {
	GetJob(ctx context.Context, rg, job string) (*armappcontainers.Job, error)
	// StartJob starts an execution of a job and returns its name, or ""
	// if Azure accepted the start without naming it.
	StartJob(ctx context.Context, rg, job string, t armappcontainers.JobExecutionTemplate) (string, error)
	GetExecution(ctx context.Context, rg, job, name string) (*armappcontainers.JobExecution, error)
	// ListExecutions lists every execution of a job Azure still keeps.
	ListExecutions(ctx context.Context, rg, job string) ([]*armappcontainers.JobExecution, error)
}

// Launcher runs seeds as a Container Apps job installed in the workload
// subscription. The hub's identity needs to read the job, start it and
// read its executions (Microsoft.App/jobs/read, jobs/start/action and
// jobs/executions/read), granted on the job, and nothing else; the job's
// own managed identity creates the cluster.
//
// Like a Cloud Run job, a Container Apps job runs for hours, so one
// execution carries the whole seed: the payload goes in as an environment
// variable in the execution's template, and Poll reads the execution back
// by the ID Launch returned. Each execution also carries the Seed's UID,
// so Launch finds one it started before rather than starting another. The
// hub keeps nothing in memory: Azure is the record, and survives the hub
// restarting.
type Launcher struct {
	subscription  string
	resourceGroup string
	api           jobsAPI
}

var _ seed.Launcher = (*Launcher)(nil)

// NewLauncher builds the seed launcher for a ProviderConfig. It
// authenticates like the provider, which on the hub is the hub's own
// workload identity, but doesn't read the resource group, which the hub
// may not be allowed to see. The job must be in spec.azure.subscriptionID.
func NewLauncher(_ context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (seed.Launcher, error) {
	if pc.Spec.Azure == nil {
		return nil, fmt.Errorf("providerConfig %s: spec.azure is required for Azure", pc.Name)
	}
	cred, err := credential(pc, creds)
	if err != nil {
		return nil, err
	}
	api, err := newSDKJobs(pc.Spec.Azure.SubscriptionID, cred)
	if err != nil {
		return nil, err
	}
	return &Launcher{
		subscription:  pc.Spec.Azure.SubscriptionID,
		resourceGroup: pc.Spec.Azure.ResourceGroup,
		api:           api,
	}, nil
}

// jobRef is a Container Apps job.
type jobRef struct {
	resourceGroup, name string
}

// Launch implements seed.Launcher. It starts the job once, with the
// payload in seed.PayloadEnv, and returns the execution's resource ID. If
// the job already has an execution for this Seed, as when a status write
// after the last Launch conflicted, it returns that one instead.
func (l *Launcher) Launch(ctx context.Context, s *v1alpha1.Seed, p seed.Payload) (string, error) {
	if s.Spec.Method != v1alpha1.SeedFunction {
		return "", fmt.Errorf("seed method %s isn't supported on Azure yet; use Function", s.Spec.Method)
	}
	job, err := l.jobRef(s.Spec.Function)
	if err != nil {
		return "", err
	}
	raw, err := p.Marshal()
	if err != nil {
		return "", err
	}
	j, err := l.api.GetJob(ctx, job.resourceGroup, job.name)
	if err != nil {
		return "", fmt.Errorf("job %s: %w", l.jobID(job), err)
	}
	c, err := seedContainer(j)
	if err != nil {
		return "", fmt.Errorf("job %s: %w", l.jobID(job), err)
	}

	if exec, err := l.findExecution(ctx, job, seed.LaunchKey(s)); err != nil || exec != "" {
		return exec, err
	}
	name, err := l.api.StartJob(ctx, job.resourceGroup, job.name, armappcontainers.JobExecutionTemplate{
		Containers: []*armappcontainers.JobExecutionContainer{
			withSeedEnv(c, string(raw), string(seed.LaunchKey(s))),
		},
	})
	if err != nil {
		return "", fmt.Errorf("start job %s: %w", l.jobID(job), err)
	}
	if name != "" {
		return l.executionID(job, name), nil
	}
	// The job started, but Azure didn't name the execution: find it by
	// the Seed's UID.
	exec, err := l.findExecution(ctx, job, seed.LaunchKey(s))
	if err == nil && exec == "" {
		err = errors.New("the job started, but no execution carries the Seed's UID")
	}
	if err != nil {
		return "", fmt.Errorf("start job %s: %w", l.jobID(job), err)
	}
	return exec, nil
}

// seedContainer checks a job can carry a seed and returns its one
// container. The execution's template replaces the job's, so the launcher
// starts from the job's own container and only adds to its environment.
func seedContainer(j *armappcontainers.Job) (*armappcontainers.Container, error) {
	if j.Properties == nil || j.Properties.Configuration == nil || j.Properties.Template == nil {
		return nil, errors.New("job has no configuration or template")
	}
	cfg := j.Properties.Configuration
	if cfg.TriggerType == nil || *cfg.TriggerType != armappcontainers.TriggerTypeManual {
		return nil, errors.New("the seed job's trigger type must be Manual")
	}
	// One seed is one replica: two would race to create the same cluster.
	if m := cfg.ManualTriggerConfig; m != nil {
		if (m.Parallelism != nil && *m.Parallelism > 1) || (m.ReplicaCompletionCount != nil && *m.ReplicaCompletionCount > 1) {
			return nil, errors.New("the seed job must run one replica: set parallelism and replica completion count to 1")
		}
	}
	if cfg.ReplicaTimeout == nil || time.Duration(*cfg.ReplicaTimeout)*time.Second < minReplicaTimeout {
		return nil, fmt.Errorf("the seed job's replica timeout must be at least %d seconds (7200 is recommended)", int(minReplicaTimeout/time.Second))
	}
	if n := len(j.Properties.Template.Containers); n != 1 {
		return nil, fmt.Errorf("the seed job must have one container, not %d", n)
	}
	return j.Properties.Template.Containers[0], nil
}

// withSeedEnv is the job's container for one execution: the same image,
// command and resources, with the payload and the Seed's UID added to its
// environment, replacing any the job sets.
func withSeedEnv(c *armappcontainers.Container, payload, uid string) *armappcontainers.JobExecutionContainer {
	env := make([]*armappcontainers.EnvironmentVar, 0, len(c.Env)+2)
	for _, e := range c.Env {
		if e == nil || e.Name == nil || *e.Name == seed.PayloadEnv || *e.Name == seedUIDEnv {
			continue
		}
		env = append(env, e)
	}
	env = append(env,
		&armappcontainers.EnvironmentVar{Name: new(seed.PayloadEnv), Value: new(payload)},
		&armappcontainers.EnvironmentVar{Name: new(seedUIDEnv), Value: new(uid)},
	)
	return &armappcontainers.JobExecutionContainer{
		Name:      c.Name,
		Image:     c.Image,
		Command:   c.Command,
		Args:      c.Args,
		Resources: c.Resources,
		Env:       env,
	}
}

// findExecution is the ID of the newest execution of job that runs the
// Seed with this UID, or "" if there is none.
func (l *Launcher) findExecution(ctx context.Context, job jobRef, uid types.UID) (string, error) {
	execs, err := l.api.ListExecutions(ctx, job.resourceGroup, job.name)
	if err != nil {
		return "", fmt.Errorf("list executions of %s: %w", l.jobID(job), err)
	}
	var newest *armappcontainers.JobExecution
	for _, e := range execs {
		if e == nil || e.Name == nil || !runsSeed(e, uid) {
			continue
		}
		if newest == nil || startedAfter(e, newest) {
			newest = e
		}
	}
	if newest == nil {
		return "", nil
	}
	return l.executionID(job, *newest.Name), nil
}

// runsSeed reports whether an execution's template carries the Seed's UID.
func runsSeed(e *armappcontainers.JobExecution, uid types.UID) bool {
	if e.Properties == nil || e.Properties.Template == nil {
		return false
	}
	for _, c := range e.Properties.Template.Containers {
		if c == nil {
			continue
		}
		for _, env := range c.Env {
			if env != nil && env.Name != nil && env.Value != nil && *env.Name == seedUIDEnv && *env.Value == string(uid) {
				return true
			}
		}
	}
	return false
}

func startedAfter(a, b *armappcontainers.JobExecution) bool {
	return startTime(a).After(startTime(b))
}

func startTime(e *armappcontainers.JobExecution) time.Time {
	if e.Properties == nil || e.Properties.StartTime == nil {
		return time.Time{}
	}
	return *e.Properties.StartTime
}

// Poll implements seed.Launcher. It reads the execution in
// status.launchID; one Azure no longer has is lost, and the hub starts the
// job again.
func (l *Launcher) Poll(ctx context.Context, s *v1alpha1.Seed) (seed.LaunchState, string, error) {
	if s.Status.LaunchID == "" {
		return seed.LaunchLost, "", nil
	}
	job, name, err := l.parseExecutionID(s.Status.LaunchID)
	if err != nil {
		return "", "", err
	}
	e, err := l.api.GetExecution(ctx, job.resourceGroup, job.name, name)
	if isNotFound(err) {
		return seed.LaunchLost, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("execution %s: %w", s.Status.LaunchID, err)
	}
	state, msg := executionState(e)
	return state, msg, nil
}

// executionState reads an execution's outcome from its status.
func executionState(e *armappcontainers.JobExecution) (seed.LaunchState, string) {
	var status armappcontainers.JobExecutionRunningState
	if e.Properties != nil && e.Properties.Status != nil {
		status = *e.Properties.Status
	}
	name := ""
	if e.Name != nil {
		name = *e.Name
	}
	switch status {
	case armappcontainers.JobExecutionRunningStateSucceeded:
		return seed.LaunchSucceeded, ""
	case armappcontainers.JobExecutionRunningStateFailed, armappcontainers.JobExecutionRunningStateDegraded:
		// Container Apps keeps no error on the execution; the seed's own
		// output is in the environment's Log Analytics workspace.
		return seed.LaunchFailed, fmt.Sprintf("execution %s is %s; see its logs in the Container Apps environment's Log Analytics workspace", name, status)
	case armappcontainers.JobExecutionRunningStateStopped:
		return seed.LaunchFailed, fmt.Sprintf("execution %s was stopped", name)
	default:
		// Running, Processing, Unknown, or not reported yet.
		return seed.LaunchRunning, ""
	}
}

// Cleanup implements seed.Launcher. An execution leaves nothing running
// once it ends, and Azure keeps its record for a while.
func (l *Launcher) Cleanup(context.Context, *v1alpha1.Seed) error { return nil }

// jobRef resolves spec.function to a job in spec.azure.subscriptionID. A
// bare name is taken to be in the ProviderConfig's resource group.
func (l *Launcher) jobRef(fn string) (jobRef, error) {
	if fn == "" {
		return jobRef{}, errors.New("spec.function is required for method Function")
	}
	if !strings.Contains(fn, "/") {
		return jobRef{resourceGroup: l.resourceGroup, name: fn}, nil
	}
	id, err := arm.ParseResourceID(fn)
	if err != nil || !strings.EqualFold(id.ResourceType.String(), "Microsoft.App/jobs") {
		return jobRef{}, fmt.Errorf("function %q is neither a job name nor /subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.App/jobs/<job>", fn)
	}
	if !strings.EqualFold(id.SubscriptionID, l.subscription) {
		return jobRef{}, fmt.Errorf("job %s is in subscription %s, but the ProviderConfig is for subscription %s", fn, id.SubscriptionID, l.subscription)
	}
	return jobRef{resourceGroup: id.ResourceGroupName, name: id.Name}, nil
}

func (l *Launcher) jobID(j jobRef) string {
	return fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.App/jobs/%s", l.subscription, j.resourceGroup, j.name)
}

func (l *Launcher) executionID(j jobRef, name string) string {
	return l.jobID(j) + "/executions/" + name
}

// parseExecutionID reads back an ID executionID made.
func (l *Launcher) parseExecutionID(s string) (jobRef, string, error) {
	id, err := arm.ParseResourceID(s)
	if err != nil || !strings.EqualFold(id.ResourceType.String(), "Microsoft.App/jobs/executions") || id.Parent == nil {
		return jobRef{}, "", fmt.Errorf("launch ID %q is not a Container Apps job execution", s)
	}
	if !strings.EqualFold(id.SubscriptionID, l.subscription) {
		return jobRef{}, "", fmt.Errorf("execution %s is in subscription %s, but the ProviderConfig is for subscription %s", s, id.SubscriptionID, l.subscription)
	}
	return jobRef{resourceGroup: id.ResourceGroupName, name: id.Parent.Name}, id.Name, nil
}

// --- Container Apps ---

type sdkJobs struct {
	jobs  *armappcontainers.JobsClient
	execs *armappcontainers.JobsExecutionsClient
	api   *armappcontainers.ContainerAppsAPIClient
}

func newSDKJobs(subscription string, cred azcore.TokenCredential) (*sdkJobs, error) {
	f, err := armappcontainers.NewClientFactory(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("container apps client: %w", err)
	}
	return &sdkJobs{jobs: f.NewJobsClient(), execs: f.NewJobsExecutionsClient(), api: f.NewContainerAppsAPIClient()}, nil
}

func (j *sdkJobs) GetJob(ctx context.Context, rg, job string) (*armappcontainers.Job, error) {
	r, err := j.jobs.Get(ctx, rg, job, nil)
	if err != nil {
		return nil, err
	}
	return &r.Job, nil
}

func (j *sdkJobs) StartJob(ctx context.Context, rg, job string, t armappcontainers.JobExecutionTemplate) (string, error) {
	p, err := j.jobs.BeginStart(ctx, rg, job, &armappcontainers.JobsClientBeginStartOptions{Template: &t})
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	r, err := p.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: 2 * time.Second})
	if err != nil {
		// The execution may exist even though the operation's result
		// didn't arrive; Launch looks for it by UID.
		if ctx.Err() != nil {
			return "", nil
		}
		return "", err
	}
	if r.Name == nil {
		return "", nil
	}
	return *r.Name, nil
}

func (j *sdkJobs) GetExecution(ctx context.Context, rg, job, name string) (*armappcontainers.JobExecution, error) {
	r, err := j.api.JobExecution(ctx, rg, job, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.JobExecution, nil
}

func (j *sdkJobs) ListExecutions(ctx context.Context, rg, job string) ([]*armappcontainers.JobExecution, error) {
	var all []*armappcontainers.JobExecution
	pager := j.execs.NewListPager(rg, job, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
	}
	return all, nil
}
