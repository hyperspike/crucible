package gcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2/google"
	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
	run "google.golang.org/api/run/v2"
	"google.golang.org/api/secretmanager/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// Seed job settings `crucible account init gcp` applies.
const (
	// DefaultSeedJob is the seed job's name, and its service account's.
	DefaultSeedJob = "crucible-seed"
	// seedJobTimeout matches the launcher's per-execution override, so a
	// run started by hand behaves the same.
	seedJobTimeout = "7200s"
	// seedJobMemory is enough for the seed's clients and the manifests it
	// applies.
	seedJobMemory = "1Gi"
)

// seedRoles are the seed's project roles: everything crucible-operator
// needs, since the seed creates what it then hands over (see the table in
// docs/gcp.md).
var seedRoles = []string{
	"roles/compute.networkAdmin",
	"roles/container.admin",
	"roles/iam.serviceAccountAdmin",
	"roles/iam.serviceAccountUser",
	"roles/resourcemanager.projectIamAdmin",
}

// hubJobRoles are the hub's roles on the job: run it with the payload as
// an override, and read its executions, which the first role can't.
var hubJobRoles = []string{"roles/run.jobsExecutorWithOverrides", "roles/run.viewer"}

// secretAccessor lets the seed's service account read its key.
const secretAccessor = "roles/secretmanager.secretAccessor"

// jobsAPI is the part of the Cloud Run Admin API account init calls.
type jobsAPI interface {
	GetJob(ctx context.Context, name string) (*run.GoogleCloudRunV2Job, error)
	CreateJob(ctx context.Context, parent, id string, j *run.GoogleCloudRunV2Job) error
	UpdateJob(ctx context.Context, name string, j *run.GoogleCloudRunV2Job) error
	// The job's IAM policy, as a project policy: the IAM policy format is
	// the same everywhere, but each API generates its own types.
	GetJobPolicy(ctx context.Context, name string) (*crm.Policy, error)
	SetJobPolicy(ctx context.Context, name string, p *crm.Policy) error
}

// secretsAPI is the part of Secret Manager account init calls.
type secretsAPI interface {
	GetSecret(ctx context.Context, name string) (*secretmanager.Secret, error)
	CreateSecret(ctx context.Context, project, id string, s *secretmanager.Secret) error
	// AccessLatest returns the latest version's data. It fails with 404
	// when the secret has no enabled version.
	AccessLatest(ctx context.Context, secret string) ([]byte, error)
	AddVersion(ctx context.Context, secret string, data []byte) error
	GetSecretPolicy(ctx context.Context, name string) (*crm.Policy, error)
	SetSecretPolicy(ctx context.Context, name string, p *crm.Policy) error
}

// AccountOptions are what `crucible account init gcp` sets up a workload
// project's seed job with.
type AccountOptions struct {
	// Project is the workload project's ID.
	Project string
	// Region the job runs in.
	Region string
	// Job is the job's name, and its service account's and key secret's;
	// empty means DefaultSeedJob.
	Job string
	// Image is the seed image, in Artifact Registry.
	Image string
	// HubPrincipal is the hub crucible-operator's Workload Identity
	// principal, the one member allowed to run the job.
	HubPrincipal string

	// InstanceZone, if set, also makes the seed instance, for method
	// Instance, in this zone of Region.
	InstanceZone string
	// InstanceImage is the seed instance's Compute Engine image, such as
	// projects/<project>/global/images/<image>; required with
	// InstanceZone.
	InstanceImage string
	// MachineType is the seed instance's; empty means
	// DefaultSeedMachineType.
	MachineType string
}

// DefaultSeedMachineType is the seed instance's machine type. The seed is
// one Go process that calls APIs and applies manifests.
const DefaultSeedMachineType = "e2-small"

// AccountResult is what the hub needs to launch seeds in the project.
type AccountResult struct {
	// Job is the job's full name, for each Seed's spec.function.
	Job            string
	ServiceAccount string
	// PublicKey is the seed's public key, for each Seed's spec.publicKey.
	PublicKey string
	// Instance is the seed instance's full name, for each Seed's
	// spec.image with method Instance, if one was made.
	Instance string
}

// accountInit sets up one project. Its clients are swapped out in tests.
type accountInit struct {
	p       *Provider
	jobs    jobsAPI
	secrets secretsAPI
	// instances and roles make the seed instance and its custom roles.
	instances instancesAPI
	roles     rolesAPI
	// wait is how often a job that's being changed is checked.
	wait time.Duration
}

// InitAccount installs the seed job in a workload project with
// Application Default Credentials: a service account with seedRoles, a
// Secret Manager secret holding a new seed key unless it already has one,
// readable by that account alone, the job, running as that account with
// the key in seed.SeedKeyEnv, and the hub's two roles on the job. It can
// be run again: it brings each piece in line with opts and keeps the
// seed key, so Seeds that name its public key keep working.
//
// The Cloud Run Admin and Secret Manager APIs must be enabled.
func InitAccount(ctx context.Context, opts AccountOptions) (*AccountResult, error) {
	if opts.Project == "" || opts.Region == "" {
		return nil, errors.New("a project and a region are required")
	}
	ts, err := google.DefaultTokenSource(ctx, cloudPlatformScope)
	if err != nil {
		return nil, fmt.Errorf("gcp credentials: %w", err)
	}
	p, err := newSDKProvider(ctx, ts)
	if err != nil {
		return nil, err
	}
	p.project, p.region = opts.Project, opts.Region
	if _, err := p.projects.GetProject(ctx, "projects/"+opts.Project); err != nil {
		return nil, fmt.Errorf("project %s: %w", opts.Project, err)
	}
	o := option.WithTokenSource(ts)
	rs, err := run.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("cloud run client: %w", err)
	}
	ss, err := secretmanager.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("secret manager client: %w", err)
	}
	cs, err := compute.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("compute client: %w", err)
	}
	is, err := iam.NewService(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("iam client: %w", err)
	}
	a := &accountInit{
		p:         p,
		jobs:      &sdkJobs{rs.Projects.Locations.Jobs},
		secrets:   &sdkSecrets{ss.Projects.Secrets},
		instances: &sdkInstances{&sdkCompute{cs}},
		roles:     &sdkRoles{is.Projects.Roles},
		wait:      2 * time.Second,
	}
	return a.run(ctx, opts)
}

func (a *accountInit) run(ctx context.Context, opts AccountOptions) (*AccountResult, error) {
	if opts.Job == "" {
		opts.Job = DefaultSeedJob
	}
	if !gceName.MatchString(opts.Job) {
		return nil, fmt.Errorf("job name %q must be lowercase letters, digits and -, starting with a letter", opts.Job)
	}
	if opts.Image == "" {
		return nil, errors.New("an image is required")
	}
	if opts.InstanceZone != "" {
		if !strings.HasPrefix(opts.InstanceZone, opts.Region+"-") {
			return nil, fmt.Errorf("zone %s is not in region %s", opts.InstanceZone, opts.Region)
		}
		if opts.InstanceImage == "" {
			return nil, errors.New("an instance image is required for the seed instance")
		}
	}
	if !strings.HasPrefix(opts.HubPrincipal, "principal://") && !strings.HasPrefix(opts.HubPrincipal, "serviceAccount:") {
		return nil, fmt.Errorf("hub principal %q must be a principal:// Workload Identity principal "+
			"or a serviceAccount: member", opts.HubPrincipal)
	}
	owner := "SeedJob/" + opts.Job

	sa, err := a.serviceAccount(ctx, fitName(opts.Job, 30), owner)
	if err != nil {
		return nil, err
	}
	seedMember := "serviceAccount:" + sa.Email
	if err := a.p.setRoles(ctx, seedMember, seedRoles); err != nil {
		return nil, err
	}

	secret, key, err := a.seedKey(ctx, opts.Job+"-key", owner)
	if err != nil {
		return nil, err
	}
	if err := a.exclusive(ctx, "secret "+secret, a.secrets.GetSecretPolicy, a.secrets.SetSecretPolicy,
		secret, map[string][]string{secretAccessor: {seedMember}}); err != nil {
		return nil, err
	}

	job := "projects/" + opts.Project + "/locations/" + opts.Region + "/jobs/" + opts.Job
	if err := a.ensureJob(ctx, job, owner, a.jobSpec(opts, owner, sa.Email, secret)); err != nil {
		return nil, err
	}
	hub := map[string][]string{}
	for _, r := range hubJobRoles {
		hub[r] = []string{opts.HubPrincipal}
	}
	if err := a.exclusive(ctx, "job "+opts.Job, a.jobs.GetJobPolicy, a.jobs.SetJobPolicy, job, hub); err != nil {
		return nil, err
	}
	res := &AccountResult{Job: job, ServiceAccount: sa.Email, PublicKey: key.PublicKey()}
	if opts.InstanceZone != "" {
		if res.Instance, err = a.seedInstance(ctx, opts, owner, seedMember, sa.Email, secret); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// accountLabels mark the job and the secret as crucible's, for this job.
func accountLabels(owner string) map[string]string {
	return map[string]string{labelManagedBy: managedBy, labelResource: labelValue(strings.ReplaceAll(owner, "/", "-"))}
}

func ownsAccountLabels(l map[string]string, owner string) bool {
	want := accountLabels(owner)
	return l[labelManagedBy] == want[labelManagedBy] && l[labelResource] == want[labelResource]
}

// accountDescription marks the service account as crucible's.
func accountDescription(owner string) string {
	return "Managed by crucible. " + v1alpha1.TagManagedBy + "=" + managedBy + " " + v1alpha1.TagResource + "=" + owner
}

func notOurs(what, name, owner string) error {
	return fmt.Errorf("%s %s exists but is not marked %s=crucible, %s=%s; crucible will not adopt it",
		what, name, v1alpha1.TagManagedBy, v1alpha1.TagResource, owner)
}

// serviceAccount returns the seed's service account, creating it.
func (a *accountInit) serviceAccount(ctx context.Context, id, owner string) (*iam.ServiceAccount, error) {
	get := func() (*iam.ServiceAccount, error) {
		sa, err := a.p.iam.GetServiceAccount(ctx, a.p.serviceAccountPath(id))
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("service account %s: %w", id, err)
		}
		if descriptionTags(sa.Description)[v1alpha1.TagResource] != owner ||
			descriptionTags(sa.Description)[v1alpha1.TagManagedBy] != managedBy {
			return nil, notOurs("service account", sa.Email, owner)
		}
		return sa, nil
	}
	sa, err := get()
	if err != nil || sa != nil {
		return sa, err
	}
	sa, err = a.p.iam.CreateServiceAccount(ctx, a.p.project, id, &iam.ServiceAccount{
		DisplayName: "crucible seed",
		Description: accountDescription(owner),
	})
	if isConflict(err) {
		return get()
	}
	if err != nil {
		return nil, fmt.Errorf("create service account %s: %w", id, err)
	}
	return sa, nil
}

// seedKey returns the secret holding the seed's key, and the key. It
// makes the secret, and a key, only if they're missing: a new key would
// break every Seed that names the old one's public half.
func (a *accountInit) seedKey(ctx context.Context, id, owner string) (string, *seed.SeedKey, error) {
	name, err := a.ensureSecret(ctx, id, owner)
	if err != nil {
		return "", nil, err
	}
	data, err := a.secrets.AccessLatest(ctx, name)
	if err == nil {
		key, err := seed.ParseSeedKey(strings.TrimSpace(string(data)))
		if err != nil {
			return "", nil, fmt.Errorf("secret %s: %w", id, err)
		}
		return name, key, nil
	}
	if !isNotFound(err) {
		return "", nil, fmt.Errorf("read secret %s: %w", id, err)
	}
	key, err := seed.GenerateSeedKey()
	if err != nil {
		return "", nil, err
	}
	if err := a.secrets.AddVersion(ctx, name, []byte(key.String())); err != nil {
		return "", nil, fmt.Errorf("write secret %s: %w", id, err)
	}
	return name, key, nil
}

// ensureSecret makes the secret id, with no version, unless it exists,
// and returns its name. It refuses one account init didn't make.
func (a *accountInit) ensureSecret(ctx context.Context, id, owner string) (string, error) {
	name := "projects/" + a.p.project + "/secrets/" + id
	s, err := a.secrets.GetSecret(ctx, name)
	switch {
	case isNotFound(err):
		err = a.secrets.CreateSecret(ctx, a.p.project, id, &secretmanager.Secret{
			Labels:      accountLabels(owner),
			Replication: &secretmanager.Replication{Automatic: &secretmanager.Automatic{}},
		})
		if isConflict(err) {
			return a.ensureSecret(ctx, id, owner)
		}
		if err != nil {
			return "", fmt.Errorf("create secret %s: %w", id, err)
		}
	case err != nil:
		return "", fmt.Errorf("secret %s: %w", id, err)
	case !ownsAccountLabels(s.Labels, owner):
		return "", notOurs("secret", id, owner)
	}
	return name, nil
}

// jobSpec is the job account init wants.
func (a *accountInit) jobSpec(opts AccountOptions, owner, email, secret string) *run.GoogleCloudRunV2Job {
	return &run.GoogleCloudRunV2Job{
		Labels: accountLabels(owner),
		Template: &run.GoogleCloudRunV2ExecutionTemplate{
			// One task: a retry is safe, since the seed adopts what the
			// failed attempt made, but each restarts the wait for the
			// cluster.
			TaskCount: 1,
			Template: &run.GoogleCloudRunV2TaskTemplate{
				ServiceAccount: email,
				MaxRetries:     1,
				Timeout:        seedJobTimeout,
				Containers: []*run.GoogleCloudRunV2Container{{
					Image:     opts.Image,
					Resources: &run.GoogleCloudRunV2ResourceRequirements{Limits: map[string]string{"memory": seedJobMemory}},
					Env: []*run.GoogleCloudRunV2EnvVar{{
						Name: seed.SeedKeyEnv,
						ValueSource: &run.GoogleCloudRunV2EnvVarSource{
							SecretKeyRef: &run.GoogleCloudRunV2SecretKeySelector{Secret: secret, Version: "latest"},
						},
					}},
				}},
			},
		},
	}
}

// ensureJob creates the job, or updates one account init made before if
// it differs from want, and waits for Cloud Run to finish with it.
func (a *accountInit) ensureJob(ctx context.Context, name, owner string, want *run.GoogleCloudRunV2Job) error {
	have, err := a.jobs.GetJob(ctx, name)
	switch {
	case isNotFound(err):
		parent, id, _ := strings.Cut(name, "/jobs/")
		err = retryPropagation(ctx, func() error { return a.jobs.CreateJob(ctx, parent, id, want) })
		if err != nil {
			return fmt.Errorf("create job %s: %w", id, err)
		}
	case err != nil:
		return fmt.Errorf("job %s: %w", name, err)
	case !ownsAccountLabels(have.Labels, owner):
		return notOurs("job", name, owner)
	case jobMatches(have, want):
		return nil
	default:
		update := *want
		update.Etag = have.Etag
		// Keep labels someone else added.
		update.Labels = maps.Clone(have.Labels)
		maps.Copy(update.Labels, want.Labels)
		if err := a.jobs.UpdateJob(ctx, name, &update); err != nil {
			return fmt.Errorf("update job %s: %w", name, err)
		}
	}
	return a.waitJob(ctx, name)
}

// jobMatches reports whether have already runs want's image, as want's
// service account, with want's settings.
func jobMatches(have, want *run.GoogleCloudRunV2Job) bool {
	if have.Template == nil || have.Template.Template == nil || len(have.Template.Template.Containers) != 1 {
		return false
	}
	h, w := have.Template.Template, want.Template.Template
	hc, wc := h.Containers[0], w.Containers[0]
	return have.Template.TaskCount == want.Template.TaskCount &&
		h.ServiceAccount == w.ServiceAccount && h.MaxRetries == w.MaxRetries && h.Timeout == w.Timeout &&
		hc.Image == wc.Image &&
		hc.Resources != nil && hc.Resources.Limits["memory"] == wc.Resources.Limits["memory"] &&
		sameEnv(hc.Env, wc.Env)
}

// sameEnv compares environments the way Cloud Run reads them back: it may
// name a secret by its ID, its path, or its path under the project's
// number.
func sameEnv(a, b []*run.GoogleCloudRunV2EnvVar) bool {
	return slices.EqualFunc(a, b, func(x, y *run.GoogleCloudRunV2EnvVar) bool {
		if x.Name != y.Name || x.Value != y.Value || (x.ValueSource == nil) != (y.ValueSource == nil) {
			return false
		}
		if x.ValueSource == nil {
			return true
		}
		xs, ys := x.ValueSource.SecretKeyRef, y.ValueSource.SecretKeyRef
		if xs == nil || ys == nil {
			return xs == ys
		}
		return secretID(xs.Secret) == secretID(ys.Secret) && xs.Version == ys.Version
	})
}

func secretID(s string) string { return s[strings.LastIndex(s, "/")+1:] }

// waitJob waits until Cloud Run has finished creating or changing the
// job, and fails if that failed.
func (a *accountInit) waitJob(ctx context.Context, name string) error {
	for {
		j, err := a.jobs.GetJob(ctx, name)
		if err != nil {
			return fmt.Errorf("job %s: %w", name, err)
		}
		if !j.Reconciling {
			if c := j.TerminalCondition; c != nil && c.State == "CONDITION_FAILED" {
				return fmt.Errorf("job %s: %s", name, c.Message)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(a.wait):
		}
	}
}

// exclusive makes each role's unconditional members on a resource exactly
// those given. The job and the secret are crucible's, so their grants of
// these roles are too: a hub principal that was replaced loses its access.
func (a *accountInit) exclusive(ctx context.Context, what string,
	get func(context.Context, string) (*crm.Policy, error),
	set func(context.Context, string, *crm.Policy) error,
	resource string, roles map[string][]string,
) error {
	const attempts = 5
	for i := 0; ; i++ {
		pol, err := get(ctx, resource)
		if err != nil {
			return fmt.Errorf("%s IAM policy: %w", what, err)
		}
		changed := false
		for _, role := range slices.Sorted(maps.Keys(roles)) {
			changed = setRoleMembers(pol, role, roles[role]) || changed
		}
		if !changed {
			return nil
		}
		err = retryPropagation(ctx, func() error { return set(ctx, resource, pol) })
		if err == nil {
			return nil
		}
		if !isConflict(err) || i == attempts-1 {
			return fmt.Errorf("set %s IAM policy: %w", what, err)
		}
	}
}

// setRoleMembers edits pol so role's unconditional binding holds exactly
// members, and reports whether anything changed.
func setRoleMembers(pol *crm.Policy, role string, members []string) bool {
	want := slices.Sorted(slices.Values(members))
	i := slices.IndexFunc(pol.Bindings, func(b *crm.Binding) bool { return b.Condition == nil && b.Role == role })
	if i >= 0 && slices.Equal(slices.Sorted(slices.Values(pol.Bindings[i].Members)), want) {
		return false
	}
	if i < 0 {
		pol.Bindings = append(pol.Bindings, &crm.Binding{Role: role})
		i = len(pol.Bindings) - 1
	}
	pol.Bindings[i].Members = want
	return true
}

// --- Cloud Run jobs ---

type sdkJobs struct {
	s *run.ProjectsLocationsJobsService
}

func (c *sdkJobs) GetJob(ctx context.Context, name string) (*run.GoogleCloudRunV2Job, error) {
	return c.s.Get(name).Context(ctx).Do()
}

func (c *sdkJobs) CreateJob(ctx context.Context, parent, id string, j *run.GoogleCloudRunV2Job) error {
	_, err := c.s.Create(parent, j).JobId(id).Context(ctx).Do()
	return err
}

func (c *sdkJobs) UpdateJob(ctx context.Context, name string, j *run.GoogleCloudRunV2Job) error {
	_, err := c.s.Patch(name, j).Context(ctx).Do()
	return err
}

func (c *sdkJobs) GetJobPolicy(ctx context.Context, name string) (*crm.Policy, error) {
	p, err := c.s.GetIamPolicy(name).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	return convertPolicy[crm.Policy](p)
}

func (c *sdkJobs) SetJobPolicy(ctx context.Context, name string, p *crm.Policy) error {
	pol, err := convertPolicy[run.GoogleIamV1Policy](p)
	if err != nil {
		return err
	}
	_, err = c.s.SetIamPolicy(name, &run.GoogleIamV1SetIamPolicyRequest{Policy: pol}).Context(ctx).Do()
	return err
}

// --- Secret Manager ---

type sdkSecrets struct {
	s *secretmanager.ProjectsSecretsService
}

func (c *sdkSecrets) GetSecret(ctx context.Context, name string) (*secretmanager.Secret, error) {
	return c.s.Get(name).Context(ctx).Do()
}

func (c *sdkSecrets) CreateSecret(ctx context.Context, project, id string, s *secretmanager.Secret) error {
	_, err := c.s.Create("projects/"+project, s).SecretId(id).Context(ctx).Do()
	return err
}

func (c *sdkSecrets) AccessLatest(ctx context.Context, secret string) ([]byte, error) {
	v, err := c.s.Versions.Access(secret + "/versions/latest").Context(ctx).Do()
	if err != nil {
		// A secret with no enabled version answers 404 or, for one whose
		// versions are all disabled, 400 FAILED_PRECONDITION.
		if errorCode(err) == 400 && strings.Contains(err.Error(), "FAILED_PRECONDITION") {
			return nil, apiErr404(err)
		}
		return nil, err
	}
	return base64.StdEncoding.DecodeString(v.Payload.Data)
}

func (c *sdkSecrets) AddVersion(ctx context.Context, secret string, data []byte) error {
	_, err := c.s.AddVersion(secret, &secretmanager.AddSecretVersionRequest{
		Payload: &secretmanager.SecretPayload{Data: base64.StdEncoding.EncodeToString(data)},
	}).Context(ctx).Do()
	return err
}

func (c *sdkSecrets) GetSecretPolicy(ctx context.Context, name string) (*crm.Policy, error) {
	p, err := c.s.GetIamPolicy(name).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	return convertPolicy[crm.Policy](p)
}

func (c *sdkSecrets) SetSecretPolicy(ctx context.Context, name string, p *crm.Policy) error {
	pol, err := convertPolicy[secretmanager.Policy](p)
	if err != nil {
		return err
	}
	_, err = c.s.SetIamPolicy(name, &secretmanager.SetIamPolicyRequest{Policy: pol}).Context(ctx).Do()
	return err
}

// apiErr404 reports err as a 404, which is what "no version to read"
// means to the caller.
func apiErr404(err error) error { return &googleapi.Error{Code: 404, Message: err.Error()} }

// convertPolicy converts between the IAM policy types each Google API
// generates for itself. Their JSON is the same.
func convertPolicy[T any](from any) (*T, error) {
	raw, err := json.Marshal(from)
	if err != nil {
		return nil, err
	}
	var to T
	if err := json.Unmarshal(raw, &to); err != nil {
		return nil, err
	}
	return &to, nil
}
