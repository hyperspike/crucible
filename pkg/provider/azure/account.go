package azure

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appcontainers/armappcontainers/v3"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v3"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// Seed job settings `crucible account init azure` applies.
const (
	// DefaultSeedJob is the seed job's name, and its managed identity's,
	// its Container Apps environment's and its resource group's.
	DefaultSeedJob = "crucible-seed"
	// seedReplicaTimeout is how long one execution may run: Container
	// Apps can't change it per execution, so it covers the whole seed.
	seedReplicaTimeout = 7200
	// seedKeySecret is the job's secret holding the seed key.
	seedKeySecret = "seed-key"
	// seedContainerName is the job's one container.
	seedContainerName = "seed"
)

// seedRoleNames are the seed's roles on each cluster resource group:
// everything crucible-operator needs there, since the seed creates what
// it then hands over (see the table in docs/azure.md).
var seedRoleNames = []string{
	"Azure Kubernetes Service Contributor Role",
	"Network Contributor",
	"Managed Identity Contributor",
	"Managed Identity Operator",
	"Role Based Access Control Administrator",
}

// roleAcrPull lets the job pull the seed image from a registry with the
// seed's identity.
const roleAcrPull = "AcrPull"

// launcherActions are all the hub may do with the job: read it, start it,
// and read its executions.
var launcherActions = []string{
	"Microsoft.App/jobs/read",
	"Microsoft.App/jobs/start/action",
	"Microsoft.App/jobs/executions/read",
}

// appsAPI is the part of Container Apps account init calls. Its puts wait
// for their operation.
type appsAPI interface {
	GetEnvironment(ctx context.Context, rg, name string) (*armappcontainers.ManagedEnvironment, error)
	PutEnvironment(ctx context.Context, rg, name string, env armappcontainers.ManagedEnvironment) (*armappcontainers.ManagedEnvironment, error)
	GetJob(ctx context.Context, rg, name string) (*armappcontainers.Job, error)
	// JobSecret is the value of one of the job's secrets, or "".
	JobSecret(ctx context.Context, rg, job, secret string) (string, error)
	PutJob(ctx context.Context, rg, name string, job armappcontainers.Job) error
}

// launcherRoleAPI is the part of Azure RBAC account init calls beyond the
// provider's.
type launcherRoleAPI interface {
	PutRoleDefinition(ctx context.Context, scope, id string, def armauthorization.RoleDefinition) error
	// ListAssignmentsAt lists every role assignment at exactly scope.
	ListAssignmentsAt(ctx context.Context, scope string) ([]*armauthorization.RoleAssignment, error)
}

// AccountOptions are what `crucible account init azure` sets up a
// workload subscription's seed job with.
type AccountOptions struct {
	SubscriptionID string
	// TenantID, when set, is the tenant to sign in to.
	TenantID string
	Region   string
	// ResourceGroup holds the job, its identity and its environment; empty
	// means DefaultSeedJob.
	ResourceGroup string
	// Job is the job's name, and its identity's; empty means
	// DefaultSeedJob.
	Job string
	// Environment is an existing Container Apps environment's resource
	// ID. Empty means one called Job, in ResourceGroup, made if missing.
	Environment string
	// ClusterGroups are the resource groups the seed creates clusters in,
	// made if missing. The seed's identity gets crucible-operator's roles
	// on each.
	ClusterGroups []string
	// Image is the seed image.
	Image string
	// Registry, when set, is the resource ID of the container registry
	// holding Image. The seed's identity gets AcrPull on it, and the job
	// pulls with that identity.
	Registry string
	// HubPrincipal is the object (principal) ID of the hub
	// crucible-operator's managed identity, the one principal allowed to
	// start the job.
	HubPrincipal string
}

// AccountResult is what the hub needs to launch seeds in the
// subscription.
type AccountResult struct {
	// Job is the job's resource ID, for each Seed's spec.function.
	Job      string
	Identity string
	// PublicKey is the seed's public key, for each Seed's spec.publicKey.
	PublicKey string
}

// accountInit sets up one subscription. Its clients are swapped out in
// tests. p's resource group is the seed's.
type accountInit struct {
	p     *Provider
	apps  appsAPI
	roles launcherRoleAPI
}

// InitAccount installs the seed job in a workload subscription with
// azidentity's default credentials: the seed's resource group, a managed
// identity with crucible-operator's roles on each cluster resource group
// (and AcrPull on the registry), a Container Apps environment unless one
// is given, the job, running as that identity with a new seed key unless
// it already has one, and a custom role that lets the hub read and start
// the job and read its executions, assigned to the hub on the job alone.
// It can be run again: it brings each piece in line with opts and keeps
// the seed key, so Seeds that name its public key keep working.
//
// Microsoft.App must be registered in the subscription.
func InitAccount(ctx context.Context, opts AccountOptions) (*AccountResult, error) {
	if opts.SubscriptionID == "" || opts.Region == "" {
		return nil, errors.New("a subscription and a region are required")
	}
	cred, err := azidentity.NewDefaultAzureCredential(&azidentity.DefaultAzureCredentialOptions{TenantID: opts.TenantID})
	if err != nil {
		return nil, fmt.Errorf("azure credentials: %w", err)
	}
	p, err := newSDKProvider(opts.SubscriptionID, cred)
	if err != nil {
		return nil, err
	}
	p.subscription, p.tenant, p.region = opts.SubscriptionID, opts.TenantID, opts.Region
	apps, err := newSDKApps(opts.SubscriptionID, cred)
	if err != nil {
		return nil, err
	}
	rds, err := armauthorization.NewRoleDefinitionsClient(cred, nil)
	if err != nil {
		return nil, fmt.Errorf("role definitions client: %w", err)
	}
	ras, err := armauthorization.NewRoleAssignmentsClient(opts.SubscriptionID, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("role assignments client: %w", err)
	}
	a := &accountInit{p: p, apps: apps, roles: &sdkLauncherRoles{definitions: rds, assignments: ras}}
	return a.run(ctx, opts)
}

func (a *accountInit) run(ctx context.Context, opts AccountOptions) (*AccountResult, error) {
	if opts.Job == "" {
		opts.Job = DefaultSeedJob
	}
	if opts.ResourceGroup == "" {
		opts.ResourceGroup = DefaultSeedJob
	}
	if err := a.check(opts); err != nil {
		return nil, err
	}
	a.p.resourceGroup = opts.ResourceGroup
	owner := "SeedJob/" + opts.Job

	for _, g := range append([]string{opts.ResourceGroup}, opts.ClusterGroups...) {
		if err := a.ensureGroup(ctx, g); err != nil {
			return nil, err
		}
	}
	mi, err := a.identity(ctx, opts.Job, owner)
	if err != nil {
		return nil, err
	}
	principal := deref(mi.Properties.PrincipalID)
	grants, err := a.seedGrants(ctx, opts)
	if err != nil {
		return nil, err
	}
	if err := a.p.setRoles(ctx, principal, grants); err != nil {
		return nil, err
	}

	env := opts.Environment
	if env == "" {
		if env, err = a.environment(ctx, opts.Job, owner); err != nil {
			return nil, err
		}
	}
	key, err := a.seedKey(ctx, opts.ResourceGroup, opts.Job, owner)
	if err != nil {
		return nil, err
	}
	job := a.p.resourceID("Microsoft.App/jobs", opts.Job)
	if err := a.ensureJob(ctx, opts, owner, a.jobSpec(opts, owner, env, mi, key)); err != nil {
		return nil, err
	}
	if err := a.hubAccess(ctx, opts, job); err != nil {
		return nil, err
	}
	return &AccountResult{Job: job, Identity: deref(mi.ID), PublicKey: key.PublicKey()}, nil
}

func (a *accountInit) check(opts AccountOptions) error {
	if opts.Image == "" {
		return errors.New("an image is required")
	}
	if !guid.MatchString(opts.HubPrincipal) {
		return fmt.Errorf("hub principal %q must be the hub identity's principal (object) ID", opts.HubPrincipal)
	}
	if len(opts.ClusterGroups) == 0 {
		return errors.New("at least one cluster resource group is required: the seed's roles are granted there")
	}
	// Container Apps job names: lowercase letters, digits and -, at most 32.
	if len(opts.Job) < 2 || len(opts.Job) > 32 || !azName.MatchString(opts.Job) || strings.ContainsAny(opts.Job, "._") {
		return fmt.Errorf("job name %q must be 2-32 lowercase letters, digits and -", opts.Job)
	}
	for _, id := range []string{opts.Environment, opts.Registry} {
		if id == "" {
			continue
		}
		if _, err := arm.ParseResourceID(id); err != nil {
			return fmt.Errorf("%q is not a resource ID: %w", id, err)
		}
	}
	if opts.Registry != "" {
		if host, _, _ := strings.Cut(opts.Image, "/"); !strings.Contains(host, ".") {
			return fmt.Errorf("image %s names no registry server", opts.Image)
		}
	}
	return nil
}

func (a *accountInit) ensureGroup(ctx context.Context, name string) error {
	_, err := a.p.groups.GetGroup(ctx, name)
	if err == nil {
		return nil
	}
	if !isNotFound(err) {
		return fmt.Errorf("resource group %s: %w", name, err)
	}
	err = a.p.groups.CreateGroup(ctx, name, armresources.ResourceGroup{
		Location: new(a.p.region),
		Tags:     map[string]*string{v1alpha1.TagManagedBy: new(managedBy)},
	})
	if err != nil {
		return fmt.Errorf("create resource group %s: %w", name, err)
	}
	return nil
}

// accountTags mark what account init makes as crucible's, for this job.
func accountTags(owner string) map[string]*string {
	return map[string]*string{v1alpha1.TagManagedBy: new(managedBy), v1alpha1.TagResource: new(owner)}
}

func ownsAccount(t map[string]*string, owner string) bool {
	return tag(t, v1alpha1.TagManagedBy) == managedBy && tag(t, v1alpha1.TagResource) == owner
}

func notOurs(what, name, owner string) error {
	return fmt.Errorf("%s %s exists but is not tagged %s=crucible, %s=%s; crucible will not adopt it",
		what, name, v1alpha1.TagManagedBy, v1alpha1.TagResource, owner)
}

func (a *accountInit) identity(ctx context.Context, name, owner string) (*armmsi.Identity, error) {
	mi, err := a.p.msi.GetIdentity(ctx, a.p.resourceGroup, name)
	switch {
	case isNotFound(err):
		mi, err = a.p.msi.PutIdentity(ctx, a.p.resourceGroup, name, armmsi.Identity{
			Location: new(a.p.region), Tags: accountTags(owner),
		})
		if err != nil {
			return nil, fmt.Errorf("create managed identity %s: %w", name, err)
		}
	case err != nil:
		return nil, fmt.Errorf("managed identity %s: %w", name, err)
	case !ownsAccount(mi.Tags, owner):
		return nil, notOurs("managed identity", name, owner)
	}
	if mi.Properties == nil || mi.Properties.PrincipalID == nil {
		return nil, fmt.Errorf("managed identity %s has no principal yet", name)
	}
	return mi, nil
}

// seedGrants are the seed identity's roles: crucible-operator's on each
// cluster group, and AcrPull on the registry.
func (a *accountInit) seedGrants(ctx context.Context, opts AccountOptions) ([]grant, error) {
	var out []grant
	for _, g := range opts.ClusterGroups {
		scope := a.p.subscriptionID() + "/resourceGroups/" + g
		for _, name := range seedRoleNames {
			role, err := a.p.resolveRole(ctx, name, scope)
			if err != nil {
				return nil, err
			}
			out = append(out, grant{scope: scope, role: role})
		}
	}
	if opts.Registry != "" {
		role, err := a.p.resolveRole(ctx, roleAcrPull, opts.Registry)
		if err != nil {
			return nil, err
		}
		out = append(out, grant{scope: opts.Registry, role: role})
	}
	return out, nil
}

// environment returns the ID of the job's Container Apps environment,
// making it if it's missing.
func (a *accountInit) environment(ctx context.Context, name, owner string) (string, error) {
	env, err := a.apps.GetEnvironment(ctx, a.p.resourceGroup, name)
	switch {
	case isNotFound(err):
		// No log destination: the seed's output goes to the execution's
		// console logs, and a workspace is the user's to add.
		env, err = a.apps.PutEnvironment(ctx, a.p.resourceGroup, name, armappcontainers.ManagedEnvironment{
			Location: new(a.p.region), Tags: accountTags(owner),
			Properties: &armappcontainers.ManagedEnvironmentProperties{},
		})
		if err != nil {
			return "", fmt.Errorf("create container apps environment %s: %w", name, err)
		}
	case err != nil:
		return "", fmt.Errorf("container apps environment %s: %w", name, err)
	case !ownsAccount(env.Tags, owner):
		return "", notOurs("container apps environment", name, owner)
	}
	return deref(env.ID), nil
}

// seedKey returns the job's seed key, or a new one if the job doesn't
// exist or has none: a new key would break every Seed that names the old
// one's public half.
func (a *accountInit) seedKey(ctx context.Context, rg, name, owner string) (*seed.SeedKey, error) {
	job, err := a.apps.GetJob(ctx, rg, name)
	switch {
	case isNotFound(err):
		return seed.GenerateSeedKey()
	case err != nil:
		return nil, fmt.Errorf("job %s: %w", name, err)
	case !ownsAccount(job.Tags, owner):
		return nil, notOurs("job", name, owner)
	}
	v, err := a.apps.JobSecret(ctx, rg, name, seedKeySecret)
	if err != nil {
		return nil, fmt.Errorf("job %s secrets: %w", name, err)
	}
	if v == "" {
		return seed.GenerateSeedKey()
	}
	key, err := seed.ParseSeedKey(strings.TrimSpace(v))
	if err != nil {
		return nil, fmt.Errorf("job %s secret %s: %w", name, seedKeySecret, err)
	}
	return key, nil
}

// jobSpec is the job account init wants.
func (a *accountInit) jobSpec(opts AccountOptions, owner, env string, mi *armmsi.Identity, key *seed.SeedKey) armappcontainers.Job {
	miID := deref(mi.ID)
	cfg := &armappcontainers.JobConfiguration{
		TriggerType:       new(armappcontainers.TriggerTypeManual),
		ReplicaTimeout:    new(int32(seedReplicaTimeout)),
		ReplicaRetryLimit: new(int32(1)),
		// One seed is one replica: two would race to create the same
		// cluster.
		ManualTriggerConfig: &armappcontainers.JobConfigurationManualTriggerConfig{
			Parallelism: new(int32(1)), ReplicaCompletionCount: new(int32(1)),
		},
		Secrets: []*armappcontainers.Secret{{Name: new(seedKeySecret), Value: new(key.String())}},
	}
	if opts.Registry != "" {
		host, _, _ := strings.Cut(opts.Image, "/")
		cfg.Registries = []*armappcontainers.RegistryCredentials{{Server: new(host), Identity: new(miID)}}
	}
	return armappcontainers.Job{
		Location: new(a.p.region),
		Tags:     accountTags(owner),
		Identity: &armappcontainers.ManagedServiceIdentity{
			Type:                   new(armappcontainers.ManagedServiceIdentityTypeUserAssigned),
			UserAssignedIdentities: map[string]*armappcontainers.UserAssignedIdentity{miID: {}},
		},
		Properties: &armappcontainers.JobProperties{
			EnvironmentID: new(env),
			Configuration: cfg,
			Template: &armappcontainers.JobTemplate{Containers: []*armappcontainers.Container{{
				Name:  new(seedContainerName),
				Image: new(opts.Image),
				// AZURE_CLIENT_ID tells the seed which of the job's
				// identities to use.
				Env: []*armappcontainers.EnvironmentVar{
					{Name: new("AZURE_CLIENT_ID"), Value: mi.Properties.ClientID},
					{Name: new(seed.SeedKeyEnv), SecretRef: new(seedKeySecret)},
				},
				Resources: &armappcontainers.ContainerResources{CPU: new(0.5), Memory: new("1Gi")},
			}}},
		},
	}
}

// ensureJob puts the job unless it already matches want. Azure doesn't
// read secrets back with the job, so a match is judged on the rest, and
// seedKey has already checked the key.
func (a *accountInit) ensureJob(ctx context.Context, opts AccountOptions, owner string, want armappcontainers.Job) error {
	have, err := a.apps.GetJob(ctx, opts.ResourceGroup, opts.Job)
	switch {
	case isNotFound(err):
	case err != nil:
		return fmt.Errorf("job %s: %w", opts.Job, err)
	case !ownsAccount(have.Tags, owner):
		return notOurs("job", opts.Job, owner)
	case jobMatches(have, &want):
		return nil
	default:
		// Keep tags someone else added.
		for k, v := range have.Tags {
			if _, ok := want.Tags[k]; !ok {
				want.Tags[k] = v
			}
		}
	}
	err = retryPropagation(ctx, func() error { return a.apps.PutJob(ctx, opts.ResourceGroup, opts.Job, want) })
	if err != nil {
		return fmt.Errorf("put job %s: %w", opts.Job, err)
	}
	return nil
}

func jobMatches(have, want *armappcontainers.Job) bool {
	h, w := have.Properties, want.Properties
	if h == nil || h.Configuration == nil || h.Template == nil || len(h.Template.Containers) != 1 || have.Identity == nil {
		return false
	}
	hc, wc := h.Configuration, w.Configuration
	hk, wk := h.Template.Containers[0], w.Template.Containers[0]
	return strings.EqualFold(deref(h.EnvironmentID), deref(w.EnvironmentID)) &&
		sameFold(slices.Collect(maps.Keys(have.Identity.UserAssignedIdentities)), slices.Collect(maps.Keys(want.Identity.UserAssignedIdentities))) &&
		deref(hc.TriggerType) == deref(wc.TriggerType) && deref(hc.ReplicaTimeout) == deref(wc.ReplicaTimeout) &&
		deref(hc.ReplicaRetryLimit) == deref(wc.ReplicaRetryLimit) &&
		hc.ManualTriggerConfig != nil && deref(hc.ManualTriggerConfig.Parallelism) == 1 &&
		deref(hc.ManualTriggerConfig.ReplicaCompletionCount) == 1 &&
		sameRegistries(hc.Registries, wc.Registries) &&
		slices.ContainsFunc(hc.Secrets, func(s *armappcontainers.Secret) bool { return deref(s.Name) == seedKeySecret }) &&
		deref(hk.Image) == deref(wk.Image) && sameEnvVars(hk.Env, wk.Env) &&
		hk.Resources != nil && deref(hk.Resources.CPU) == deref(wk.Resources.CPU) &&
		deref(hk.Resources.Memory) == deref(wk.Resources.Memory)
}

func sameRegistries(a, b []*armappcontainers.RegistryCredentials) bool {
	return slices.EqualFunc(a, b, func(x, y *armappcontainers.RegistryCredentials) bool {
		return strings.EqualFold(deref(x.Server), deref(y.Server)) && strings.EqualFold(deref(x.Identity), deref(y.Identity))
	})
}

func sameEnvVars(a, b []*armappcontainers.EnvironmentVar) bool {
	return slices.EqualFunc(a, b, func(x, y *armappcontainers.EnvironmentVar) bool {
		return deref(x.Name) == deref(y.Name) && deref(x.Value) == deref(y.Value) && deref(x.SecretRef) == deref(y.SecretRef)
	})
}

// launcherRoleName is the hub's custom role for one job. Role names are
// unique in a tenant, so it names the job's whole ID.
func launcherRoleName(job string) string { return "crucible seed launcher " + job }

// hubAccess defines the launcher role on the seed's resource group,
// assigns it to the hub on the job, and removes it from anyone else
// there: the job is crucible's, so a hub that was replaced loses its
// access.
func (a *accountInit) hubAccess(ctx context.Context, opts AccountOptions, job string) error {
	group := a.p.groupID()
	roleID := nameUUID("seed launcher", job)
	err := a.roles.PutRoleDefinition(ctx, group, roleID, armauthorization.RoleDefinition{
		Properties: &armauthorization.RoleDefinitionProperties{
			RoleName:         new(launcherRoleName(job)),
			Description:      new("Lets a crucible hub read and start the seed job " + opts.Job + " and read its executions."),
			RoleType:         new("CustomRole"),
			Permissions:      []*armauthorization.Permission{{Actions: ptrs(launcherActions)}},
			AssignableScopes: []*string{new(group)},
		},
	})
	if err != nil {
		return fmt.Errorf("define role %s: %w", launcherRoleName(job), err)
	}
	if err := a.p.assign(ctx, opts.HubPrincipal, grant{scope: job, role: roleID}, true); err != nil {
		return err
	}
	ras, err := a.roles.ListAssignmentsAt(ctx, job)
	if err != nil {
		return fmt.Errorf("role assignments on job %s: %w", opts.Job, err)
	}
	for _, ra := range ras {
		q := ra.Properties
		if q == nil || roleGUID(deref(q.RoleDefinitionID)) != roleID || strings.EqualFold(deref(q.PrincipalID), opts.HubPrincipal) ||
			!strings.EqualFold(deref(q.Scope), job) {
			continue
		}
		if err := a.p.authz.DeleteRoleAssignment(ctx, deref(ra.ID)); err != nil && !isNotFound(err) {
			return fmt.Errorf("remove the launcher role from %s: %w", deref(q.PrincipalID), err)
		}
	}
	return nil
}

func ptrs(s []string) []*string {
	out := make([]*string, len(s))
	for i := range s {
		out[i] = &s[i]
	}
	return out
}

// --- Container Apps ---

type sdkApps struct {
	envs *armappcontainers.ManagedEnvironmentsClient
	jobs *armappcontainers.JobsClient
}

func newSDKApps(subscription string, cred azcore.TokenCredential) (*sdkApps, error) {
	f, err := armappcontainers.NewClientFactory(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("container apps client: %w", err)
	}
	return &sdkApps{envs: f.NewManagedEnvironmentsClient(), jobs: f.NewJobsClient()}, nil
}

// putPoll is how often a put's operation is checked.
var putPoll = &runtime.PollUntilDoneOptions{Frequency: 5 * time.Second}

func (c *sdkApps) GetEnvironment(ctx context.Context, rg, name string) (*armappcontainers.ManagedEnvironment, error) {
	r, err := c.envs.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.ManagedEnvironment, nil
}

func (c *sdkApps) PutEnvironment(ctx context.Context, rg, name string, env armappcontainers.ManagedEnvironment) (*armappcontainers.ManagedEnvironment, error) {
	p, err := c.envs.BeginCreateOrUpdate(ctx, rg, name, env, nil)
	if err != nil {
		return nil, err
	}
	r, err := p.PollUntilDone(ctx, putPoll)
	if err != nil {
		return nil, err
	}
	return &r.ManagedEnvironment, nil
}

func (c *sdkApps) GetJob(ctx context.Context, rg, name string) (*armappcontainers.Job, error) {
	r, err := c.jobs.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.Job, nil
}

func (c *sdkApps) JobSecret(ctx context.Context, rg, job, secret string) (string, error) {
	r, err := c.jobs.ListSecrets(ctx, rg, job, nil)
	if err != nil {
		return "", err
	}
	for _, s := range r.Value {
		if s != nil && deref(s.Name) == secret {
			return deref(s.Value), nil
		}
	}
	return "", nil
}

func (c *sdkApps) PutJob(ctx context.Context, rg, name string, job armappcontainers.Job) error {
	p, err := c.jobs.BeginCreateOrUpdate(ctx, rg, name, job, nil)
	if err != nil {
		return err
	}
	_, err = p.PollUntilDone(ctx, putPoll)
	return err
}

// --- RBAC ---

type sdkLauncherRoles struct {
	definitions *armauthorization.RoleDefinitionsClient
	assignments *armauthorization.RoleAssignmentsClient
}

func (c *sdkLauncherRoles) PutRoleDefinition(ctx context.Context, scope, id string, def armauthorization.RoleDefinition) error {
	_, err := c.definitions.CreateOrUpdate(ctx, scope, id, def, nil)
	return err
}

func (c *sdkLauncherRoles) ListAssignmentsAt(ctx context.Context, scope string) ([]*armauthorization.RoleAssignment, error) {
	var out []*armauthorization.RoleAssignment
	pager := c.assignments.NewListForScopePager(scope, &armauthorization.RoleAssignmentsClientListForScopeOptions{
		Filter: new("atScope()"),
	})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Value...)
	}
	return out, nil
}
