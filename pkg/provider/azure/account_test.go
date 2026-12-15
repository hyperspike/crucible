package azure

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appcontainers/armappcontainers/v3"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// fakeApps is Container Apps and the custom role definitions. Like ARM,
// a job read back carries its secrets' names but not their values.
type fakeApps struct {
	mu      sync.Mutex
	az      *fakeAzure
	envs    map[string]*armappcontainers.ManagedEnvironment
	jobs    map[string]*armappcontainers.Job
	secrets map[string]map[string]string
	defs    map[string]armauthorization.RoleDefinition
	puts    int
}

func newFakeApps(az *fakeAzure) *fakeApps {
	return &fakeApps{
		az: az, envs: map[string]*armappcontainers.ManagedEnvironment{}, jobs: map[string]*armappcontainers.Job{},
		secrets: map[string]map[string]string{}, defs: map[string]armauthorization.RoleDefinition{},
	}
}

func (f *fakeApps) GetEnvironment(_ context.Context, _, name string) (*armappcontainers.ManagedEnvironment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.envs[name]
	if !ok {
		return nil, notFound()
	}
	return clone(e), nil
}

func (f *fakeApps) PutEnvironment(_ context.Context, rg, name string, env armappcontainers.ManagedEnvironment) (*armappcontainers.ManagedEnvironment, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts++
	env.ID = new("/subscriptions/" + testSubscription + "/resourceGroups/" + rg + "/providers/Microsoft.App/managedEnvironments/" + name)
	f.envs[name] = &env
	return clone(&env), nil
}

func (f *fakeApps) GetJob(_ context.Context, _, name string) (*armappcontainers.Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[name]
	if !ok {
		return nil, notFound()
	}
	out := clone(j)
	out.Tags = cloneTags(j.Tags)
	return out, nil
}

func (f *fakeApps) JobSecret(_ context.Context, _, job, secret string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.jobs[job]; !ok {
		return "", notFound()
	}
	return f.secrets[job][secret], nil
}

func (f *fakeApps) PutJob(_ context.Context, _, name string, job armappcontainers.Job) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.puts++
	cfg := job.Properties.Configuration
	vals := map[string]string{}
	for _, s := range cfg.Secrets {
		if deref(s.Value) == "" {
			return apiErr(400, "ContainerAppSecretInvalid")
		}
		vals[deref(s.Name)] = deref(s.Value)
	}
	f.secrets[name] = vals
	// Values aren't read back.
	stored := clone(&job)
	stored.Tags = cloneTags(job.Tags)
	p := *job.Properties
	c := *cfg
	c.Secrets = nil
	for _, s := range cfg.Secrets {
		c.Secrets = append(c.Secrets, &armappcontainers.Secret{Name: s.Name})
	}
	p.Configuration = &c
	stored.Properties = &p
	f.jobs[name] = stored
	return nil
}

func (f *fakeApps) PutRoleDefinition(_ context.Context, scope, id string, def armauthorization.RoleDefinition) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.ContainsFunc(def.Properties.AssignableScopes, func(s *string) bool { return deref(s) == scope }) {
		return apiErr(400, "InvalidAssignableScope")
	}
	f.defs[id] = def
	return nil
}

func (f *fakeApps) ListAssignmentsAt(_ context.Context, scope string) ([]*armauthorization.RoleAssignment, error) {
	f.az.mu.Lock()
	defer f.az.mu.Unlock()
	var out []*armauthorization.RoleAssignment
	for _, ra := range f.az.assignments {
		if strings.EqualFold(deref(ra.Properties.Scope), scope) {
			c := clone(ra)
			c.Properties = clone(ra.Properties)
			out = append(out, c)
		}
	}
	return out, nil
}

const (
	testHubPrincipal = "00000000-0000-0000-0000-0000000000b0"
	testRegistry     = "/subscriptions/" + testSubscription + "/resourceGroups/acr/providers/" +
		"Microsoft.ContainerRegistry/registries/example"
	testClusterGroup = "prod-eus2"
)

func testAccountOptions() AccountOptions {
	return AccountOptions{
		SubscriptionID: testSubscription, Region: testRegion, ResourceGroup: testGroup,
		ClusterGroups: []string{testClusterGroup}, Image: "example.azurecr.io/crucible/seed:v1",
		Registry: testRegistry, HubPrincipal: testHubPrincipal,
	}
}

func newTestAccount() (*fakeAzure, *fakeApps, *accountInit) {
	az := newFakeAzure()
	for i, name := range append(slices.Clone(seedRoleNames), roleAcrPull) {
		if _, ok := az.roleNames[name]; !ok {
			az.roleNames[name] = nameUUID("role", name, string(rune('a'+i)))
		}
	}
	apps := newFakeApps(az)
	p := az.provider()
	return az, apps, &accountInit{p: p, apps: apps, roles: apps}
}

// TestInitAccount: a first run makes everything; a second changes
// nothing and keeps the key.
func TestInitAccount(t *testing.T) {
	ctx := context.Background()
	az, apps, a := newTestAccount()
	res, err := a.run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := az.groups[testClusterGroup]; !ok {
		t.Error("the cluster's resource group wasn't made")
	}
	job := apps.jobs[DefaultSeedJob]
	if job == nil || res.Job != a.p.resourceID("Microsoft.App/jobs", DefaultSeedJob) {
		t.Fatalf("job %v, result %+v", job, res)
	}
	key, err := seed.ParseSeedKey(apps.secrets[DefaultSeedJob][seedKeySecret])
	if err != nil || key.PublicKey() != res.PublicKey {
		t.Fatalf("stored key: %v", err)
	}
	// The job checks out for the launcher.
	c, err := seedContainer(job)
	if err != nil {
		t.Fatal(err)
	}
	if deref(c.Image) != testAccountOptions().Image || !slices.ContainsFunc(c.Env, func(e *armappcontainers.EnvironmentVar) bool {
		return deref(e.Name) == seed.SeedKeyEnv && deref(e.SecretRef) == seedKeySecret && e.Value == nil
	}) {
		t.Errorf("container %+v", c)
	}
	mi := az.identities[DefaultSeedJob]
	if _, ok := job.Identity.UserAssignedIdentities[deref(mi.ID)]; !ok {
		t.Error("the job doesn't run as the seed's identity")
	}
	if r := job.Properties.Configuration.Registries; len(r) != 1 || deref(r[0].Server) != "example.azurecr.io" {
		t.Errorf("registries %+v", r)
	}

	// The seed holds the five roles on the cluster group and AcrPull on
	// the registry, nothing else.
	seedRoles := az.rolesOf(deref(mi.Properties.PrincipalID))
	if len(seedRoles) != len(seedRoleNames)+1 {
		t.Errorf("seed roles %v", seedRoles)
	}
	for _, r := range seedRoles {
		if !strings.HasSuffix(r, "/resourceGroups/"+testClusterGroup) && !strings.HasSuffix(r, testRegistry) {
			t.Errorf("seed role outside its scopes: %s", r)
		}
	}
	// The hub holds the launcher role on the job alone.
	hub := az.rolesOf(testHubPrincipal)
	launcher := nameUUID("seed launcher", res.Job)
	if len(hub) != 1 || !strings.HasPrefix(hub[0], launcher+" on "+res.Job) {
		t.Errorf("hub roles %v", hub)
	}
	def := apps.defs[launcher].Properties
	actions := make([]string, 0, len(def.Permissions[0].Actions))
	for _, p := range def.Permissions[0].Actions {
		actions = append(actions, *p)
	}
	if !slices.Equal(actions, launcherActions) {
		t.Errorf("launcher actions %v", actions)
	}

	puts, assignments := apps.puts, len(az.assignments)
	again, err := a.run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	if again.PublicKey != res.PublicKey {
		t.Error("a second run replaced the seed key")
	}
	if apps.puts != puts || len(az.assignments) != assignments {
		t.Errorf("a second run put %d resources and made %d assignments", apps.puts-puts, len(az.assignments)-assignments)
	}
}

// TestInitAccountUpdates: a new image or hub changes the job and the
// launcher role's assignment in place; the old hub loses its access.
func TestInitAccountUpdates(t *testing.T) {
	ctx := context.Background()
	az, apps, a := newTestAccount()
	first, err := a.run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	apps.jobs[DefaultSeedJob].Tags["team"] = new("platform")

	opts := testAccountOptions()
	opts.Image = strings.Replace(opts.Image, ":v1", ":v2", 1)
	opts.HubPrincipal = "00000000-0000-0000-0000-0000000000b1"
	puts := apps.puts
	res, err := a.run(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	if apps.puts != puts+1 {
		t.Errorf("puts %d, want one job update", apps.puts-puts)
	}
	job := apps.jobs[DefaultSeedJob]
	if deref(job.Properties.Template.Containers[0].Image) != opts.Image || deref(job.Tags["team"]) != "platform" {
		t.Errorf("job after update: image %s, tags %v", deref(job.Properties.Template.Containers[0].Image), job.Tags)
	}
	if res.PublicKey != first.PublicKey || apps.secrets[DefaultSeedJob][seedKeySecret] == "" {
		t.Error("the update lost the seed key")
	}
	if got := az.rolesOf(testHubPrincipal); len(got) != 0 {
		t.Errorf("the old hub kept %v", got)
	}
	if got := az.rolesOf(opts.HubPrincipal); len(got) != 1 {
		t.Errorf("the new hub has %v", got)
	}
}

// TestInitAccountRefuses: bad options, and resources of the same name
// that crucible didn't make.
func TestInitAccountRefuses(t *testing.T) {
	ctx := context.Background()
	for name, mod := range map[string]func(*AccountOptions){
		"no image":        func(o *AccountOptions) { o.Image = "" },
		"bad hub":         func(o *AccountOptions) { o.HubPrincipal = "hub-crucible-operator" },
		"no groups":       func(o *AccountOptions) { o.ClusterGroups = nil },
		"bad name":        func(o *AccountOptions) { o.Job = "Crucible_Seed" },
		"bad registry":    func(o *AccountOptions) { o.Registry = "example.azurecr.io" },
		"image no server": func(o *AccountOptions) { o.Image = "crucible/seed:v1" },
	} {
		opts := testAccountOptions()
		mod(&opts)
		if _, _, a := newTestAccount(); func() error { _, err := a.run(ctx, opts); return err }() == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	az, _, a := newTestAccount()
	az.identities[DefaultSeedJob] = &armmsi.Identity{Name: new(DefaultSeedJob), Properties: &armmsi.UserAssignedIdentityProperties{}, Tags: map[string]*string{
		v1alpha1.TagManagedBy: new("someone"),
	}}
	if _, err := a.run(ctx, testAccountOptions()); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("adopted someone else's identity: %v", err)
	}

	_, apps, a := newTestAccount()
	apps.jobs[DefaultSeedJob] = &armappcontainers.Job{Name: new(DefaultSeedJob)}
	if _, err := a.run(ctx, testAccountOptions()); err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("adopted someone else's job: %v", err)
	}
}
