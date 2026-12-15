package gcp

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"

	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/iam/v1"
	run "google.golang.org/api/run/v2"
	"google.golang.org/api/secretmanager/v1"

	"hyperspike.io/crucible/pkg/seed"
)

// fakeAccount is Cloud Run's jobs and Secret Manager. A job reconciles
// for one read after each change, as Cloud Run's do.
type fakeAccount struct {
	mu        sync.Mutex
	jobs      map[string]*run.GoogleCloudRunV2Job
	secrets   map[string]*secretmanager.Secret
	versions  map[string][]string
	policies  map[string]*crm.Policy
	writes    int
	jobWrites int
}

func newFakeAccount() *fakeAccount {
	return &fakeAccount{
		jobs: map[string]*run.GoogleCloudRunV2Job{}, secrets: map[string]*secretmanager.Secret{},
		versions: map[string][]string{}, policies: map[string]*crm.Policy{},
	}
}

func (f *fakeAccount) GetJob(_ context.Context, name string) (*run.GoogleCloudRunV2Job, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	j, ok := f.jobs[name]
	if !ok {
		return nil, notFound()
	}
	out := clone(j)
	j.Reconciling = false
	return out, nil
}

func (f *fakeAccount) CreateJob(_ context.Context, parent, id string, j *run.GoogleCloudRunV2Job) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	f.jobWrites++
	name := parent + "/jobs/" + id
	if _, ok := f.jobs[name]; ok {
		return apiErr(409, "already exists")
	}
	j = clone(j)
	j.Name, j.Reconciling, j.Etag = name, true, "1"
	f.jobs[name] = j
	return nil
}

func (f *fakeAccount) UpdateJob(_ context.Context, name string, j *run.GoogleCloudRunV2Job) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	f.jobWrites++
	have, ok := f.jobs[name]
	if !ok {
		return notFound()
	}
	if j.Etag != have.Etag {
		return apiErr(409, "etag mismatch")
	}
	j = clone(j)
	j.Name, j.Reconciling, j.Etag = name, true, have.Etag+"1"
	f.jobs[name] = j
	return nil
}

func (f *fakeAccount) getPolicy(name string) (*crm.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p, ok := f.policies[name]; ok {
		return copyPolicy(p), nil
	}
	return &crm.Policy{Etag: "0"}, nil
}

func (f *fakeAccount) setPolicy(name string, p *crm.Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	have, ok := f.policies[name]
	if ok && have.Etag != p.Etag {
		return apiErr(409, "etag mismatch")
	}
	p = copyPolicy(p)
	p.Etag += "1"
	f.policies[name] = p
	return nil
}

func (f *fakeAccount) GetJobPolicy(_ context.Context, name string) (*crm.Policy, error) {
	if _, err := f.GetJob(context.Background(), name); err != nil {
		return nil, err
	}
	return f.getPolicy(name)
}

func (f *fakeAccount) SetJobPolicy(_ context.Context, name string, p *crm.Policy) error {
	return f.setPolicy(name, p)
}

func (f *fakeAccount) GetSecret(_ context.Context, name string) (*secretmanager.Secret, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.secrets[name]
	if !ok {
		return nil, notFound()
	}
	return clone(s), nil
}

func (f *fakeAccount) CreateSecret(_ context.Context, project, id string, s *secretmanager.Secret) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	name := "projects/" + project + "/secrets/" + id
	if _, ok := f.secrets[name]; ok {
		return apiErr(409, "already exists")
	}
	if s.Replication == nil {
		return apiErr(400, "replication is required")
	}
	s = clone(s)
	s.Name = name
	f.secrets[name] = s
	return nil
}

func (f *fakeAccount) AccessLatest(_ context.Context, name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.versions[name]
	if len(v) == 0 {
		return nil, notFound()
	}
	return []byte(v[len(v)-1]), nil
}

func (f *fakeAccount) AddVersion(_ context.Context, name string, data []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.writes++
	if _, ok := f.secrets[name]; !ok {
		return notFound()
	}
	f.versions[name] = append(f.versions[name], string(data))
	return nil
}

func (f *fakeAccount) GetSecretPolicy(_ context.Context, name string) (*crm.Policy, error) {
	return f.getPolicy(name)
}

func (f *fakeAccount) SetSecretPolicy(_ context.Context, name string, p *crm.Policy) error {
	return f.setPolicy(name, p)
}

const testHub = "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/" +
	"hub.svc.id.goog/subject/ns/crucible-system/sa/crucible-controller-manager"

func testAccountOptions() AccountOptions {
	return AccountOptions{
		Project: testProject, Region: testRegion, HubPrincipal: testHub,
		Image: testRegion + "-docker.pkg.dev/" + testProject + "/crucible/seed:v1",
	}
}

func newTestAccountInit(g *fakeGCP, f *fakeAccount) *accountInit {
	return &accountInit{p: g.provider(), jobs: f, secrets: f}
}

func roleMembers(p *crm.Policy, role string) []string {
	for _, b := range p.Bindings {
		if b.Role == role && b.Condition == nil {
			return slices.Sorted(slices.Values(b.Members))
		}
	}
	return nil
}

// TestInitAccount: a first run makes everything; a second changes
// nothing and keeps the key.
func TestInitAccount(t *testing.T) {
	ctx := context.Background()
	g, f := newFakeGCP(), newFakeAccount()
	res, err := newTestAccountInit(g, f).run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	job := "projects/" + testProject + "/locations/" + testRegion + "/jobs/" + DefaultSeedJob
	email := DefaultSeedJob + "@" + testProject + ".iam.gserviceaccount.com"
	if res.Job != job || res.ServiceAccount != email {
		t.Fatalf("result %+v", res)
	}
	if !strings.HasPrefix(res.PublicKey, "crucible-seed-public-1:") {
		t.Fatalf("public key %q", res.PublicKey)
	}

	// The seed holds the five roles, and only them.
	if got := memberRoles(g.crm.policy, "serviceAccount:"+email); !slices.Equal(got, seedRoles) {
		t.Errorf("seed roles %v, want %v", got, seedRoles)
	}
	// The key is in the secret, and only the seed can read it.
	secret := "projects/" + testProject + "/secrets/" + DefaultSeedJob + "-key"
	key, err := seed.ParseSeedKey(f.versions[secret][0])
	if err != nil || key.PublicKey() != res.PublicKey {
		t.Fatalf("stored key %v, %v", key, err)
	}
	if got := roleMembers(f.policies[secret], secretAccessor); !slices.Equal(got, []string{"serviceAccount:" + email}) {
		t.Errorf("secret readers %v", got)
	}
	// The job runs as the seed, with the key from the secret.
	j := f.jobs[job]
	tt := j.Template.Template
	if tt.ServiceAccount != email || tt.Containers[0].Image != testAccountOptions().Image || j.Template.TaskCount != 1 {
		t.Errorf("job %+v", tt)
	}
	env := tt.Containers[0].Env[0]
	if env.Name != seed.SeedKeyEnv || env.ValueSource.SecretKeyRef.Secret != secret || env.Value != "" {
		t.Errorf("job env %+v", env)
	}
	// The hub can run it and read executions, nothing more.
	for _, r := range hubJobRoles {
		if got := roleMembers(f.policies[job], r); !slices.Equal(got, []string{testHub}) {
			t.Errorf("%s on the job: %v", r, got)
		}
	}

	// Cloud Run reads the secret back under the project's number.
	f.jobs[job].Template.Template.Containers[0].Env[0].ValueSource.SecretKeyRef.Secret =
		"projects/" + testProjectNumber + "/secrets/" + DefaultSeedJob + "-key"
	writes, projectSets := f.writes, g.crm.sets
	again, err := newTestAccountInit(g, f).run(ctx, testAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	if again.PublicKey != res.PublicKey {
		t.Error("a second run replaced the seed key")
	}
	if f.writes != writes || g.crm.sets != projectSets {
		t.Errorf("a second run wrote %d times", f.writes-writes+g.crm.sets-projectSets)
	}
}

// TestInitAccountUpdates: a new image or hub changes the job and its
// grants in place; the old hub loses its access.
func TestInitAccountUpdates(t *testing.T) {
	ctx := context.Background()
	g, f := newFakeGCP(), newFakeAccount()
	if _, err := newTestAccountInit(g, f).run(ctx, testAccountOptions()); err != nil {
		t.Fatal(err)
	}
	job := "projects/" + testProject + "/locations/" + testRegion + "/jobs/" + DefaultSeedJob
	f.jobs[job].Labels["team"] = "platform"

	opts := testAccountOptions()
	opts.Image = strings.Replace(opts.Image, ":v1", ":v2", 1)
	opts.HubPrincipal = strings.Replace(testHub, "hub.svc", "hub2.svc", 1)
	jobWrites := f.jobWrites
	if _, err := newTestAccountInit(g, f).run(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if f.jobWrites != jobWrites+1 {
		t.Errorf("job writes %d, want one update", f.jobWrites-jobWrites)
	}
	if got := f.jobs[job].Template.Template.Containers[0].Image; got != opts.Image {
		t.Errorf("image %s", got)
	}
	if f.jobs[job].Labels["team"] != "platform" {
		t.Error("the update dropped a label someone else added")
	}
	for _, r := range hubJobRoles {
		if got := roleMembers(f.policies[job], r); !slices.Equal(got, []string{opts.HubPrincipal}) {
			t.Errorf("%s on the job: %v", r, got)
		}
	}
}

// TestInitAccountRefuses: bad options, and resources of the same name
// that crucible didn't make.
func TestInitAccountRefuses(t *testing.T) {
	ctx := context.Background()
	for name, mod := range map[string]func(*AccountOptions){
		"no image": func(o *AccountOptions) { o.Image = "" },
		"bad hub":  func(o *AccountOptions) { o.HubPrincipal = "user:someone@example.com" },
		"bad name": func(o *AccountOptions) { o.Job = "Crucible_Seed" },
	} {
		opts := testAccountOptions()
		mod(&opts)
		if _, err := newTestAccountInit(newFakeGCP(), newFakeAccount()).run(ctx, opts); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	g, f := newFakeGCP(), newFakeAccount()
	secret := "projects/" + testProject + "/secrets/" + DefaultSeedJob + "-key"
	f.secrets[secret] = &secretmanager.Secret{Name: secret}
	_, err := newTestAccountInit(g, f).run(ctx, testAccountOptions())
	if err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("adopted someone else's secret: %v", err)
	}

	g, f = newFakeGCP(), newFakeAccount()
	job := "projects/" + testProject + "/locations/" + testRegion + "/jobs/" + DefaultSeedJob
	f.jobs[job] = &run.GoogleCloudRunV2Job{Name: job}
	_, err = newTestAccountInit(g, f).run(ctx, testAccountOptions())
	if err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("adopted someone else's job: %v", err)
	}

	g, f = newFakeGCP(), newFakeAccount()
	path := "projects/" + testProject + "/serviceAccounts/" + DefaultSeedJob + "@" + testProject + ".iam.gserviceaccount.com"
	g.iam.accounts[path] = &iam.ServiceAccount{Name: path, Email: DefaultSeedJob + "@" + testProject + ".iam.gserviceaccount.com",
		Description: "someone else's"}
	_, err = newTestAccountInit(g, f).run(ctx, testAccountOptions())
	if err == nil || !strings.Contains(err.Error(), "will not adopt") {
		t.Errorf("adopted someone else's service account: %v", err)
	}
}
