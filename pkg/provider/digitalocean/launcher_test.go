package digitalocean

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/fake"
	"hyperspike.io/crucible/pkg/seed"
	"hyperspike.io/crucible/pkg/seed/seedtest"
)

const (
	seedToken    = "seed-token"
	clusterToken = "cluster-token"
	workload     = "prod-nyc3"
	active       = "active"
)

var seedNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

// fakeDroplets is the Droplets and Tags APIs over a map.
type fakeDroplets struct {
	droplets  map[int]*godo.Droplet
	userData  map[int]string
	nextID    int
	createErr error
	deleted   []int
}

func newFakeDroplets() *fakeDroplets {
	return &fakeDroplets{droplets: map[int]*godo.Droplet{}, userData: map[int]string{}, nextID: 1000}
}

func (f *fakeDroplets) ListDropletsByTag(_ context.Context, tag string) ([]godo.Droplet, error) {
	var out []godo.Droplet
	for _, d := range f.droplets {
		if hasTag(d.Tags, tag) {
			out = append(out, *d)
		}
	}
	return out, nil
}

func (f *fakeDroplets) GetDroplet(_ context.Context, id int) (*godo.Droplet, error) {
	d, ok := f.droplets[id]
	if !ok {
		return nil, notFound()
	}
	c := *d
	return &c, nil
}

func (f *fakeDroplets) CreateDroplet(_ context.Context, req *godo.DropletCreateRequest) (*godo.Droplet, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.nextID++
	d := &godo.Droplet{
		ID: f.nextID, Name: req.Name, Status: "new", Tags: slices.Clone(req.Tags),
		Created: seedNow.Format(time.RFC3339),
	}
	f.droplets[d.ID], f.userData[d.ID] = d, req.UserData
	return d, nil
}

func (f *fakeDroplets) DeleteDroplet(_ context.Context, id int) error {
	if _, ok := f.droplets[id]; !ok {
		return notFound()
	}
	delete(f.droplets, id)
	f.deleted = append(f.deleted, id)
	return nil
}

func (f *fakeDroplets) TagDroplet(_ context.Context, id int, tag string) error {
	d, ok := f.droplets[id]
	if !ok {
		return notFound()
	}
	if !hasTag(d.Tags, tag) {
		d.Tags = append(d.Tags, tag)
	}
	return nil
}

func (f *fakeDroplets) UntagDroplet(_ context.Context, id int, tag string) error {
	if d, ok := f.droplets[id]; ok {
		d.Tags = slices.DeleteFunc(d.Tags, func(t string) bool { return t == tag })
	}
	return nil
}

func newTestLauncher(f *fakeDroplets) *Launcher {
	return &Launcher{
		region: "nyc3", token: seedToken, api: f, size: DefaultSeedSize,
		timeout: DefaultSeedTimeout, now: func() time.Time { return seedNow },
	}
}

func testSeed() *v1alpha1.Seed {
	return &v1alpha1.Seed{
		Name: workload, Namespace: "crucible-system", UID: "0b5e1c2d-uid",
		Spec: v1alpha1.SeedSpec{
			Method:  v1alpha1.SeedInstance,
			Image:   "123456",
			Cluster: workload,
		},
	}
}

func testPayload(t *testing.T) seed.Payload {
	t.Helper()
	b, err := os.ReadFile("../../../examples/workload-digitalocean/cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// A seed Droplet has no seed key, so the agent's key goes as it is.
	return seed.Payload{Cluster: workload, Manifests: string(b), ClusterToken: clusterToken,
		Agent: seedtest.Agent(t, workload, "")}
}

func TestLaunchCreatesDropletWithUserData(t *testing.T) {
	f := newFakeDroplets()
	l := newTestLauncher(f)
	s, p := testSeed(), testPayload(t)

	id, err := l.Launch(context.Background(), s, p)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(id)
	d := f.droplets[n]
	if d == nil {
		t.Fatalf("no Droplet %s", id)
	}
	if d.Name != "crucible-seed-prod-nyc3" {
		t.Errorf("name %q", d.Name)
	}
	for _, tag := range []string{tagManagedBy, seedTag(string(s.UID)), clusterTag(workload)} {
		if !hasTag(d.Tags, tag) {
			t.Errorf("Droplet lacks tag %s: %v", tag, d.Tags)
		}
	}
	var ud DropletUserData
	if err := json.Unmarshal([]byte(f.userData[n]), &ud); err != nil {
		t.Fatal(err)
	}
	if ud.Token != seedToken || !reflect.DeepEqual(ud.Payload, p) {
		t.Errorf("user data carries token %q and payload %+v", ud.Token, ud.Payload)
	}

	// Launching again finds the same Droplet.
	again, err := l.Launch(context.Background(), s, p)
	if err != nil || again != id || len(f.droplets) != 1 {
		t.Errorf("relaunch: %q, %v, %d Droplets", again, err, len(f.droplets))
	}
}

func TestLaunchPutsDropletInProject(t *testing.T) {
	ctx := context.Background()
	f := newFakeDroplets()
	projects := newFakeProjects()
	l := newTestLauncher(f)
	l.project = &project{api: projects, name: prodProject}
	s, p := testSeed(), testPayload(t)

	id, err := l.Launch(ctx, s, p)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(id)
	if got := projects.projectOf(dropletURN(n)); got != prodProjectID {
		t.Errorf("Droplet in project %q, want %s", got, prodProjectID)
	}
	// Launching again finds the same Droplet, and leaves it there.
	if again, err := l.Launch(ctx, s, p); err != nil || again != id || len(f.droplets) != 1 ||
		projects.projectOf(dropletURN(n)) != prodProjectID {
		t.Errorf("relaunch: %q, %v, %d Droplets", again, err, len(f.droplets))
	}

	// A project that doesn't exist stops the launch before a Droplet is
	// made.
	f = newFakeDroplets()
	l = newTestLauncher(f)
	l.project = &project{api: projects, name: "staging"}
	if _, err := l.Launch(ctx, s, p); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("got %v, want a missing project error", err)
	}
	if len(f.droplets) != 0 {
		t.Error("made a Droplet")
	}
}

func TestLaunchRefuses(t *testing.T) {
	l := newTestLauncher(newFakeDroplets())
	p := testPayload(t)

	fn := testSeed()
	fn.Spec.Method, fn.Spec.Function = v1alpha1.SeedFunction, "crucible-seed"
	if _, err := l.Launch(context.Background(), fn, p); err == nil || !strings.Contains(err.Error(), "use Instance") {
		t.Errorf("method Function: %v", err)
	}

	noImage := testSeed()
	noImage.Spec.Image = ""
	if _, err := l.Launch(context.Background(), noImage, p); err == nil || !strings.Contains(err.Error(), "spec.image") {
		t.Errorf("no image: %v", err)
	}

	big := p
	big.Manifests += "\n# " + strings.Repeat("x", maxUserData)
	if _, err := l.Launch(context.Background(), testSeed(), big); err == nil || !strings.Contains(err.Error(), "user data") {
		t.Errorf("large payload: %v", err)
	}
}

func TestLaunchCreateError(t *testing.T) {
	f := newFakeDroplets()
	f.createErr = errors.New("quota exceeded")
	if _, err := newTestLauncher(f).Launch(context.Background(), testSeed(), testPayload(t)); err == nil ||
		!strings.Contains(err.Error(), "quota exceeded") {
		t.Errorf("err = %v", err)
	}
}

func TestPoll(t *testing.T) {
	for _, tc := range []struct {
		name    string
		launch  string
		status  string
		tags    []string
		created time.Time
		want    seed.LaunchState
		msg     string
	}{
		{name: "running", status: active, want: seed.LaunchRunning},
		{name: "succeeded", status: active, tags: []string{tagSeedSucceeded}, want: seed.LaunchSucceeded},
		{name: "failed", status: active, tags: []string{tagSeedFailed}, want: seed.LaunchFailed, msg: "journalctl"},
		{name: "off", status: "off", want: seed.LaunchFailed, msg: "stopped before"},
		{name: "timed out", status: active, created: seedNow.Add(-3 * time.Hour), want: seed.LaunchFailed, msg: "didn't finish"},
		{name: "gone", launch: "999", want: seed.LaunchLost},
		{name: "no launch ID", launch: "-", want: seed.LaunchLost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeDroplets()
			l := newTestLauncher(f)
			s := testSeed()
			id, err := l.Launch(context.Background(), s, testPayload(t))
			if err != nil {
				t.Fatal(err)
			}
			n, _ := strconv.Atoi(id)
			d := f.droplets[n]
			d.Status = tc.status
			d.Tags = append(d.Tags, tc.tags...)
			if !tc.created.IsZero() {
				d.Created = tc.created.Format(time.RFC3339)
			}
			s.Status.LaunchID = id
			switch tc.launch {
			case "-":
				s.Status.LaunchID = ""
			case "":
			default:
				s.Status.LaunchID = tc.launch
			}
			state, msg, err := l.Poll(context.Background(), s)
			if err != nil {
				t.Fatal(err)
			}
			if state != tc.want || !strings.Contains(msg, tc.msg) {
				t.Errorf("Poll = %s, %q; want %s, %q", state, msg, tc.want, tc.msg)
			}
		})
	}
}

func TestCleanupDeletesOnlyTheSeedsDroplet(t *testing.T) {
	f := newFakeDroplets()
	l := newTestLauncher(f)
	s := testSeed()
	if _, err := l.Launch(context.Background(), s, testPayload(t)); err != nil {
		t.Fatal(err)
	}
	// Another Seed's Droplet, and one that only claims the tag.
	other := testSeed()
	other.UID = "other-uid"
	if _, err := l.Launch(context.Background(), other, testPayload(t)); err != nil {
		t.Fatal(err)
	}
	f.droplets[1] = &godo.Droplet{ID: 1, Tags: []string{seedTag(string(s.UID))}}

	if err := l.Cleanup(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if len(f.deleted) != 1 || len(f.droplets) != 2 || f.droplets[1] == nil {
		t.Errorf("deleted %v, left %d Droplets", f.deleted, len(f.droplets))
	}
	// Cleaning up twice is fine.
	if err := l.Cleanup(context.Background(), s); err != nil {
		t.Fatal(err)
	}
}

func TestNewLauncherNeedsToken(t *testing.T) {
	pc := &v1alpha1.ProviderConfig{
		Name: "seed",
		Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderDigitalOcean, Region: "nyc3"},
	}
	if _, err := NewLauncher(context.Background(), pc, provider.Credentials{Source: v1alpha1.CredentialsEnvironment}); err == nil {
		t.Error("Environment credentials were accepted")
	}
	if _, err := NewLauncher(context.Background(), pc, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: "t"}); err != nil {
		t.Error(err)
	}
	pc.Spec.DigitalOcean = &v1alpha1.DigitalOceanConfig{Project: prodProject}
	l, err := NewLauncher(context.Background(), pc, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if got := l.(*Launcher).project.name; got != prodProject {
		t.Errorf("project %q, want %s", got, prodProject)
	}
}

func TestDropletImageAndName(t *testing.T) {
	if img, _ := dropletImage("42"); img.ID != 42 || img.Slug != "" {
		t.Errorf("numeric image: %+v", img)
	}
	if img, _ := dropletImage("ubuntu-24-04-x64"); img.Slug != "ubuntu-24-04-x64" {
		t.Errorf("slug image: %+v", img)
	}
	if n := dropletName("Prod.NYC3"); n != "crucible-seed-prod-nyc3" {
		t.Errorf("name %q", n)
	}
	if n := dropletName(strings.Repeat("a", 80)); len(n) > 63 {
		t.Errorf("name %q is too long", n)
	}
}

// --- the seed Droplet ---

// metadataServer serves a Droplet's ID and user data.
func metadataServer(t *testing.T, id int, userData string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/metadata/v1/id":
			_, _ = w.Write([]byte(strconv.Itoa(id)))
		case "/metadata/v1/user-data":
			if userData == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(userData))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// launchedDroplet launches a seed into f and returns its ID and user data.
func launchedDroplet(t *testing.T, f *fakeDroplets, p seed.Payload) (int, string) {
	t.Helper()
	id, err := newTestLauncher(f).Launch(context.Background(), testSeed(), p)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(id)
	return n, f.userData[n]
}

func testSeedDroplet(t *testing.T, f *fakeDroplets, srv *httptest.Server, cloud *fake.Cloud) *SeedDroplet {
	return &SeedDroplet{
		Metadata: srv.URL + "/metadata/v1",
		Retry:    time.Millisecond,
		newAPI: func(token string) dropletAPI {
			if token != seedToken {
				t.Errorf("Droplets client built with token %q", token)
			}
			return f
		},
		newProvider: func(_ context.Context, _ *v1alpha1.ProviderConfig, token string) (provider.Provider, error) {
			if token != seedToken {
				t.Errorf("provider built with token %q", token)
			}
			return fake.New(cloud), nil
		},
	}
}

// recordInstaller records the plan it's handed.
type recordInstaller struct {
	plan *seed.Plan
	err  error
}

func (r *recordInstaller) Install(_ context.Context, _ []byte, p *seed.Plan) error {
	r.plan = p
	return r.err
}

func seedOpts(inst seed.Installer) seed.Options {
	return seed.Options{Installer: inst, PollInterval: time.Millisecond, Timeout: 5 * time.Second, Log: logr.Discard()}
}

func TestSeedDropletSucceeds(t *testing.T) {
	f := newFakeDroplets()
	id, ud := launchedDroplet(t, f, testPayload(t))
	cloud := fake.NewCloud()
	inst := &recordInstaller{}

	if err := testSeedDroplet(t, f, metadataServer(t, id, ud), cloud).Run(context.Background(), seedOpts(inst)); err != nil {
		t.Fatal(err)
	}
	if !hasTag(f.droplets[id].Tags, tagSeedSucceeded) {
		t.Errorf("Droplet not tagged succeeded: %v", f.droplets[id].Tags)
	}
	if cloud.Len() == 0 {
		t.Error("the seed created nothing")
	}
	// The payload's cluster token reaches the new cluster.
	if inst.plan == nil || inst.plan.Credentials == nil || string(inst.plan.Credentials.Data["token"]) != clusterToken {
		t.Errorf("installer got credentials %+v", inst.plan)
	}
	st, _ := newTestLauncher(f).dropletState(f.droplets[id])
	if st != seed.LaunchSucceeded {
		t.Errorf("hub sees %s", st)
	}

	// After a reboot, a seed that succeeded isn't run again.
	inst.plan = nil
	if err := testSeedDroplet(t, f, metadataServer(t, id, ud), cloud).Run(context.Background(), seedOpts(inst)); err != nil {
		t.Fatal(err)
	}
	if inst.plan != nil {
		t.Error("the seed ran again after succeeding")
	}
}

func TestSeedDropletReportsFailure(t *testing.T) {
	f := newFakeDroplets()
	id, ud := launchedDroplet(t, f, testPayload(t))
	cloud := fake.NewCloud()
	inst := &recordInstaller{err: errors.New("apply failed")}

	err := testSeedDroplet(t, f, metadataServer(t, id, ud), cloud).Run(context.Background(), seedOpts(inst))
	if err == nil || !strings.Contains(err.Error(), "apply failed") {
		t.Fatalf("err = %v", err)
	}
	if !hasTag(f.droplets[id].Tags, tagSeedFailed) {
		t.Errorf("Droplet not tagged failed: %v", f.droplets[id].Tags)
	}

	// Run again, as after a reboot: the failure is cleared, and success
	// reported.
	inst.err = nil
	if err := testSeedDroplet(t, f, metadataServer(t, id, ud), cloud).Run(context.Background(), seedOpts(inst)); err != nil {
		t.Fatal(err)
	}
	tags := f.droplets[id].Tags
	if hasTag(tags, tagSeedFailed) || !hasTag(tags, tagSeedSucceeded) {
		t.Errorf("tags after a second run: %v", tags)
	}
}

func TestSeedDropletWithoutUserData(t *testing.T) {
	f := newFakeDroplets()
	sd := testSeedDroplet(t, f, metadataServer(t, 1, ""), fake.NewCloud())
	if err := sd.Run(context.Background(), seedOpts(nil)); err != nil {
		t.Errorf("a Droplet without a seed: %v", err)
	}
}

func TestSeedDropletRefusesBadUserData(t *testing.T) {
	f := newFakeDroplets()
	for name, ud := range map[string]string{
		"not JSON": "#cloud-config\n",
		"no token": `{"payload":{"cluster":"x","manifests":""}}`,
	} {
		sd := testSeedDroplet(t, f, metadataServer(t, 1, ud), fake.NewCloud())
		if err := sd.Run(context.Background(), seedOpts(nil)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
