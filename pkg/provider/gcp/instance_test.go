package gcp

import (
	"context"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
	"hyperspike.io/crucible/pkg/seed/seedtest"
)

const (
	testZone     = testRegion + "-b"
	testInstance = "projects/" + testProject + "/zones/" + testZone + "/instances/" + DefaultSeedJob
	testVMImage  = "projects/" + testProject + "/global/images/crucible-seed-v1"
	instanceWork = "prod-usc1"
)

var instanceNow = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// fakeInstances is Compute Engine's instances. A started instance is
// RUNNING at once; the test powers it off by calling stop.
type fakeInstances struct {
	mu        sync.Mutex
	instances map[string]*compute.Instance // by zone/name
	policies  map[string]*crm.Policy
	starts    int
	inserts   int
	// labelRaces makes the next n label writes lose to someone else's.
	labelRaces int
}

func newFakeInstances() *fakeInstances {
	return &fakeInstances{instances: map[string]*compute.Instance{}, policies: map[string]*crm.Policy{}}
}

func (f *fakeInstances) GetInstance(_ context.Context, _, zone, name string) (*compute.Instance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i, ok := f.instances[zone+"/"+name]
	if !ok {
		return nil, notFound()
	}
	out := clone(i)
	out.Labels = maps.Clone(i.Labels)
	return out, nil
}

func (f *fakeInstances) InsertInstance(_ context.Context, _, zone string, i *compute.Instance) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.instances[zone+"/"+i.Name]; ok {
		return apiErr(409, "already exists")
	}
	f.inserts++
	i = clone(i)
	i.Labels = maps.Clone(i.Labels)
	// It boots, finds no payload, and powers off.
	i.Status, i.LabelFingerprint = statusTerminated, "1"
	f.instances[zone+"/"+i.Name] = i
	return nil
}

func (f *fakeInstances) DeleteInstance(_ context.Context, _, zone, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.instances[zone+"/"+name]; !ok {
		return notFound()
	}
	delete(f.instances, zone+"/"+name)
	delete(f.policies, zone+"/"+name)
	return nil
}

func (f *fakeInstances) StartInstance(_ context.Context, _, zone, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i, ok := f.instances[zone+"/"+name]
	if !ok {
		return notFound()
	}
	f.starts++
	i.Status = statusRunning
	i.LastStartTimestamp = instanceNow.Format(time.RFC3339)
	return nil
}

func (f *fakeInstances) stop(zone, name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.instances[zone+"/"+name].Status = statusTerminated
}

func (f *fakeInstances) SetInstanceLabels(_ context.Context, _, zone, name string, labels map[string]string, fp string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	i, ok := f.instances[zone+"/"+name]
	if !ok {
		return notFound()
	}
	if f.labelRaces > 0 {
		f.labelRaces--
		i.LabelFingerprint += "x"
	}
	if fp != i.LabelFingerprint {
		return apiErr(412, "Labels fingerprint either invalid or resource labels have changed")
	}
	i.Labels = maps.Clone(labels)
	i.LabelFingerprint += "1"
	return nil
}

func (f *fakeInstances) GetInstancePolicy(_ context.Context, _, zone, name string) (*crm.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.instances[zone+"/"+name]; !ok {
		return nil, notFound()
	}
	if p, ok := f.policies[zone+"/"+name]; ok {
		return copyPolicy(p), nil
	}
	return &crm.Policy{Etag: "0"}, nil
}

func (f *fakeInstances) SetInstancePolicy(_ context.Context, _, zone, name string, p *crm.Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.instances[zone+"/"+name]; !ok {
		return notFound()
	}
	if have, ok := f.policies[zone+"/"+name]; ok && have.Etag != p.Etag {
		return apiErr(409, "etag mismatch")
	}
	p = copyPolicy(p)
	p.Etag += "1"
	f.policies[zone+"/"+name] = p
	return nil
}

// fakeRoles is IAM's custom roles.
type fakeRoles struct {
	roles map[string]*iam.Role
}

func (f *fakeRoles) GetRole(_ context.Context, name string) (*iam.Role, error) {
	r, ok := f.roles[name]
	if !ok {
		return nil, notFound()
	}
	return clone(r), nil
}

func (f *fakeRoles) CreateRole(_ context.Context, project, id string, r *iam.Role) error {
	name := "projects/" + project + "/roles/" + id
	if _, ok := f.roles[name]; ok {
		return apiErr(409, "already exists")
	}
	r = clone(r)
	r.Name, r.Etag = name, "1"
	f.roles[name] = r
	return nil
}

func (f *fakeRoles) PatchRole(_ context.Context, name string, r *iam.Role) error {
	have, ok := f.roles[name]
	if !ok {
		return notFound()
	}
	if r.Etag != have.Etag {
		return apiErr(409, "etag mismatch")
	}
	r = clone(r)
	r.Name, r.Etag, r.Deleted = name, have.Etag+"1", have.Deleted
	f.roles[name] = r
	return nil
}

func (f *fakeRoles) UndeleteRole(_ context.Context, name, _ string) error {
	if r, ok := f.roles[name]; ok {
		r.Deleted = false
		r.Etag += "1"
	}
	return nil
}

// fakeMetadata is the metadata server, as the seed instance sees it.
type fakeMetadata struct{ attrs map[string]string }

func (m fakeMetadata) ProjectID(context.Context) (string, error)    { return testProject, nil }
func (m fakeMetadata) Zone(context.Context) (string, error)         { return testZone, nil }
func (m fakeMetadata) InstanceName(context.Context) (string, error) { return DefaultSeedJob, nil }
func (m fakeMetadata) Attribute(_ context.Context, k string) (string, error) {
	return m.attrs[k], nil
}

// instanceProject is one workload project after account init, with the seed
// instance: what the hub launches with and what the instance runs with.
type instanceProject struct {
	g     *fakeGCP
	acct  *fakeAccount
	insts *fakeInstances
	roles *fakeRoles
	res   *AccountResult
	key   *seed.SeedKey
}

func instanceAccountOptions() AccountOptions {
	o := testAccountOptions()
	o.InstanceZone, o.InstanceImage = testZone, testVMImage
	return o
}

func newInstanceProject(t *testing.T) *instanceProject {
	t.Helper()
	sp := &instanceProject{g: newFakeGCP(), acct: newFakeAccount(), insts: newFakeInstances(),
		roles: &fakeRoles{roles: map[string]*iam.Role{}}}
	res, err := sp.accountInit().run(context.Background(), instanceAccountOptions())
	if err != nil {
		t.Fatal(err)
	}
	sp.res = res
	keySecret := "projects/" + testProject + "/secrets/" + DefaultSeedJob + "-key"
	if sp.key, err = seed.ParseSeedKey(sp.acct.versions[keySecret][0]); err != nil {
		t.Fatal(err)
	}
	return sp
}

func (sp *instanceProject) accountInit() *accountInit {
	return &accountInit{p: sp.g.provider(), jobs: sp.acct, secrets: sp.acct, instances: sp.insts, roles: sp.roles}
}

func (sp *instanceProject) launcher() *Launcher {
	return &Launcher{project: testProject, region: testRegion, api: &fakeRun{}, timeout: DefaultSeedTimeout,
		instances: sp.insts, secrets: sp.acct, now: func() time.Time { return instanceNow }}
}

func (sp *instanceProject) instance() *compute.Instance {
	return sp.insts.instances[testZone+"/"+DefaultSeedJob]
}

// seedInstance is the runner on the instance, with the cloud's
// provider replaced by the fake project, and nothing really installed.
func (sp *instanceProject) seedInstance() *SeedInstance {
	return &SeedInstance{
		metadata: fakeMetadata{attrs: map[string]string{
			metadataPayloadSecret: metadataValue(sp.instance(), metadataPayloadSecret),
			metadataKeySecret:     metadataValue(sp.instance(), metadataKeySecret),
		}},
		instances: sp.insts, secrets: sp.acct,
	}
}

func (sp *instanceProject) seedOptions(inst seed.Installer) seed.Options {
	return seed.Options{
		Provider: func(_ context.Context, pc *v1alpha1.ProviderConfig) (provider.Provider, error) {
			p := sp.g.provider()
			p.project, p.region = pc.Spec.GCP.Project, pc.Spec.Region
			return p, nil
		},
		Installer: inst, PollInterval: time.Millisecond, Timeout: 5 * time.Second, Log: logr.Discard(),
	}
}

type recordInstaller struct {
	plan *seed.Plan
	err  error
}

func (r *recordInstaller) Install(_ context.Context, _ []byte, p *seed.Plan) error {
	r.plan = p
	return r.err
}

func instanceSeed(publicKey string) *v1alpha1.Seed {
	return &v1alpha1.Seed{
		Name: instanceWork, Namespace: "crucible-system", UID: "6f1d3b2a-uid",
		Spec: v1alpha1.SeedSpec{
			Method: v1alpha1.SeedInstance, Image: "zones/" + testZone + "/instances/" + DefaultSeedJob,
			PublicKey: publicKey, Cluster: instanceWork,
		},
	}
}

func instancePayloadFor(t *testing.T, publicKey string) seed.Payload {
	t.Helper()
	b, err := os.ReadFile("../../../examples/workload-gcp/cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	// The examples' project is example-prod; the fake's is proj.
	m := strings.ReplaceAll(string(b), "example-prod", testProject)
	return seed.Payload{Cluster: instanceWork, Manifests: m, Agent: seedtest.Agent(t, instanceWork, publicKey)}
}

// TestInitAccountInstance: account init makes the seed instance, its
// network and payload secret, and gives the hub and the seed only their
// custom roles on it. A second run changes nothing; a new image replaces
// the stopped instance.
func TestInitAccountInstance(t *testing.T) {
	ctx := context.Background()
	sp := newInstanceProject(t)
	if sp.res.Instance != testInstance {
		t.Fatalf("instance %q", sp.res.Instance)
	}
	email := DefaultSeedJob + "@" + testProject + ".iam.gserviceaccount.com"
	i := sp.instance()
	if i.ServiceAccounts[0].Email != email || i.Disks[0].InitializeParams.SourceImage != testVMImage ||
		!strings.HasSuffix(i.MachineType, "/"+DefaultSeedMachineType) ||
		i.NetworkInterfaces[0].Subnetwork != "projects/proj/regions/us-central1/subnetworks/"+DefaultSeedJob {
		t.Errorf("instance %+v", i)
	}
	if n := sp.g.compute.networks[DefaultSeedJob]; n == nil || len(sp.g.compute.subnets) != 1 {
		t.Error("no seed network")
	}

	payload := "projects/" + testProject + "/secrets/" + DefaultSeedJob + "-payload"
	if metadataValue(i, metadataPayloadSecret) != payload {
		t.Errorf("payload secret %q", metadataValue(i, metadataPayloadSecret))
	}
	if got := roleMembers(sp.acct.policies[payload], secretAccessor); !slices.Equal(got, []string{"serviceAccount:" + email}) {
		t.Errorf("payload readers %v", got)
	}
	if got := roleMembers(sp.acct.policies[payload], secretVersionAdder); !slices.Equal(got, []string{testHub}) {
		t.Errorf("payload writers %v", got)
	}

	launcher := "projects/" + testProject + "/roles/crucible_seed_launcher"
	reporter := "projects/" + testProject + "/roles/crucible_seed_reporter"
	if r := sp.roles.roles[launcher]; r == nil || !slices.Equal(r.IncludedPermissions, launcherPermissions) {
		t.Errorf("launcher role %+v", r)
	}
	pol := sp.insts.policies[testZone+"/"+DefaultSeedJob]
	if got := roleMembers(pol, launcher); !slices.Equal(got, []string{testHub}) {
		t.Errorf("launchers %v", got)
	}
	if got := roleMembers(pol, reporter); !slices.Equal(got, []string{"serviceAccount:" + email}) {
		t.Errorf("reporters %v", got)
	}
	if len(pol.Bindings) != 2 {
		t.Errorf("instance policy %+v; want only the two custom roles", pol.Bindings)
	}

	// Again: nothing changes.
	writes, inserts := sp.acct.writes, sp.insts.inserts
	if _, err := sp.accountInit().run(ctx, instanceAccountOptions()); err != nil {
		t.Fatal(err)
	}
	if sp.acct.writes != writes || sp.insts.inserts != inserts {
		t.Errorf("a second run wrote %d times, made %d instances", sp.acct.writes-writes, sp.insts.inserts-inserts)
	}

	// A new image: the instance is replaced while it's stopped, and
	// refused while it runs.
	opts := instanceAccountOptions()
	opts.InstanceImage = strings.Replace(testVMImage, "-v1", "-v2", 1)
	sp.instance().Status = statusRunning
	if _, err := sp.accountInit().run(ctx, opts); err == nil || !strings.Contains(err.Error(), "once it stops") {
		t.Fatalf("replacing a running instance: %v", err)
	}
	sp.instance().Status = statusTerminated
	if _, err := sp.accountInit().run(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if got := sp.instance().Disks[0].InitializeParams.SourceImage; got != opts.InstanceImage {
		t.Errorf("image %s", got)
	}
	if got := roleMembers(sp.insts.policies[testZone+"/"+DefaultSeedJob], launcher); !slices.Equal(got, []string{testHub}) {
		t.Errorf("launchers after the replacement %v", got)
	}

	// A zone outside the region is refused.
	opts.InstanceZone = "europe-west1-b"
	if _, err := sp.accountInit().run(ctx, opts); err == nil {
		t.Error("a zone in another region was accepted")
	}
}

// TestInstanceSeed: the hub writes the payload and starts the instance,
// which runs the seed and labels itself; the hub reads the outcome.
func TestInstanceSeed(t *testing.T) {
	ctx := context.Background()
	sp := newInstanceProject(t)
	l := sp.launcher()
	s := instanceSeed(sp.res.PublicKey)
	p := instancePayloadFor(t, sp.res.PublicKey)

	id, err := l.Launch(ctx, s, p)
	if err != nil {
		t.Fatal(err)
	}
	if id != testInstance || sp.insts.starts != 1 {
		t.Fatalf("launch: %q, %d starts", id, sp.insts.starts)
	}
	s.Status.LaunchID = id
	// Booting, before the instance took the launch up: running, and a
	// second launch refuses rather than start another.
	if st, _, err := l.Poll(ctx, s); err != nil || st != seed.LaunchRunning {
		t.Fatalf("poll while booting: %s, %v", st, err)
	}
	if _, err := l.Launch(ctx, s, p); err == nil || sp.insts.starts != 1 {
		t.Fatalf("second launch while booting: %v, %d starts", err, sp.insts.starts)
	}

	// The instance runs the seed, losing a race for its labels on the way.
	sp.insts.labelRaces = 1
	inst := &recordInstaller{}
	if err := sp.seedInstance().Run(ctx, sp.seedOptions(inst)); err != nil {
		t.Fatal(err)
	}
	if inst.plan == nil || inst.plan.Cluster.Name != instanceWork {
		t.Fatal("the seed didn't install the workload")
	}
	labels := sp.instance().Labels
	if labels[labelSeedLaunch] != string(s.UID) || labels[labelSeedOutcome] != outcomeSucceeded ||
		labels[labelManagedBy] != managedBy {
		t.Errorf("labels %v", labels)
	}
	sp.insts.stop(testZone, DefaultSeedJob)
	if st, _, err := l.Poll(ctx, s); err != nil || st != seed.LaunchSucceeded {
		t.Fatalf("poll after the seed: %s, %v", st, err)
	}
	// A launch whose status write conflicted finds its own.
	if again, err := l.Launch(ctx, s, p); err != nil || again != id || sp.insts.starts != 1 {
		t.Fatalf("relaunch: %q, %v, %d starts", again, err, sp.insts.starts)
	}
	// Started again by hand, the instance doesn't run the launch twice.
	inst.plan = nil
	if err := sp.seedInstance().Run(ctx, sp.seedOptions(inst)); err != nil || inst.plan != nil {
		t.Fatalf("second run: %v, plan %v", err, inst.plan)
	}

	// A renewal is a new launch: the instance runs again.
	s.Status.Phase = v1alpha1.SeedRenewing
	s.Status.AgentCertificate = &v1alpha1.SeedAgentCertificate{Renewals: 1}
	p.RenewAgent = true
	if _, err := l.Launch(ctx, s, p); err != nil || sp.insts.starts != 2 {
		t.Fatalf("renewal: %v, %d starts", err, sp.insts.starts)
	}
	inst.err = errors.New("agent never came up")
	if err := sp.seedInstance().Run(ctx, sp.seedOptions(inst)); err == nil {
		t.Fatal("a failed seed reported success")
	}
	st, msg, err := l.Poll(ctx, s)
	if err != nil || st != seed.LaunchFailed || !strings.Contains(msg, "get-serial-port-output") {
		t.Fatalf("poll after a failure: %s %q, %v", st, msg, err)
	}
}

// TestInstanceSeedPoll: an instance that stops early has failed; one that
// stopped under another launch never ran this one; one that's gone, or
// runs too long, likewise.
func TestInstanceSeedPoll(t *testing.T) {
	ctx := context.Background()
	sp := newInstanceProject(t)
	l := sp.launcher()
	s := instanceSeed(sp.res.PublicKey)
	s.Status.LaunchID = testInstance
	poll := func() (seed.LaunchState, string) {
		t.Helper()
		st, msg, err := l.Poll(ctx, s)
		if err != nil {
			t.Fatal(err)
		}
		return st, msg
	}

	// Stopped, and labelled with another launch: this one is lost.
	sp.instance().Labels[labelSeedLaunch] = "someone-else"
	if st, _ := poll(); st != seed.LaunchLost {
		t.Errorf("another launch's instance: %s", st)
	}
	// Took this launch up, then stopped without an outcome.
	sp.instance().Labels[labelSeedLaunch] = string(s.UID)
	sp.instance().Labels[labelSeedOutcome] = outcomeRunning
	if st, msg := poll(); st != seed.LaunchFailed || !strings.Contains(msg, "stopped before") {
		t.Errorf("stopped early: %s %q", st, msg)
	}
	// Still running, past the timeout.
	sp.instance().Status = statusRunning
	sp.instance().LastStartTimestamp = instanceNow.Add(-3 * time.Hour).Format(time.RFC3339)
	if st, msg := poll(); st != seed.LaunchFailed || !strings.Contains(msg, "didn't finish") {
		t.Errorf("past the timeout: %s %q", st, msg)
	}
	sp.instance().LastStartTimestamp = instanceNow.Add(-time.Hour).Format(time.RFC3339)
	if st, _ := poll(); st != seed.LaunchRunning {
		t.Errorf("running: %s", st)
	}
	delete(sp.insts.instances, testZone+"/"+DefaultSeedJob)
	if st, _ := poll(); st != seed.LaunchLost {
		t.Errorf("gone: %s", st)
	}
}

// TestInstanceSeedRefuses: Launch refuses a Seed it can't run safely, and
// an instance account init didn't make.
func TestInstanceSeedRefuses(t *testing.T) {
	ctx := context.Background()
	sp := newInstanceProject(t)
	l := sp.launcher()
	p := instancePayloadFor(t, sp.res.PublicKey)
	for name, mod := range map[string]func(*v1alpha1.Seed){
		"no public key":   func(s *v1alpha1.Seed) { s.Spec.PublicKey = "" },
		"no instance":     func(s *v1alpha1.Seed) { s.Spec.Image = "" },
		"other project":   func(s *v1alpha1.Seed) { s.Spec.Image = "projects/other/zones/z/instances/i" },
		"not an instance": func(s *v1alpha1.Seed) { s.Spec.Image = "crucible-seed" },
	} {
		s := instanceSeed(sp.res.PublicKey)
		mod(s)
		if _, err := l.Launch(ctx, s, p); err == nil {
			t.Errorf("%s: launched", name)
		}
	}
	delete(sp.instance().Labels, labelManagedBy)
	if _, err := l.Launch(ctx, instanceSeed(sp.res.PublicKey), p); err == nil || !strings.Contains(err.Error(), "account init") {
		t.Errorf("someone else's instance: %v", err)
	}
	if sp.insts.starts != 0 {
		t.Errorf("%d starts", sp.insts.starts)
	}
}

// TestSeedInstanceWithoutPayload: the first boot, before any launch, does
// nothing.
func TestSeedInstanceWithoutPayload(t *testing.T) {
	sp := newInstanceProject(t)
	inst := &recordInstaller{}
	if err := sp.seedInstance().Run(context.Background(), sp.seedOptions(inst)); err != nil || inst.plan != nil {
		t.Fatalf("run: %v, plan %v", err, inst.plan)
	}
	if _, ok := sp.instance().Labels[labelSeedLaunch]; ok {
		t.Error("the instance labelled itself with no launch")
	}
}
