package digitalocean

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"

	"github.com/digitalocean/godo"
)

// An in-memory stand-in for the DigitalOcean API. Long operations are
// modelled by state: a cluster is provisioning (or upgrading) the first
// time it's read after a change and running from then on, a NAT gateway
// is new and then active, and a node is provisioning and then running.

const (
	testRegion = "nyc3"
	testCIDR   = "10.100.0.0/16"
	v137, v138 = "1.37", "1.38"
	dottedName = "prod.use1"
	// newest137 is the newest 1.37 release the fake offers; patch137 is
	// its Kubernetes version.
	newest137, patch137 = "1.37.2-do.1", "1.37.2"
	slug138             = "1.38.0-do.0"
)

// apiErr is an API error as godo returns it; its Error method reads the
// request.
func apiErr(status int, msg string) error {
	req, _ := http.NewRequest(http.MethodGet, "https://api.digitalocean.com/v2/", nil)
	return &godo.ErrorResponse{Response: &http.Response{StatusCode: status, Request: req}, Message: msg}
}

func notFound() error { return apiErr(http.StatusNotFound, "not found") }

type fakeDO struct {
	*fakeProjects

	mu sync.Mutex
	n  int

	vpcs map[string]*godo.VPC
	nats map[string]*godo.VPCNATGateway

	clusters map[string]*godo.KubernetesCluster
	// busy holds the state a cluster shows on its next read.
	busy map[string]godo.KubernetesClusterStatusState
	// created is the last CreateCluster request.
	created *godo.KubernetesClusterCreateRequest
	// versions DOKS offers, as slugs.
	versions []string

	// calls counts mutating calls, to check that a second Ensure is a
	// no-op.
	calls int
}

func newFakeDO() *fakeDO {
	return &fakeDO{
		fakeProjects: newFakeProjects(),
		vpcs:         map[string]*godo.VPC{},
		nats:         map[string]*godo.VPCNATGateway{},
		clusters:     map[string]*godo.KubernetesCluster{},
		busy:         map[string]godo.KubernetesClusterStatusState{},
		versions:     []string{"1.36.4-do.0", "1.37.1-do.0", newest137, "1.37.2-do.0", slug138},
	}
}

func (f *fakeDO) provider() *Provider {
	return &Provider{region: testRegion, network: f, doks: f, project: &project{api: f.fakeProjects}}
}

// inProject is the provider with its ProviderConfig naming project.
func (f *fakeDO) inProject(project string) *Provider {
	p := f.provider()
	p.project.name = project
	return p
}

func (f *fakeDO) id(prefix string) string {
	f.n++
	return fmt.Sprintf("%s-%04d", prefix, f.n)
}

func clone[T any](v *T) *T {
	c := *v
	return &c
}

// --- networkAPI ---

func (f *fakeDO) ListVPCs(context.Context) ([]*godo.VPC, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*godo.VPC, 0, len(f.vpcs))
	for _, k := range slices.Sorted(maps.Keys(f.vpcs)) {
		out = append(out, clone(f.vpcs[k]))
	}
	return out, nil
}

func (f *fakeDO) GetVPC(_ context.Context, id string) (*godo.VPC, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.vpcs[id]
	if !ok {
		return nil, notFound()
	}
	return clone(v), nil
}

func (f *fakeDO) CreateVPC(_ context.Context, req *godo.VPCCreateRequest) (*godo.VPC, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	for _, v := range f.vpcs {
		if v.Name == req.Name {
			return nil, apiErr(http.StatusConflict, "name is taken")
		}
	}
	v := &godo.VPC{ID: f.id("vpc"), Name: req.Name, RegionSlug: req.RegionSlug, Description: req.Description, IPRange: req.IPRange}
	f.vpcs[v.ID] = v
	return clone(v), nil
}

func (f *fakeDO) DeleteVPC(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.vpcs[id]; !ok {
		return notFound()
	}
	for _, g := range f.nats {
		if servesVPC(g, id) {
			return apiErr(http.StatusConflict, "VPC has members")
		}
	}
	for _, kc := range f.clusters {
		if kc.VPCUUID == id {
			return apiErr(http.StatusConflict, "VPC has members")
		}
	}
	delete(f.vpcs, id)
	return nil
}

func (f *fakeDO) ListNATGateways(_ context.Context, region string) ([]*godo.VPCNATGateway, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*godo.VPCNATGateway
	for _, k := range slices.Sorted(maps.Keys(f.nats)) {
		g := f.nats[k]
		if g.Region != region {
			continue
		}
		out = append(out, clone(g))
		switch g.State {
		case "STATE_NEW":
			g.State = "STATE_ACTIVE"
		case "STATE_DELETING":
			delete(f.nats, k)
		}
	}
	return out, nil
}

func (f *fakeDO) CreateNATGateway(_ context.Context, req *godo.VPCNATGatewayRequest) (*godo.VPCNATGateway, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	for _, v := range req.VPCs {
		if _, ok := f.vpcs[v.VpcUUID]; !ok {
			return nil, notFound()
		}
	}
	g := &godo.VPCNATGateway{
		ID: f.id("nat"), Name: req.Name, Type: req.Type, Region: req.Region, Size: req.Size,
		VPCs: req.VPCs, State: "STATE_NEW", ProjectID: req.ProjectID,
	}
	f.nats[g.ID] = g
	return clone(g), nil
}

func (f *fakeDO) DeleteNATGateway(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	g, ok := f.nats[id]
	if !ok {
		return notFound()
	}
	g.State = "STATE_DELETING"
	return nil
}

// --- doksAPI ---

// read returns what a read of the cluster shows, and moves its pending
// operation along: a busy cluster shows its operation once, and nodes
// that are provisioning are running by the next read.
func (f *fakeDO) read(kc *godo.KubernetesCluster) *godo.KubernetesCluster {
	out := clone(kc)
	out.Tags = slices.Clone(kc.Tags)
	if s, ok := f.busy[kc.ID]; ok {
		out.Status = &godo.KubernetesClusterStatus{State: s}
		delete(f.busy, kc.ID)
	}
	out.NodePools = nil
	for _, np := range kc.NodePools {
		c := clone(np)
		c.Tags = slices.Clone(np.Tags)
		c.Labels = maps.Clone(np.Labels)
		c.Nodes = nil
		for _, n := range np.Nodes {
			nc := clone(n)
			nc.Status = clone(n.Status)
			c.Nodes = append(c.Nodes, nc)
			n.Status.State = nodeRunning
		}
		out.NodePools = append(out.NodePools, c)
	}
	return out
}

func (f *fakeDO) ListClusters(context.Context) ([]*godo.KubernetesCluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]*godo.KubernetesCluster, 0, len(f.clusters))
	for _, k := range slices.Sorted(maps.Keys(f.clusters)) {
		out = append(out, f.read(f.clusters[k]))
	}
	return out, nil
}

func (f *fakeDO) GetCluster(_ context.Context, id string) (*godo.KubernetesCluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kc, ok := f.clusters[id]
	if !ok {
		return nil, notFound()
	}
	return f.read(kc), nil
}

func nodes(n int) []*godo.KubernetesNode {
	out := make([]*godo.KubernetesNode, 0, n)
	for i := range n {
		out = append(out, &godo.KubernetesNode{ID: fmt.Sprintf("node-%d", i), Status: &godo.KubernetesNodeStatus{State: "provisioning"}})
	}
	return out
}

func (f *fakeDO) newPool(req *godo.KubernetesNodePoolCreateRequest) *godo.KubernetesNodePool {
	return &godo.KubernetesNodePool{
		ID: f.id("pool"), Name: req.Name, Size: req.Size, Count: req.Count, Tags: slices.Clone(req.Tags),
		Labels: maps.Clone(req.Labels), Taints: req.Taints, AutoScale: req.AutoScale,
		MinNodes: req.MinNodes, MaxNodes: req.MaxNodes, Nodes: nodes(req.Count),
	}
}

func (f *fakeDO) CreateCluster(_ context.Context, req *godo.KubernetesClusterCreateRequest) (*godo.KubernetesCluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.vpcs[req.VPCUUID]; !ok {
		return nil, notFound()
	}
	if req.IsolatedWorkers && !slices.ContainsFunc(slices.Collect(maps.Values(f.nats)), func(g *godo.VPCNATGateway) bool {
		return servesVPC(g, req.VPCUUID)
	}) {
		return nil, apiErr(http.StatusUnprocessableEntity, "isolated workers need a NAT gateway")
	}
	if !slices.Contains(f.versions, req.VersionSlug) {
		return nil, apiErr(http.StatusUnprocessableEntity, "no such version")
	}
	f.created = req
	// DOKS picks its default ranges when the request has none.
	pods, svcs := req.ClusterSubnet, req.ServiceSubnet
	if pods == "" {
		pods = "10.244.0.0/16"
	}
	if svcs == "" {
		svcs = "10.245.0.0/16"
	}
	kc := &godo.KubernetesCluster{
		ClusterSubnet: pods, ServiceSubnet: svcs,
		ID: f.id("k8s"), Name: req.Name, RegionSlug: req.RegionSlug, VersionSlug: req.VersionSlug,
		Tags: append(slices.Clone(req.Tags), "k8s"), VPCUUID: req.VPCUUID, HA: req.HA != nil && *req.HA,
		AutoUpgrade: req.AutoUpgrade, SurgeUpgrade: req.SurgeUpgrade, IsolatedWorkers: req.IsolatedWorkers,
		Endpoint: "https://" + req.Name + ".k8s.ondigitalocean.com",
		Status:   &godo.KubernetesClusterStatus{State: godo.KubernetesClusterStatusRunning},
	}
	for _, np := range req.NodePools {
		kc.NodePools = append(kc.NodePools, f.newPool(np))
	}
	f.clusters[kc.ID] = kc
	f.place(clusterURN(kc.ID), "")
	f.busy[kc.ID] = godo.KubernetesClusterStatusProvisioning
	return clone(kc), nil
}

func (f *fakeDO) UpdateCluster(_ context.Context, id string, req *godo.KubernetesClusterUpdateRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	kc, ok := f.clusters[id]
	if !ok {
		return notFound()
	}
	if req.HA != nil {
		if kc.HA && !*req.HA {
			return apiErr(http.StatusUnprocessableEntity, "HA can't be turned off")
		}
		kc.HA = *req.HA
	}
	if req.AutoUpgrade != nil {
		kc.AutoUpgrade = *req.AutoUpgrade
	}
	return nil
}

func (f *fakeDO) UpgradeCluster(_ context.Context, id, slug string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	kc, ok := f.clusters[id]
	if !ok {
		return notFound()
	}
	if !slices.Contains(f.upgrades(kc), slug) {
		return apiErr(http.StatusUnprocessableEntity, "not an upgrade")
	}
	kc.VersionSlug = slug
	f.busy[id] = godo.KubernetesClusterStatusUpgrading
	return nil
}

func (f *fakeDO) DeleteCluster(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.clusters[id]; !ok {
		return notFound()
	}
	delete(f.clusters, id)
	return nil
}

func (f *fakeDO) Versions(context.Context) ([]*godo.KubernetesVersion, error) {
	out := make([]*godo.KubernetesVersion, 0, len(f.versions))
	for _, s := range f.versions {
		out = append(out, &godo.KubernetesVersion{Slug: s, KubernetesVersion: versionOf(s)})
	}
	return out, nil
}

// upgrades are the releases newer than the cluster's, at most one minor
// version on, as DOKS offers.
func (f *fakeDO) upgrades(kc *godo.KubernetesCluster) []string {
	cur := versionOf(kc.VersionSlug)
	var out []string
	for _, s := range f.versions {
		d := compareMinor(minorOf(versionOf(s)), minorOf(cur))
		if (d == 1 || d == 0) && compareSlugs(s, kc.VersionSlug) > 0 {
			out = append(out, s)
		}
	}
	return out
}

func (f *fakeDO) Upgrades(_ context.Context, id string) ([]*godo.KubernetesVersion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kc, ok := f.clusters[id]
	if !ok {
		return nil, notFound()
	}
	var out []*godo.KubernetesVersion
	for _, s := range f.upgrades(kc) {
		out = append(out, &godo.KubernetesVersion{Slug: s, KubernetesVersion: versionOf(s)})
	}
	return out, nil
}

func (f *fakeDO) Credentials(_ context.Context, id string, expiry int) (*godo.KubernetesClusterCredentials, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kc, ok := f.clusters[id]
	if !ok {
		return nil, notFound()
	}
	if expiry <= 0 || expiry > credentialsTTL {
		return nil, fmt.Errorf("asked for credentials lasting %ds", expiry)
	}
	return &godo.KubernetesClusterCredentials{
		Server: kc.Endpoint, CertificateAuthorityData: []byte("ca"), Token: "doks-token-" + id,
	}, nil
}

func (f *fakeDO) poolOf(clusterID, poolID string) (*godo.KubernetesCluster, int, error) {
	kc, ok := f.clusters[clusterID]
	if !ok {
		return nil, 0, notFound()
	}
	i := slices.IndexFunc(kc.NodePools, func(np *godo.KubernetesNodePool) bool { return np.ID == poolID })
	if i < 0 {
		return nil, 0, notFound()
	}
	return kc, i, nil
}

func (f *fakeDO) ListNodePools(_ context.Context, clusterID string) ([]*godo.KubernetesNodePool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kc, ok := f.clusters[clusterID]
	if !ok {
		return nil, notFound()
	}
	busy, isBusy := f.busy[clusterID]
	out := f.read(kc).NodePools
	if isBusy {
		f.busy[clusterID] = busy
	}
	return out, nil
}

func (f *fakeDO) CreateNodePool(_ context.Context, clusterID string, req *godo.KubernetesNodePoolCreateRequest) (*godo.KubernetesNodePool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	kc, ok := f.clusters[clusterID]
	if !ok {
		return nil, notFound()
	}
	if poolNamed(kc.NodePools, req.Name) != nil {
		return nil, apiErr(http.StatusConflict, "pool name is taken")
	}
	np := f.newPool(req)
	kc.NodePools = append(kc.NodePools, np)
	return clone(np), nil
}

func (f *fakeDO) UpdateNodePool(_ context.Context, clusterID, poolID string, req *godo.KubernetesNodePoolUpdateRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	kc, i, err := f.poolOf(clusterID, poolID)
	if err != nil {
		return err
	}
	np := kc.NodePools[i]
	if req.Name != np.Name {
		return fmt.Errorf("update renamed pool %s to %q", np.Name, req.Name)
	}
	if req.Count != nil {
		np.Count = *req.Count
		for len(np.Nodes) < np.Count {
			np.Nodes = append(np.Nodes, nodes(1)...)
		}
		np.Nodes = np.Nodes[:np.Count]
	}
	if req.Labels != nil {
		np.Labels = maps.Clone(req.Labels)
	}
	if req.AutoScale != nil {
		np.AutoScale = *req.AutoScale
	}
	if req.MinNodes != nil {
		np.MinNodes = *req.MinNodes
	}
	if req.MaxNodes != nil {
		np.MaxNodes = *req.MaxNodes
	}
	return nil
}

func (f *fakeDO) DeleteNodePool(_ context.Context, clusterID, poolID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	kc, i, err := f.poolOf(clusterID, poolID)
	if err != nil {
		return err
	}
	if len(kc.NodePools) == 1 {
		return apiErr(http.StatusUnprocessableEntity, "a cluster needs a node pool")
	}
	kc.NodePools = slices.Delete(kc.NodePools, i, i+1)
	return nil
}

// clusterNamed returns the stored cluster called name, for tests to look
// at or change behind the provider's back.
func (f *fakeDO) clusterNamed(name string) *godo.KubernetesCluster {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, kc := range f.clusters {
		if kc.Name == name {
			return kc
		}
	}
	return nil
}

func (f *fakeDO) poolNames(cluster string) []string {
	kc := f.clusterNamed(cluster)
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(kc.NodePools))
	for _, np := range kc.NodePools {
		out = append(out, np.Name)
	}
	return out
}

// --- projectAPI ---

const (
	defaultProjectID = "00000000-0000-4000-8000-000000000000"
	prodProjectID    = "11111111-1111-4111-8111-111111111111"
	prodProject      = "prod"
)

// fakeProjects is the Projects API over a map: every resource is in one
// project, the default one unless it was assigned to another.
type fakeProjects struct {
	mu       sync.Mutex
	projects []godo.Project
	// in is the project each resource's URN is in.
	in map[string]string
	// assigns counts AssignResources calls.
	assigns int
}

func newFakeProjects() *fakeProjects {
	return &fakeProjects{
		projects: []godo.Project{
			{ID: defaultProjectID, Name: "first-project", IsDefault: true},
			{ID: prodProjectID, Name: prodProject},
		},
		in: map[string]string{},
	}
}

// place puts a new resource in a project, or the default one.
func (f *fakeProjects) place(urn, project string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if project == "" {
		project = defaultProjectID
	}
	f.in[urn] = project
}

func (f *fakeProjects) projectOf(urn string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.in[urn]
}

func (f *fakeProjects) ListProjects(context.Context) ([]godo.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.projects), nil
}

func (f *fakeProjects) GetProject(_ context.Context, id string) (*godo.Project, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.projects {
		if p.ID == id {
			return &p, nil
		}
	}
	return nil, notFound()
}

func (f *fakeProjects) ListProjectResources(_ context.Context, id string) ([]godo.ProjectResource, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []godo.ProjectResource
	for _, urn := range slices.Sorted(maps.Keys(f.in)) {
		if f.in[urn] == id {
			out = append(out, godo.ProjectResource{URN: urn})
		}
	}
	return out, nil
}

func (f *fakeProjects) AssignResources(_ context.Context, id string, urns ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assigns++
	if !slices.ContainsFunc(f.projects, func(p godo.Project) bool { return p.ID == id }) {
		return notFound()
	}
	for _, u := range urns {
		f.in[u] = id
	}
	return nil
}
