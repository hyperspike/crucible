package gcp

import (
	"context"
	"encoding/base64"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/oauth2"
	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/container/v1"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iam/v1"
)

// In-memory stand-ins for the Google APIs. GKE's long operations are
// modelled by status: a cluster or node pool is PROVISIONING (or
// RECONCILING, or STOPPING) the first time it's read after a change, and
// RUNNING (or gone) from then on.

const (
	testProject       = "proj"
	testProjectNumber = "123456789"
	testRegion        = "us-central1"

	statusReconciling = "RECONCILING"
)

var testZones = []string{"us-central1-a", "us-central1-b", "us-central1-c"}

func init() { propagationDelay = 0 }

func apiErr(code int, msg string) error { return &googleapi.Error{Code: code, Message: msg} }

func notFound() error { return apiErr(404, "notFound") }

type fakeGCP struct {
	compute *fakeCompute
	gke     *fakeGKE
	iam     *fakeIAM
	crm     *fakeCRM
}

func newFakeGCP() *fakeGCP {
	f := &fakeGCP{
		compute: &fakeCompute{networks: map[string]*compute.Network{}, subnets: map[string]*compute.Subnetwork{},
			routers: map[string]*compute.Router{}, migs: map[string]*compute.InstanceGroupManager{}},
		iam: &fakeIAM{accounts: map[string]*iam.ServiceAccount{}, fresh: map[string]bool{}},
		crm: &fakeCRM{policy: &crm.Policy{Etag: "0", Version: 1}},
	}
	f.gke = &fakeGKE{clusters: map[string]*container.Cluster{}, compute: f.compute, iam: f.iam}
	f.crm.iam = f.iam
	return f
}

// provider returns a fresh Provider on the same fake project, as a seed
// and then the cluster's own operator would each build.
func (f *fakeGCP) provider() *Provider {
	return &Provider{
		project: testProject, projectNumber: testProjectNumber, region: testRegion,
		compute: f.compute, container: f.gke, iam: f.iam, projects: f.crm,
		tokens: oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "ya29.token"}),
	}
}

// --- Compute Engine ---

type fakeCompute struct {
	mu       sync.Mutex
	networks map[string]*compute.Network
	subnets  map[string]*compute.Subnetwork // by region/name
	routers  map[string]*compute.Router     // by region/name
	migs     map[string]*compute.InstanceGroupManager
	// calls counts mutating calls, to check that a second Ensure is a
	// no-op.
	calls int
}

func clone[T any](v *T) *T {
	c := *v
	return &c
}

func (f *fakeCompute) GetNetwork(_ context.Context, _, name string) (*compute.Network, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.networks[name]
	if !ok {
		return nil, notFound()
	}
	return clone(n), nil
}

func (f *fakeCompute) InsertNetwork(_ context.Context, project string, n *compute.Network) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.networks[n.Name]; ok {
		return apiErr(409, "alreadyExists")
	}
	if n.AutoCreateSubnetworks || !slices.Contains(n.ForceSendFields, "AutoCreateSubnetworks") {
		return apiErr(400, "the network would be in auto mode")
	}
	n = clone(n)
	n.SelfLink = "https://www.googleapis.com/compute/v1/projects/" + project + "/global/networks/" + n.Name
	f.networks[n.Name] = n
	return nil
}

func (f *fakeCompute) DeleteNetwork(_ context.Context, _, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.networks[name]; !ok {
		return notFound()
	}
	for _, s := range f.subnets {
		if strings.HasSuffix(s.Network, "/"+name) {
			return apiErr(400, "resourceInUseByAnotherResource: subnetwork "+s.Name)
		}
	}
	for _, r := range f.routers {
		if strings.HasSuffix(r.Network, "/"+name) {
			return apiErr(400, "resourceInUseByAnotherResource: router "+r.Name)
		}
	}
	delete(f.networks, name)
	return nil
}

func (f *fakeCompute) GetSubnetwork(_ context.Context, _, region, name string) (*compute.Subnetwork, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subnets[region+"/"+name]
	if !ok {
		return nil, notFound()
	}
	return clone(s), nil
}

func (f *fakeCompute) InsertSubnetwork(_ context.Context, _, region string, s *compute.Subnetwork) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.subnets[region+"/"+s.Name]; ok {
		return apiErr(409, "alreadyExists")
	}
	if _, ok := f.networks[lastSegment(s.Network)]; !ok {
		return apiErr(400, "network "+s.Network+" not found")
	}
	s = clone(s)
	s.Region = region
	f.subnets[region+"/"+s.Name] = s
	return nil
}

func (f *fakeCompute) SetPrivateIPGoogleAccess(_ context.Context, _, region, name string, on bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	s, ok := f.subnets[region+"/"+name]
	if !ok {
		return notFound()
	}
	s.PrivateIpGoogleAccess = on
	return nil
}

func (f *fakeCompute) DeleteSubnetwork(_ context.Context, _, region, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.subnets[region+"/"+name]; !ok {
		return notFound()
	}
	delete(f.subnets, region+"/"+name)
	return nil
}

func (f *fakeCompute) GetRouter(_ context.Context, _, region, name string) (*compute.Router, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.routers[region+"/"+name]
	if !ok {
		return nil, notFound()
	}
	r = clone(r)
	r.Nats = slices.Clone(r.Nats)
	return r, nil
}

func (f *fakeCompute) InsertRouter(_ context.Context, _, region string, r *compute.Router) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.routers[region+"/"+r.Name]; ok {
		return apiErr(409, "alreadyExists")
	}
	if _, ok := f.networks[lastSegment(r.Network)]; !ok {
		return apiErr(400, "network "+r.Network+" not found")
	}
	r = clone(r)
	r.Region = region
	f.routers[region+"/"+r.Name] = r
	return nil
}

func (f *fakeCompute) PatchRouter(_ context.Context, _, region, name string, patch *compute.Router) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	r, ok := f.routers[region+"/"+name]
	if !ok {
		return notFound()
	}
	if patch.Nats != nil {
		r.Nats = patch.Nats
	}
	return nil
}

func (f *fakeCompute) DeleteRouter(_ context.Context, _, region, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if _, ok := f.routers[region+"/"+name]; !ok {
		return notFound()
	}
	delete(f.routers, region+"/"+name)
	return nil
}

func (f *fakeCompute) GetInstanceGroupManager(_ context.Context, _, zone, name string) (*compute.InstanceGroupManager, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.migs[zone+"/"+name]
	if !ok {
		return nil, notFound()
	}
	return clone(m), nil
}

// --- GKE ---

type fakeGKE struct {
	mu       sync.Mutex
	clusters map[string]*container.Cluster // by path
	compute  *fakeCompute
	iam      *fakeIAM
	// created is the last cluster CreateCluster was given.
	created *container.Cluster
	// hold keeps operations in progress until it's cleared.
	hold  bool
	calls int
}

// settle moves a cluster and its pools one step on, after a read: what
// was in progress is done.
func (f *fakeGKE) settle(path string) {
	if f.hold {
		return
	}
	c := f.clusters[path]
	if c.Status == statusStopping {
		delete(f.clusters, path)
		return
	}
	c.Status = statusRunning
	c.NodePools = slices.DeleteFunc(c.NodePools, func(np *container.NodePool) bool { return np.Status == statusStopping })
	for _, np := range c.NodePools {
		np.Status = statusRunning
	}
}

func (f *fakeGKE) GetCluster(_ context.Context, name string) (*container.Cluster, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.clusters[name]
	if !ok {
		return nil, notFound()
	}
	out := clone(c)
	out.NodePools = nil
	for _, np := range c.NodePools {
		out.NodePools = append(out.NodePools, clone(np))
	}
	f.settle(name)
	return out, nil
}

func (f *fakeGKE) CreateCluster(_ context.Context, parent string, c *container.Cluster) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	path := parent + "/clusters/" + c.Name
	if _, ok := f.clusters[path]; ok {
		return apiErr(409, "Already exists: "+path)
	}
	if c.InitialNodeCount != 0 && len(c.NodePools) > 0 {
		return apiErr(400, "initial_node_count and node_pools are exclusive")
	}
	if len(c.NodePools) == 0 {
		return apiErr(400, "a Standard cluster needs a node pool")
	}
	if _, ok := f.compute.subnets[lastSegment(parent)+"/"+c.Subnetwork]; !ok {
		return apiErr(400, "subnetwork "+c.Subnetwork+" not found")
	}
	f.created = clone(c)
	c = clone(c)
	c.Status = "PROVISIONING"
	c.Location = lastSegment(parent)
	c.Locations = testZones
	c.Endpoint = "203.0.113.10"
	c.ControlPlaneEndpointsConfig = withDNSEndpoint(c.ControlPlaneEndpointsConfig, c.Name)
	c.MasterAuth = &container.MasterAuth{ClusterCaCertificate: base64.StdEncoding.EncodeToString([]byte("ca"))}
	c.CurrentMasterVersion = c.InitialClusterVersion + ".3-gke.100"
	pools := c.NodePools
	c.NodePools = nil
	f.clusters[path] = c
	for _, np := range pools {
		if err := f.addPool(path, np); err != nil {
			delete(f.clusters, path)
			return err
		}
	}
	return nil
}

func (f *fakeGKE) UpdateCluster(_ context.Context, name string, u *container.ClusterUpdate) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	c, ok := f.clusters[name]
	if !ok {
		return notFound()
	}
	if c.Status != statusRunning {
		return apiErr(400, "FAILED_PRECONDITION: an operation is in progress")
	}
	switch {
	case u.DesiredMasterVersion != "":
		cur, _ := strconv.Atoi(strings.TrimPrefix(minorOf(c.CurrentMasterVersion), "1."))
		want, _ := strconv.Atoi(strings.TrimPrefix(u.DesiredMasterVersion, "1."))
		if want != cur+1 {
			return apiErr(400, "can only upgrade one minor version at a time")
		}
		c.CurrentMasterVersion = u.DesiredMasterVersion + ".1-gke.200"
	case u.DesiredControlPlaneEndpointsConfig != nil:
		c.ControlPlaneEndpointsConfig = withDNSEndpoint(u.DesiredControlPlaneEndpointsConfig, c.Name)
	case u.DesiredWorkloadIdentityConfig != nil:
		c.WorkloadIdentityConfig = u.DesiredWorkloadIdentityConfig
	case u.DesiredClusterAutoscaling != nil:
		a := u.DesiredClusterAutoscaling
		if a.EnableNodeAutoprovisioning && len(a.ResourceLimits) == 0 {
			return apiErr(400, "node auto-provisioning needs cpu and memory limits")
		}
		c.Autoscaling = a
	default:
		return apiErr(400, "empty update")
	}
	c.Status = statusReconciling
	return nil
}

// withDNSEndpoint is c as GKE keeps it: every cluster has a DNS endpoint,
// closed to traffic from outside its network unless asked.
func withDNSEndpoint(c *container.ControlPlaneEndpointsConfig, cluster string) *container.ControlPlaneEndpointsConfig {
	if c == nil {
		c = &container.ControlPlaneEndpointsConfig{}
	} else {
		c = clone(c)
	}
	if c.DnsEndpointConfig == nil {
		c.DnsEndpointConfig = &container.DNSEndpointConfig{}
	} else {
		c.DnsEndpointConfig = clone(c.DnsEndpointConfig)
	}
	c.DnsEndpointConfig.Endpoint = "gke-" + cluster + "-0a1b2c.us-central1.gke.goog"
	return c
}

func (f *fakeGKE) DeleteCluster(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	c, ok := f.clusters[name]
	if !ok {
		return notFound()
	}
	for _, np := range c.NodePools {
		f.dropMIGs(np)
	}
	c.Status = statusStopping
	return nil
}

func (f *fakeGKE) splitPool(name string) (*container.Cluster, int, error) {
	path, pool, ok := strings.Cut(name, "/nodePools/")
	if !ok {
		return nil, 0, apiErr(400, "bad name "+name)
	}
	c, ok := f.clusters[path]
	if !ok {
		return nil, 0, notFound()
	}
	j := slices.IndexFunc(c.NodePools, func(np *container.NodePool) bool { return np.Name == pool })
	if j < 0 {
		return c, -1, notFound()
	}
	return c, j, nil
}

func (f *fakeGKE) GetNodePool(_ context.Context, name string) (*container.NodePool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c, j, err := f.splitPool(name)
	if err != nil {
		return nil, err
	}
	np := c.NodePools[j]
	out := clone(np)
	if np.Status == statusStopping {
		c.NodePools = slices.Delete(c.NodePools, j, j+1)
	} else {
		np.Status = statusRunning
	}
	return out, nil
}

// addPool adds a node pool and its instance groups, one per zone.
func (f *fakeGKE) addPool(clusterPath string, np *container.NodePool) error {
	c := f.clusters[clusterPath]
	if np.Config == nil || np.Config.ServiceAccount == "" {
		return apiErr(400, "node pools here must name a service account")
	}
	if _, ok := f.iam.byEmail(np.Config.ServiceAccount); !ok {
		return apiErr(400, "Service account "+np.Config.ServiceAccount+" does not exist.")
	}
	np = clone(np)
	np.Config = clone(np.Config)
	np.Config.ImageType = "COS_CONTAINERD"
	np.Status = "PROVISIONING"
	np.Version = c.CurrentMasterVersion
	np.InstanceGroupUrls = nil
	for _, z := range c.Locations {
		mig := "gke-" + c.Name + "-" + np.Name + "-" + z
		f.compute.migs[z+"/"+mig] = &compute.InstanceGroupManager{Name: mig, TargetSize: np.InitialNodeCount}
		np.InstanceGroupUrls = append(np.InstanceGroupUrls,
			"https://www.googleapis.com/compute/v1/projects/"+testProject+"/zones/"+z+"/instanceGroupManagers/"+mig)
	}
	c.NodePools = append(c.NodePools, np)
	return nil
}

func (f *fakeGKE) dropMIGs(np *container.NodePool) {
	for _, u := range np.InstanceGroupUrls {
		z, n, _ := instanceGroup(u)
		delete(f.compute.migs, z+"/"+n)
	}
}

func (f *fakeGKE) CreateNodePool(_ context.Context, parent string, np *container.NodePool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	c, ok := f.clusters[parent]
	if !ok {
		return notFound()
	}
	if c.Status != statusRunning {
		return apiErr(400, "FAILED_PRECONDITION: an operation is in progress")
	}
	if slices.ContainsFunc(c.NodePools, func(p *container.NodePool) bool { return p.Name == np.Name }) {
		return apiErr(409, "Already exists")
	}
	return f.addPool(parent, np)
}

func (f *fakeGKE) UpdateNodePool(_ context.Context, name string, req *container.UpdateNodePoolRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	c, j, err := f.splitPool(name)
	if err != nil {
		return err
	}
	np := c.NodePools[j]
	if np.Status != statusRunning || c.Status != statusRunning {
		return apiErr(400, "FAILED_PRECONDITION: an operation is in progress")
	}
	if req.NodeVersion == "" || req.ImageType == "" {
		return apiErr(400, "nodeVersion and imageType are required")
	}
	if req.NodeVersion == "-" {
		np.Version = c.CurrentMasterVersion
	}
	if req.MachineType != "" {
		np.Config.MachineType = req.MachineType
	}
	if req.Labels != nil {
		np.Config.Labels = maps.Clone(req.Labels.Labels)
	}
	np.Status = statusReconciling
	return nil
}

func (f *fakeGKE) SetNodePoolAutoscaling(_ context.Context, name string, a *container.NodePoolAutoscaling) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	c, j, err := f.splitPool(name)
	if err != nil {
		return err
	}
	c.NodePools[j].Autoscaling = clone(a)
	c.NodePools[j].Status = statusReconciling
	return nil
}

func (f *fakeGKE) DeleteNodePool(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	c, j, err := f.splitPool(name)
	if err != nil {
		return err
	}
	f.dropMIGs(c.NodePools[j])
	c.NodePools[j].Status = statusStopping
	return nil
}

// --- IAM ---

type fakeIAM struct {
	mu       sync.Mutex
	accounts map[string]*iam.ServiceAccount // by path
	// fresh accounts aren't known to other APIs yet: the first policy
	// write that names one fails, as IAM's eventual consistency makes it.
	fresh map[string]bool
	// policies are the accounts' own IAM policies, by path.
	policies map[string]*crm.Policy
}

func (f *fakeIAM) byEmail(email string) (*iam.ServiceAccount, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, sa := range f.accounts {
		if sa.Email == email {
			return sa, true
		}
	}
	return nil, false
}

func (f *fakeIAM) GetServiceAccount(_ context.Context, name string) (*iam.ServiceAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sa, ok := f.accounts[name]
	if !ok {
		return nil, notFound()
	}
	return clone(sa), nil
}

func (f *fakeIAM) CreateServiceAccount(_ context.Context, project, accountID string, sa *iam.ServiceAccount) (*iam.ServiceAccount, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(accountID) < 6 || len(accountID) > 30 || !gceName.MatchString(accountID) {
		return nil, apiErr(400, "invalid account ID "+accountID)
	}
	email := accountID + "@" + project + ".iam.gserviceaccount.com"
	path := "projects/" + project + "/serviceAccounts/" + email
	if _, ok := f.accounts[path]; ok {
		return nil, apiErr(409, "already exists")
	}
	sa = clone(sa)
	sa.Name, sa.Email, sa.ProjectId = path, email, project
	f.accounts[path] = sa
	f.fresh[email] = true
	return clone(sa), nil
}

func (f *fakeIAM) DeleteServiceAccount(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.accounts[name]; !ok {
		return notFound()
	}
	delete(f.accounts, name)
	delete(f.policies, name)
	return nil
}

func (f *fakeIAM) GetServiceAccountPolicy(_ context.Context, name string) (*crm.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.accounts[name]; !ok {
		return nil, notFound()
	}
	if p, ok := f.policies[name]; ok {
		return copyPolicy(p), nil
	}
	return &crm.Policy{Etag: "0"}, nil
}

func (f *fakeIAM) SetServiceAccountPolicy(_ context.Context, name string, p *crm.Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.accounts[name]; !ok {
		return notFound()
	}
	have, ok := f.policies[name]
	if ok && have.Etag != p.Etag {
		return apiErr(409, "etag mismatch")
	}
	for _, b := range p.Bindings {
		if len(b.Members) == 0 {
			return apiErr(400, "binding for "+b.Role+" has no members")
		}
	}
	if f.policies == nil {
		f.policies = map[string]*crm.Policy{}
	}
	p = copyPolicy(p)
	n, _ := strconv.Atoi(p.Etag)
	p.Etag = strconv.Itoa(n + 1)
	f.policies[name] = p
	return nil
}

// --- Resource Manager ---

type fakeCRM struct {
	mu     sync.Mutex
	iam    *fakeIAM
	policy *crm.Policy
	// races makes the next n policy writes lose to someone else's.
	races int
	sets  int
}

func copyPolicy(p *crm.Policy) *crm.Policy {
	out := clone(p)
	out.Bindings = nil
	for _, b := range p.Bindings {
		nb := clone(b)
		nb.Members = slices.Clone(b.Members)
		out.Bindings = append(out.Bindings, nb)
	}
	return out
}

func (f *fakeCRM) GetProject(_ context.Context, name string) (*crm.Project, error) {
	if name != "projects/"+testProject {
		return nil, apiErr(403, "permission denied or project not found")
	}
	return &crm.Project{Name: "projects/" + testProjectNumber, ProjectId: testProject, State: "ACTIVE"}, nil
}

func (f *fakeCRM) GetIAMPolicy(_ context.Context, _ string) (*crm.Policy, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return copyPolicy(f.policy), nil
}

func (f *fakeCRM) SetIAMPolicy(_ context.Context, _ string, p *crm.Policy) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.races > 0 {
		f.races--
		f.bump()
		return apiErr(409, "There were concurrent policy changes.")
	}
	if p.Etag != f.policy.Etag {
		return apiErr(409, "etag mismatch")
	}
	for _, b := range p.Bindings {
		if len(b.Members) == 0 {
			return apiErr(400, "binding for "+b.Role+" has no members")
		}
		if b.Condition != nil && p.Version != 3 {
			return apiErr(400, "conditions need policy version 3")
		}
		for _, m := range b.Members {
			email, ok := strings.CutPrefix(m, "serviceAccount:")
			if !ok {
				continue
			}
			f.iam.mu.Lock()
			fresh := f.iam.fresh[email]
			delete(f.iam.fresh, email)
			f.iam.mu.Unlock()
			if fresh {
				return apiErr(400, fmt.Sprintf("Service account %s does not exist.", email))
			}
		}
	}
	f.sets++
	f.policy = copyPolicy(p)
	f.bump()
	return nil
}

func (f *fakeCRM) bump() {
	n, _ := strconv.Atoi(f.policy.Etag)
	f.policy.Etag = strconv.Itoa(n + 1)
}

// rolesOf lists member's unconditional roles in the fake's policy.
func (f *fakeCRM) rolesOf(member string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return memberRoles(f.policy, member)
}

// grant adds a binding by hand, as someone outside crucible would.
func (f *fakeCRM) grant(role, member string, cond *crm.Expr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.policy.Bindings = append(f.policy.Bindings, &crm.Binding{Role: role, Members: []string{member}, Condition: cond})
	if cond != nil {
		f.policy.Version = 3
	}
	f.bump()
}
