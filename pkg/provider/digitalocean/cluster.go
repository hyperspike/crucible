package digitalocean

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/digitalocean/godo"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	// bootstrapPool is the node pool a DOKS cluster is created with. DOKS
	// won't create a cluster without one, and crucible's own NodePools
	// come later, so it is deleted once one of them can take over.
	bootstrapPool = "bootstrap"
	// bootstrapSize is the bootstrap pool's Droplet size: enough for the
	// cluster's own add-ons, which are all that run there.
	bootstrapSize = "s-2vcpu-4gb"
	// nodeRunning is a DOKS node's state once it has joined.
	nodeRunning = "running"
)

// clusters manages a Cluster as a DOKS cluster in its Network's VPC.
//
// The control plane is highly available, and workers are isolated: they
// have no public addresses and reach the internet through the Network's
// NAT gateway. Automatic upgrades are off, so spec.version is the only
// thing that changes Kubernetes; DOKS upgrades nodes with the control
// plane, a surge node at a time. The API server is public: DOKS has no
// private endpoint.
type clusters struct{ p *Provider }

func (c *clusters) Observe(ctx context.Context, cl *v1alpha1.Cluster) (provider.Observation, error) {
	kc, err := c.p.clusterOf(ctx, cl)
	if err != nil || kc == nil {
		return provider.Observation{}, err
	}
	obs := provider.Observation{Exists: true, ExternalID: kc.ID}
	cl.Status.Endpoint = kc.Endpoint
	cl.Status.Version = versionOf(kc.VersionSlug)
	if kc.ServiceSubnet != "" {
		cl.Status.ServiceCIDR = kc.ServiceSubnet
	}

	switch state := clusterState(kc); state {
	case godo.KubernetesClusterStatusRunning:
	case godo.KubernetesClusterStatusProvisioning, godo.KubernetesClusterStatusUpgrading:
		// DOKS runs one operation at a time, and nothing can change until
		// the current one is done, so this isn't drift for Update to fix.
		obs.UpToDate = true
		obs.Message = "DOKS cluster is " + string(state)
		return obs, nil
	default:
		// degraded, error or invalid: DOKS repairs what it can by itself,
		// and crucible has nothing to send that would help.
		obs.UpToDate = true
		obs.Message = "DOKS cluster is " + string(state)
		if kc.Status != nil && kc.Status.Message != "" {
			obs.Message += ": " + kc.Status.Message
		}
		return obs, nil
	}
	drift := c.drift(ctx, cl, kc)
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

// drift lists what differs from the spec on a running cluster.
func (c *clusters) drift(ctx context.Context, cl *v1alpha1.Cluster, kc *godo.KubernetesCluster) []string {
	var d []string
	if v := minorOf(versionOf(kc.VersionSlug)); v != cl.Spec.Version {
		d = append(d, fmt.Sprintf("version %s, want %s", v, cl.Spec.Version))
	}
	if cl.Spec.EndpointAccess != "" && cl.Spec.EndpointAccess != v1alpha1.EndpointPublic {
		d = append(d, "endpoint access")
	}
	if !kc.HA {
		d = append(d, "control plane not highly available")
	}
	if kc.AutoUpgrade {
		d = append(d, "automatic upgrades on")
	}
	if !kc.IsolatedWorkers {
		d = append(d, "workers not isolated")
	}
	d = append(d, rangeDrift(cl, kc)...)
	if vpc, err := c.p.vpcByName(ctx, cl.Spec.NetworkRef.Name, c.p.regionOf(cl)); err == nil && vpc != nil && vpc.ID != kc.VPCUUID {
		d = append(d, "VPC")
	}
	if bootstrapRemovable(kc, cl) {
		d = append(d, "bootstrap node pool not removed yet")
	}
	if in, err := c.p.project.contains(ctx, clusterURN(kc.ID)); err != nil || !in {
		// Update says why, if the project can't be read.
		d = append(d, "not in project "+c.p.project.name)
	}
	return d
}

func (c *clusters) Create(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

func (c *clusters) Update(ctx context.Context, cl *v1alpha1.Cluster) error { return c.ensure(ctx, cl) }

// ensure creates the cluster, or makes one change at a time to a running
// one: DOKS refuses an operation while another runs.
func (c *clusters) ensure(ctx context.Context, cl *v1alpha1.Cluster) error {
	if err := checkName("Cluster", cl.Name); err != nil {
		return err
	}
	if a := cl.Spec.EndpointAccess; a != "" && a != v1alpha1.EndpointPublic {
		return fmt.Errorf("%w: DOKS has no private API server endpoint, so endpointAccess must be Public", provider.ErrUnsupported)
	}
	region := c.p.regionOf(cl)
	vpc, err := c.p.vpcByName(ctx, cl.Spec.NetworkRef.Name, region)
	if err != nil {
		return err
	}
	if vpc == nil {
		return fmt.Errorf("VPC of Network %s does not exist in %s", cl.Spec.NetworkRef.Name, region)
	}
	kc, err := c.p.clusterOf(ctx, cl)
	if err != nil {
		return err
	}
	if kc == nil {
		if err := checkRanges(cl, vpc.IPRange); err != nil {
			return err
		}
		// A project that can't be found stops the cluster before it's
		// made, rather than leaving it in the default project.
		if _, err := c.p.project.ID(ctx); err != nil {
			return err
		}
		return c.create(ctx, cl, region, vpc.ID)
	}
	if clusterState(kc) != godo.KubernetesClusterStatusRunning {
		return nil
	}
	if kc.VPCUUID != vpc.ID {
		return fmt.Errorf("DOKS cluster %s is in VPC %s, not Network %s's VPC %s, and a cluster can't move: set networkRef back, or create a new Cluster",
			cl.Name, kc.VPCUUID, cl.Spec.NetworkRef.Name, vpc.ID)
	}
	if !kc.IsolatedWorkers {
		return fmt.Errorf("DOKS cluster %s doesn't have isolated workers, and that can only be set when a cluster is created", cl.Name)
	}
	if d := rangeDrift(cl, kc); len(d) > 0 {
		return fmt.Errorf("DOKS cluster %s has %s, and DOKS can't change a cluster's pod or Service range: set spec.digitalOcean back, or create a new Cluster",
			cl.Name, strings.Join(d, " and "))
	}
	// Moving the cluster into its project isn't a DOKS operation, so it
	// doesn't wait for one.
	if in, err := c.p.project.contains(ctx, clusterURN(kc.ID)); err != nil {
		return err
	} else if !in {
		if err := c.p.project.assign(ctx, clusterURN(kc.ID)); err != nil {
			return err
		}
	}
	current := versionOf(kc.VersionSlug)
	switch cmp := compareMinor(minorOf(current), cl.Spec.Version); {
	case cmp > 0:
		return fmt.Errorf("DOKS cluster %s runs %s, newer than spec.version %s, and Kubernetes can't be downgraded: set spec.version to %s",
			cl.Name, current, cl.Spec.Version, minorOf(current))
	case cmp < 0:
		return c.upgrade(ctx, cl, kc)
	}
	if !kc.HA || kc.AutoUpgrade {
		// An HA control plane can't be turned off again, and is what a
		// cluster that runs its own control loop needs.
		if err := c.p.doks.UpdateCluster(ctx, kc.ID, &godo.KubernetesClusterUpdateRequest{
			Name: kc.Name, HA: new(true), AutoUpgrade: new(false), SurgeUpgrade: true,
		}); err != nil {
			return fmt.Errorf("update DOKS cluster %s: %w", cl.Name, err)
		}
		return nil
	}
	if bootstrapRemovable(kc, cl) {
		pool := poolNamed(kc.NodePools, bootstrapPool)
		if err := c.p.doks.DeleteNodePool(ctx, kc.ID, pool.ID); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete bootstrap node pool of DOKS cluster %s: %w", cl.Name, err)
		}
	}
	return nil
}

func (c *clusters) create(ctx context.Context, cl *v1alpha1.Cluster, region, vpc string) error {
	versions, err := c.p.doks.Versions(ctx)
	if err != nil {
		return fmt.Errorf("DOKS versions: %w", err)
	}
	slug := newestSlug(versions, func(minor string) bool { return minor == cl.Spec.Version })
	if slug == "" {
		return fmt.Errorf("DOKS has no release of Kubernetes %s for new clusters (it has %s)", cl.Spec.Version, slugs(versions))
	}
	kc, err := c.p.doks.CreateCluster(ctx, &godo.KubernetesClusterCreateRequest{
		Name:        cl.Name,
		RegionSlug:  region,
		VersionSlug: slug,
		VPCUUID:     vpc,
		// Unset, DOKS picks its own ranges.
		ClusterSubnet: podRange(cl),
		ServiceSubnet: serviceRange(cl),
		Tags:          tags(cl, cl.Name),
		HA:            new(true),
		// crucible owns the version, and upgrades replace nodes a surge
		// node at a time.
		AutoUpgrade:  false,
		SurgeUpgrade: true,
		// Nodes get no public addresses: their way out is the Network's
		// NAT gateway, which DOKS requires for this.
		IsolatedWorkers: true,
		NodePools: []*godo.KubernetesNodePoolCreateRequest{{
			Name:  bootstrapPool,
			Size:  bootstrapSize,
			Count: 1,
			Tags:  tags(cl, cl.Name, tagBootstrap),
			// Only the cluster's add-ons run here, so nothing of the
			// user's is evicted when the pool goes away.
			Taints: []godo.Taint{{Key: "CriticalAddonsOnly", Value: "true", Effect: "NoSchedule"}},
		}},
	})
	if err != nil {
		return fmt.Errorf("create DOKS cluster %s: %w", cl.Name, err)
	}
	cl.Status.ExternalID = kc.ID
	// DOKS takes no project when it creates a cluster. If this fails, the
	// next reconcile finds the cluster outside its project and tries again.
	return c.p.project.assign(ctx, clusterURN(kc.ID))
}

// upgrade moves the cluster one step towards spec.version: to the newest
// release DOKS offers it that isn't past the spec's minor version. DOKS
// upgrades a minor version at a time, so a jump of several takes several
// reconciles.
func (c *clusters) upgrade(ctx context.Context, cl *v1alpha1.Cluster, kc *godo.KubernetesCluster) error {
	upgrades, err := c.p.doks.Upgrades(ctx, kc.ID)
	if err != nil {
		return fmt.Errorf("DOKS upgrades for cluster %s: %w", cl.Name, err)
	}
	current := minorOf(versionOf(kc.VersionSlug))
	slug := newestSlug(upgrades, func(minor string) bool {
		return compareMinor(minor, current) > 0 && compareMinor(minor, cl.Spec.Version) <= 0
	})
	if slug == "" {
		return fmt.Errorf("DOKS offers cluster %s no upgrade from %s towards %s (it offers %s)",
			cl.Name, versionOf(kc.VersionSlug), cl.Spec.Version, slugs(upgrades))
	}
	if err := c.p.doks.UpgradeCluster(ctx, kc.ID, slug); err != nil {
		return fmt.Errorf("upgrade DOKS cluster %s to %s: %w", cl.Name, slug, err)
	}
	return nil
}

// Delete deletes the DOKS cluster and its nodes. Load balancers and
// volumes the cluster's workloads made are left, as DOKS does by default:
// they may hold data, and deleting them is the user's call.
func (c *clusters) Delete(ctx context.Context, cl *v1alpha1.Cluster) error {
	kc, err := c.p.clusterOf(ctx, cl)
	if err != nil || kc == nil {
		return err
	}
	if err := c.p.doks.DeleteCluster(ctx, kc.ID); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete DOKS cluster %s: %w", cl.Name, err)
	}
	return nil
}

// clusterOf finds a Cluster's DOKS cluster: by status.externalID, else by
// its tags. A deleted cluster is no cluster.
func (p *Provider) clusterOf(ctx context.Context, cl *v1alpha1.Cluster) (*godo.KubernetesCluster, error) {
	if id := cl.Status.ExternalID; id != "" {
		kc, err := p.doks.GetCluster(ctx, id)
		switch {
		case isNotFound(err):
		case err != nil:
			return nil, fmt.Errorf("DOKS cluster %s: %w", id, err)
		case !owns(kc.Tags, cl):
			return nil, fmt.Errorf("DOKS cluster %s is not tagged %s and %s; crucible will not adopt it", id, tagManagedBy, resourceTag(cl))
		case clusterState(kc) == godo.KubernetesClusterStatusDeleted:
			return nil, nil
		default:
			return kc, nil
		}
	}
	return p.clusterByName(ctx, cl.Name, p.regionOf(cl))
}

// clusterByName finds the DOKS cluster crucible made for the Cluster
// called name, by its tags, or returns nil.
func (p *Provider) clusterByName(ctx context.Context, name, region string) (*godo.KubernetesCluster, error) {
	ref := &v1alpha1.Cluster{}
	ref.Name = name
	all, err := p.doks.ListClusters(ctx)
	if err != nil {
		return nil, fmt.Errorf("DOKS clusters: %w", err)
	}
	var found *godo.KubernetesCluster
	for _, kc := range all {
		if kc.RegionSlug != region || !owns(kc.Tags, ref) || clusterState(kc) == godo.KubernetesClusterStatusDeleted {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("DOKS clusters %s and %s in %s are both tagged for Cluster %s", found.ID, kc.ID, region, name)
		}
		found = kc
	}
	return found, nil
}

// podRange and serviceRange are the spec's pod and Service ranges, or ""
// when DOKS is to pick them.
func podRange(cl *v1alpha1.Cluster) string {
	if do := cl.Spec.DigitalOcean; do != nil {
		return do.PodCIDR
	}
	return ""
}

func serviceRange(cl *v1alpha1.Cluster) string {
	if do := cl.Spec.DigitalOcean; do != nil {
		return do.ServiceCIDR
	}
	return ""
}

// rangeDrift lists the pod and Service ranges the cluster has that differ
// from the spec. A range the spec leaves to DOKS is whatever DOKS chose,
// and one DOKS doesn't report has nothing to compare.
func rangeDrift(cl *v1alpha1.Cluster, kc *godo.KubernetesCluster) []string {
	var d []string
	for _, r := range []struct{ what, want, have string }{
		{"pod range", podRange(cl), kc.ClusterSubnet},
		{"Service range", serviceRange(cl), kc.ServiceSubnet},
	} {
		if r.want != "" && r.have != "" && !sameRange(r.want, r.have) {
			d = append(d, fmt.Sprintf("%s %s, want %s", r.what, r.have, r.want))
		}
	}
	return d
}

func sameRange(a, b string) bool {
	pa, errA := netip.ParsePrefix(a)
	pb, errB := netip.ParsePrefix(b)
	if errA != nil || errB != nil {
		return a == b
	}
	return pa.Masked() == pb.Masked()
}

// checkRanges refuses pod and Service ranges that aren't IPv4 ranges, or
// that overlap each other or the VPC's. Pods and Services are routed
// outside the VPC, so an overlap would hide nodes or Services from pods.
func checkRanges(cl *v1alpha1.Cluster, vpcRange string) error {
	type named struct {
		what, field string
		p           netip.Prefix
	}
	var rs []named
	for _, r := range []struct{ what, field, cidr string }{
		{"pod", "podCIDR", podRange(cl)}, {"Service", "serviceCIDR", serviceRange(cl)},
	} {
		if r.cidr == "" {
			continue
		}
		p, err := netip.ParsePrefix(r.cidr)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf("cluster %s: spec.digitalOcean.%s %q is not an IPv4 range", cl.Name, r.field, r.cidr)
		}
		rs = append(rs, named{r.what, r.field, p.Masked()})
	}
	if len(rs) == 2 && rs[0].p.Overlaps(rs[1].p) {
		return fmt.Errorf("cluster %s: pod range %s overlaps Service range %s", cl.Name, rs[0].p, rs[1].p)
	}
	vpc, err := netip.ParsePrefix(vpcRange)
	if err != nil {
		// A VPC DigitalOcean reports without a range has nothing to
		// check against; DOKS still checks.
		return nil
	}
	for _, r := range rs {
		if r.p.Overlaps(vpc) {
			return fmt.Errorf("cluster %s: %s range %s overlaps Network %s's %s; set spec.digitalOcean.%s to a range outside it",
				cl.Name, r.what, r.p, cl.Spec.NetworkRef.Name, vpc, r.field)
		}
	}
	return nil
}

func clusterState(kc *godo.KubernetesCluster) godo.KubernetesClusterStatusState {
	if kc.Status == nil {
		return godo.KubernetesClusterStatusProvisioning
	}
	return kc.Status.State
}

// bootstrapRemovable reports whether the cluster still has its bootstrap
// pool and another pool of crucible's, for the same Cluster, with a node
// running. Until then the bootstrap pool stays: the cluster's add-ons need
// somewhere to run. A pool named bootstrap that crucible didn't tag as
// the bootstrap pool is someone else's, and is left alone.
func bootstrapRemovable(kc *godo.KubernetesCluster, cl *v1alpha1.Cluster) bool {
	boot := poolNamed(kc.NodePools, bootstrapPool)
	if boot == nil || !owns(boot.Tags, cl) || !hasTag(boot.Tags, tagBootstrap) {
		return false
	}
	return slices.ContainsFunc(kc.NodePools, func(np *godo.KubernetesNodePool) bool {
		return np != nil && np != boot && hasTag(np.Tags, tagManagedBy) && hasTag(np.Tags, clusterTag(cl.Name)) &&
			runningNodes(np) > 0
	})
}

func poolNamed(pools []*godo.KubernetesNodePool, name string) *godo.KubernetesNodePool {
	for _, np := range pools {
		if np != nil && np.Name == name {
			return np
		}
	}
	return nil
}

func runningNodes(np *godo.KubernetesNodePool) int32 {
	var n int32
	for _, node := range np.Nodes {
		if node != nil && node.Status != nil && node.Status.State == nodeRunning {
			n++
		}
	}
	return n
}

// --- versions ---

// versionOf is the Kubernetes version of a DOKS release slug: "1.37.2"
// for "1.37.2-do.0".
func versionOf(slug string) string {
	v, _, _ := strings.Cut(slug, "-")
	return v
}

// minorOf is a version's minor version: "1.37" for "1.37.2".
func minorOf(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// compareMinor compares two "1.N" versions numerically.
func compareMinor(a, b string) int {
	an, _ := strconv.Atoi(strings.TrimPrefix(a, "1."))
	bn, _ := strconv.Atoi(strings.TrimPrefix(b, "1."))
	return an - bn
}

// newestSlug is the slug of the newest release whose minor version ok
// accepts, or "".
func newestSlug(vs []*godo.KubernetesVersion, ok func(minor string) bool) string {
	var best *godo.KubernetesVersion
	for _, v := range vs {
		if v == nil || !ok(minorOf(versionOf(v.Slug))) {
			continue
		}
		if best == nil || compareSlugs(v.Slug, best.Slug) > 0 {
			best = v
		}
	}
	if best == nil {
		return ""
	}
	return best.Slug
}

// compareSlugs orders DOKS release slugs ("1.37.2-do.1") by their
// numbers.
func compareSlugs(a, b string) int {
	return slices.Compare(slugNumbers(a), slugNumbers(b))
}

func slugNumbers(slug string) []int {
	var out []int
	for f := range strings.FieldsFuncSeq(slug, func(r rune) bool { return r < '0' || r > '9' }) {
		n, _ := strconv.Atoi(f)
		out = append(out, n)
	}
	return out
}

func slugs(vs []*godo.KubernetesVersion) string {
	var s []string
	for _, v := range vs {
		if v != nil {
			s = append(s, v.Slug)
		}
	}
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
