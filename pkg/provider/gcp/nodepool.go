package gcp

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"google.golang.org/api/container/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// nodePools manages a NodePool as a GKE node pool in every zone of its
// cluster, autoscaled by GKE between minSize and maxSize, running as the
// Cluster's node service account.
//
// Node auto-upgrade is off: a pool follows its control plane when the
// Cluster's version changes. The pool's current size is not part of the
// spec: within minSize and maxSize it belongs to the autoscaler.
type nodePools struct{ p *Provider }

type nodePoolState struct {
	cluster *container.Cluster
	np      *container.NodePool
}

func (c *nodePools) Observe(ctx context.Context, np *v1alpha1.NodePool) (provider.Observation, error) {
	region := c.p.regionOf(np)
	st, err := c.load(ctx, np, region)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.np == nil {
		return provider.Observation{}, nil
	}
	pool := st.np
	obs := provider.Observation{Exists: true, ExternalID: c.p.nodePoolPath(region, np.Spec.ClusterRef.Name, pool.Name)}
	if np.Status.Nodes, err = c.nodes(ctx, pool); err != nil {
		return obs, err
	}
	switch {
	case pool.Status != statusRunning:
		obs.UpToDate = true // nothing can change until it's RUNNING
		obs.Message = "node pool is " + pool.Status
		if pool.StatusMessage != "" {
			obs.Message += ": " + pool.StatusMessage
		}
		return obs, nil
	case st.cluster.Status != statusRunning:
		// A cluster operation, such as an upgrade, blocks node pool ones.
		obs.UpToDate = true
		obs.Message = "GKE cluster is " + st.cluster.Status
		return obs, nil
	}
	drift := c.drift(np, st)
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

func (c *nodePools) drift(np *v1alpha1.NodePool, st *nodePoolState) []string {
	var d []string
	pool := st.np
	if mt := machineType(pool); mt != np.Spec.InstanceType {
		d = append(d, fmt.Sprintf("machine type %s, want %s", mt, np.Spec.InstanceType))
	}
	if !autoscalingMatches(pool.Autoscaling, np) {
		d = append(d, "scaling bounds")
	}
	if !labelsMatch(pool, np) {
		d = append(d, "labels")
	}
	if pool.Version != st.cluster.CurrentMasterVersion {
		d = append(d, fmt.Sprintf("Kubernetes %s, control plane is %s", pool.Version, st.cluster.CurrentMasterVersion))
	}
	return d
}

func (c *nodePools) Create(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

func (c *nodePools) Update(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

// ensure creates the pool, or makes one change at a time to a RUNNING
// pool in a RUNNING cluster, as GKE requires.
func (c *nodePools) ensure(ctx context.Context, np *v1alpha1.NodePool) error {
	if err := checkGKEName("NodePool", np.Name); err != nil {
		return err
	}
	region := c.p.regionOf(np)
	st, err := c.load(ctx, np, region)
	if err != nil {
		return err
	}
	if st.cluster == nil {
		return fmt.Errorf("GKE cluster %s does not exist", np.Spec.ClusterRef.Name)
	}
	if st.cluster.Status != statusRunning {
		// A cluster operation, such as an upgrade, blocks node pool ones;
		// try again once it's done.
		return nil
	}
	if st.np == nil {
		return c.create(ctx, np, region, st.cluster)
	}
	pool := st.np
	if pool.Status != statusRunning {
		return nil
	}
	name := c.p.nodePoolPath(region, np.Spec.ClusterRef.Name, np.Name)
	// UpdateNodePool requires a version and an image type in every call.
	// "-" is the control plane's version, and the image stays as it is.
	update := func(what string, req *container.UpdateNodePoolRequest) error {
		req.NodeVersion = "-"
		if pool.Config != nil {
			req.ImageType = pool.Config.ImageType
		}
		if err := c.p.container.UpdateNodePool(ctx, name, req); err != nil {
			return fmt.Errorf("%s of node pool %s: %w", what, np.Name, err)
		}
		return nil
	}
	switch {
	case pool.Version != st.cluster.CurrentMasterVersion:
		// Nodes follow the control plane: after the Cluster is upgraded,
		// each of its node pools is too.
		return update("upgrade", &container.UpdateNodePoolRequest{})
	case machineType(pool) != np.Spec.InstanceType:
		// GKE replaces the nodes, surging one at a time.
		return update("machine type", &container.UpdateNodePoolRequest{MachineType: np.Spec.InstanceType})
	case !labelsMatch(pool, np):
		return update("labels", &container.UpdateNodePoolRequest{
			Labels: &container.NodeLabels{Labels: np.Spec.Labels, ForceSendFields: []string{"Labels"}},
		})
	case !autoscalingMatches(pool.Autoscaling, np):
		if err := c.p.container.SetNodePoolAutoscaling(ctx, name, autoscaling(np)); err != nil {
			return fmt.Errorf("scaling bounds of node pool %s: %w", np.Name, err)
		}
	}
	return nil
}

func (c *nodePools) create(ctx context.Context, np *v1alpha1.NodePool, region string, cluster *container.Cluster) error {
	perZone, err := initialNodes(np, len(cluster.Locations))
	if err != nil {
		return err
	}
	clusterName := np.Spec.ClusterRef.Name
	pool := &container.NodePool{
		Name:             np.Name,
		InitialNodeCount: perZone,
		Config: &container.NodeConfig{
			MachineType:    np.Spec.InstanceType,
			Labels:         np.Spec.Labels,
			ResourceLabels: labels(np, clusterName),
			ServiceAccount: c.p.serviceAccountEmail(nodeServiceAccountID(clusterName)),
			OauthScopes:    []string{cloudPlatformScope},
			// Pods get Workload Identity credentials from the GKE metadata
			// server, never the node's own.
			WorkloadMetadataConfig: &container.WorkloadMetadataConfig{Mode: "GKE_METADATA"},
		},
		Autoscaling: autoscaling(np),
		Management: &container.NodeManagement{
			AutoRepair: true, AutoUpgrade: false,
			ForceSendFields: []string{"AutoUpgrade"},
		},
		UpgradeSettings: &container.UpgradeSettings{
			MaxSurge: 1, MaxUnavailable: 0,
			ForceSendFields: []string{"MaxUnavailable"},
		},
	}
	err = c.p.container.CreateNodePool(ctx, c.p.clusterPath(region, clusterName), pool)
	if isConflict(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("create node pool %s: %w", np.Name, err)
	}
	return nil
}

// Delete deletes the node pool. Its nodes are drained first by GKE.
func (c *nodePools) Delete(ctx context.Context, np *v1alpha1.NodePool) error {
	region := c.p.regionOf(np)
	st, err := c.load(ctx, np, region)
	if err != nil || st.np == nil || st.np.Status == statusStopping {
		return err
	}
	if err := c.p.container.DeleteNodePool(ctx, c.p.nodePoolPath(region, np.Spec.ClusterRef.Name, np.Name)); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete node pool %s: %w", np.Name, err)
	}
	return nil
}

func (c *nodePools) load(ctx context.Context, np *v1alpha1.NodePool, region string) (*nodePoolState, error) {
	st := &nodePoolState{}
	var err error
	if st.cluster, err = c.p.clusterFor(ctx, region, np.Spec.ClusterRef.Name); err != nil || st.cluster == nil {
		return st, err
	}
	pool, err := c.p.container.GetNodePool(ctx, c.p.nodePoolPath(region, np.Spec.ClusterRef.Name, np.Name))
	switch {
	case isNotFound(err):
		return st, nil
	case err != nil:
		return nil, fmt.Errorf("node pool %s: %w", np.Name, err)
	case pool.Config == nil || !ownsLabels(pool.Config.ResourceLabels, np):
		return nil, errNotOurs("GKE node pool", np.Name, np)
	}
	st.np = pool
	return st, nil
}

// nodes counts the pool's nodes: the target size of its instance group in
// each zone.
func (c *nodePools) nodes(ctx context.Context, pool *container.NodePool) (int32, error) {
	var n int64
	for _, url := range pool.InstanceGroupUrls {
		zone, name, ok := instanceGroup(url)
		if !ok {
			continue
		}
		mig, err := c.p.compute.GetInstanceGroupManager(ctx, c.p.project, zone, name)
		if isNotFound(err) {
			continue // being replaced, or the pool is going away
		}
		if err != nil {
			return 0, fmt.Errorf("instance group %s: %w", name, err)
		}
		n += mig.TargetSize
	}
	return int32(n), nil
}

// instanceGroup reads the zone and name from an instance group URL:
// .../projects/P/zones/Z/instanceGroupManagers/N.
func instanceGroup(url string) (zone, name string, ok bool) {
	parts := strings.Split(url, "/")
	for i := 0; i+3 < len(parts); i++ {
		if parts[i] == "zones" && (parts[i+2] == "instanceGroupManagers" || parts[i+2] == "instanceGroups") {
			return parts[i+1], parts[i+3], true
		}
	}
	return "", "", false
}

func machineType(pool *container.NodePool) string {
	if pool.Config == nil {
		return ""
	}
	return pool.Config.MachineType
}

func labelsMatch(pool *container.NodePool, np *v1alpha1.NodePool) bool {
	var have map[string]string
	if pool.Config != nil {
		have = pool.Config.Labels
	}
	return maps.Equal(have, np.Spec.Labels) || (len(have) == 0 && len(np.Spec.Labels) == 0)
}

// autoscaling bounds the pool's total size across zones. BALANCED keeps
// the zones even.
func autoscaling(np *v1alpha1.NodePool) *container.NodePoolAutoscaling {
	return &container.NodePoolAutoscaling{
		Enabled:           true,
		TotalMinNodeCount: int64(np.Spec.MinSize),
		TotalMaxNodeCount: int64(np.Spec.MaxSize),
		LocationPolicy:    "BALANCED",
		ForceSendFields:   []string{"TotalMinNodeCount"},
	}
}

func autoscalingMatches(a *container.NodePoolAutoscaling, np *v1alpha1.NodePool) bool {
	return a != nil && a.Enabled &&
		a.TotalMinNodeCount == int64(np.Spec.MinSize) && a.TotalMaxNodeCount == int64(np.Spec.MaxSize)
}

// initialNodes is how many nodes a new pool starts with in each zone:
// enough for minSize, and at least one, since the pool must run
// crucible-operator. GKE starts the same count in every zone, so a pool
// whose maxSize is below its cluster's zone count can't be created.
func initialNodes(np *v1alpha1.NodePool, zones int) (int64, error) {
	zones = max(zones, 1)
	want := max(int(np.Spec.MinSize), 1)
	perZone := (want + zones - 1) / zones
	if perZone*zones > int(np.Spec.MaxSize) {
		return 0, fmt.Errorf("NodePool %s: a new node pool starts with %d node(s) in each of the cluster's %d zones, more than maxSize %d",
			np.Name, perZone, zones, np.Spec.MaxSize)
	}
	return int64(perZone), nil
}
