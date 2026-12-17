package digitalocean

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/digitalocean/godo"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// nodePools manages a NodePool as a DOKS node pool, autoscaled by DOKS
// between minSize and maxSize.
//
// A pool's nodes follow the control plane: DOKS upgrades them with the
// cluster. The pool's current size is not part of the spec: within
// minSize and maxSize it belongs to the autoscaler.
type nodePools struct{ p *Provider }

type poolState struct {
	cluster *godo.KubernetesCluster
	pool    *godo.KubernetesNodePool
}

func (c *nodePools) Observe(ctx context.Context, np *v1alpha1.NodePool) (provider.Observation, error) {
	st, err := c.load(ctx, np)
	if err != nil || st.pool == nil {
		return provider.Observation{}, err
	}
	pool := st.pool
	obs := provider.Observation{Exists: true, ExternalID: pool.ID}
	np.Status.Nodes = int32(len(pool.Nodes)) //nolint:gosec // a pool has at most hundreds of nodes
	if s := clusterState(st.cluster); s != godo.KubernetesClusterStatusRunning {
		// A cluster operation, such as an upgrade, replaces nodes and
		// blocks node pool changes.
		obs.UpToDate = true
		obs.Message = "DOKS cluster is " + string(s)
		return obs, nil
	}
	drift := c.drift(np, pool)
	obs.UpToDate = len(drift) == 0
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
		return obs, nil
	}
	want := max(np.Spec.MinSize, 1)
	if running := runningNodes(pool); running < want {
		obs.Message = fmt.Sprintf("%d of %d nodes running", running, want)
		return obs, nil
	}
	obs.Ready = true
	return obs, nil
}

func (c *nodePools) drift(np *v1alpha1.NodePool, pool *godo.KubernetesNodePool) []string {
	var d []string
	if pool.Size != np.Spec.InstanceType {
		d = append(d, fmt.Sprintf("size %s, want %s", pool.Size, np.Spec.InstanceType))
	}
	if !scalingMatches(pool, np) {
		d = append(d, "scaling bounds")
	}
	if !labelsMatch(pool.Labels, np.Spec.Labels) {
		d = append(d, "labels")
	}
	return d
}

func (c *nodePools) Create(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

func (c *nodePools) Update(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

func (c *nodePools) ensure(ctx context.Context, np *v1alpha1.NodePool) error {
	if err := checkName("NodePool", np.Name); err != nil {
		return err
	}
	st, err := c.load(ctx, np)
	if err != nil {
		return err
	}
	if st.cluster == nil {
		return fmt.Errorf("DOKS cluster of Cluster %s does not exist", np.Spec.ClusterRef.Name)
	}
	if clusterState(st.cluster) != godo.KubernetesClusterStatusRunning {
		// Try again once the cluster's operation is done.
		return nil
	}
	if st.pool == nil {
		if other := poolNamed(st.cluster.NodePools, np.Name); other != nil {
			return fmt.Errorf("DOKS cluster %s has a node pool called %s that crucible didn't make for NodePool %s; crucible will not adopt it",
				np.Spec.ClusterRef.Name, np.Name, np.Name)
		}
		pool, err := c.p.doks.CreateNodePool(ctx, st.cluster.ID, &godo.KubernetesNodePoolCreateRequest{
			Name:      np.Name,
			Size:      np.Spec.InstanceType,
			Count:     int(initialSize(0, np)),
			Tags:      tags(np, np.Spec.ClusterRef.Name),
			Labels:    np.Spec.Labels,
			AutoScale: true,
			MinNodes:  int(np.Spec.MinSize),
			MaxNodes:  int(np.Spec.MaxSize),
		})
		if err != nil {
			return fmt.Errorf("create node pool %s: %w", np.Name, err)
		}
		np.Status.ExternalID = pool.ID
		return nil
	}
	pool := st.pool
	if pool.Size != np.Spec.InstanceType {
		return fmt.Errorf("node pool %s runs %s, and DOKS can't change a node pool's Droplet size: set instanceType back to %s, or create a new NodePool",
			np.Name, pool.Size, pool.Size)
	}
	labels := np.Spec.Labels
	if labels == nil {
		// An empty map clears the pool's labels; nil would leave them.
		labels = map[string]string{}
	}
	err = c.p.doks.UpdateNodePool(ctx, st.cluster.ID, pool.ID, &godo.KubernetesNodePoolUpdateRequest{
		Name:      pool.Name,
		Count:     new(int(initialSize(int32(pool.Count), np))), //nolint:gosec // a pool has at most hundreds of nodes
		Labels:    labels,
		AutoScale: new(true),
		MinNodes:  new(int(np.Spec.MinSize)),
		MaxNodes:  new(int(np.Spec.MaxSize)),
	})
	if err != nil {
		return fmt.Errorf("update node pool %s: %w", np.Name, err)
	}
	return nil
}

// Delete deletes the node pool; DOKS drains its nodes first.
func (c *nodePools) Delete(ctx context.Context, np *v1alpha1.NodePool) error {
	st, err := c.load(ctx, np)
	if err != nil || st.pool == nil {
		return err
	}
	if err := c.p.doks.DeleteNodePool(ctx, st.cluster.ID, st.pool.ID); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete node pool %s: %w", np.Name, err)
	}
	return nil
}

// load finds the pool's DOKS cluster by its tags, and the pool in it by
// status.externalID or by its tags.
func (c *nodePools) load(ctx context.Context, np *v1alpha1.NodePool) (*poolState, error) {
	st := &poolState{}
	var err error
	st.cluster, err = c.p.clusterByName(ctx, np.Spec.ClusterRef.Name, c.p.regionOf(np))
	if err != nil || st.cluster == nil {
		return st, err
	}
	pools, err := c.p.doks.ListNodePools(ctx, st.cluster.ID)
	if err != nil {
		return nil, fmt.Errorf("node pools of DOKS cluster %s: %w", st.cluster.Name, err)
	}
	for _, pool := range pools {
		if pool == nil {
			continue
		}
		byID := np.Status.ExternalID != "" && pool.ID == np.Status.ExternalID
		if !byID && !owns(pool.Tags, np) {
			continue
		}
		if !owns(pool.Tags, np) || !hasTag(pool.Tags, clusterTag(np.Spec.ClusterRef.Name)) {
			return nil, fmt.Errorf("node pool %s is not tagged %s, %s and %s; crucible will not adopt it",
				pool.ID, tagManagedBy, resourceTag(np), clusterTag(np.Spec.ClusterRef.Name))
		}
		st.pool = pool
		break
	}
	return st, nil
}

// initialSize keeps a pool's size inside the spec's bounds, and at least
// one node: a system pool with none can't run anything.
func initialSize(current int32, np *v1alpha1.NodePool) int32 {
	return min(max(current, np.Spec.MinSize, 1), np.Spec.MaxSize)
}

func scalingMatches(pool *godo.KubernetesNodePool, np *v1alpha1.NodePool) bool {
	return pool.AutoScale && pool.MinNodes == int(np.Spec.MinSize) && pool.MaxNodes == int(np.Spec.MaxSize)
}

func labelsMatch(have, want map[string]string) bool {
	return maps.Equal(have, want) || (len(have) == 0 && len(want) == 0)
}
