package azure

import (
	"context"
	"fmt"
	"maps"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerservice/armcontainerservice/v9"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// nodePools manages a NodePool as an AKS system agent pool in the
// cluster's subnet, autoscaled by AKS between minSize and maxSize, and
// spread across every availability zone of the cluster's region.
//
// Pools are system pools so that the cluster's add-ons can run on them
// once the bootstrap pool is gone. A pool follows its control plane when
// the Cluster's version changes. The pool's current size is not part of
// the spec: within minSize and maxSize it belongs to the autoscaler.
type nodePools struct{ p *Provider }

type nodePoolState struct {
	cluster *armcontainerservice.ManagedCluster
	ap      *armcontainerservice.AgentPool
}

func (c *nodePools) Observe(ctx context.Context, np *v1alpha1.NodePool) (provider.Observation, error) {
	st, err := c.load(ctx, np)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.ap == nil {
		return provider.Observation{}, nil
	}
	props := st.ap.Properties
	obs := provider.Observation{Exists: true, ExternalID: deref(st.ap.ID)}
	np.Status.Nodes = deref(props.Count)
	switch state := deref(props.ProvisioningState); state {
	case stateSucceeded:
	case stateFailed, stateCanceled:
		obs.Message = "agent pool's last operation is " + state
		return obs, nil
	default:
		obs.UpToDate = true // nothing can change until it's done
		obs.Message = "agent pool is " + state
		return obs, nil
	}
	if state := deref(st.cluster.Properties.ProvisioningState); state != stateSucceeded {
		// A cluster operation, such as an upgrade, blocks agent pool ones.
		obs.UpToDate = true
		obs.Message = "AKS cluster is " + state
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
	props := st.ap.Properties
	if vm := deref(props.VMSize); !strings.EqualFold(vm, np.Spec.InstanceType) {
		d = append(d, fmt.Sprintf("VM size %s, want %s", vm, np.Spec.InstanceType))
	}
	if !scalingMatches(props, np) {
		d = append(d, "scaling bounds")
	}
	if !labelsMatch(props, np) {
		d = append(d, "labels")
	}
	if v, cp := deref(props.CurrentOrchestratorVersion), deref(st.cluster.Properties.CurrentKubernetesVersion); v != cp {
		d = append(d, fmt.Sprintf("Kubernetes %s, control plane is %s", v, cp))
	}
	return d
}

func (c *nodePools) Create(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

func (c *nodePools) Update(ctx context.Context, np *v1alpha1.NodePool) error {
	return c.ensure(ctx, np)
}

// ensure creates the pool, or makes one change at a time to a pool that
// isn't busy, in a cluster that isn't either, as AKS requires.
func (c *nodePools) ensure(ctx context.Context, np *v1alpha1.NodePool) error {
	if err := checkName("NodePool", np.Name); err != nil {
		return err
	}
	if np.Spec.MinSize < 1 {
		return fmt.Errorf("NodePool %s: an AKS system pool needs minSize of at least 1", np.Name)
	}
	st, err := c.load(ctx, np)
	if err != nil {
		return err
	}
	clusterName := np.Spec.ClusterRef.Name
	if st.cluster == nil {
		return fmt.Errorf("AKS cluster %s does not exist", clusterName)
	}
	if deref(st.cluster.Properties.ProvisioningState) != stateSucceeded {
		// A cluster operation, such as an upgrade, blocks agent pool ones;
		// try again once it's done.
		return nil
	}
	if st.ap == nil {
		return c.create(ctx, np, st.cluster)
	}
	props := st.ap.Properties
	switch deref(props.ProvisioningState) {
	case stateSucceeded, stateFailed, stateCanceled:
	default:
		return nil
	}
	if vm := deref(props.VMSize); !strings.EqualFold(vm, np.Spec.InstanceType) {
		return fmt.Errorf("agent pool %s runs %s, and AKS can't change an agent pool's VM size: set instanceType back to %s, or create a new NodePool",
			np.Name, vm, vm)
	}
	ap := *st.ap
	cp := deref(st.cluster.Properties.CurrentKubernetesVersion)
	switch {
	case deref(props.CurrentOrchestratorVersion) != cp:
		// Nodes follow the control plane. AKS won't take other changes
		// with an upgrade, so this one goes alone.
		props.OrchestratorVersion = new(cp)
	case !scalingMatches(props, np) || !labelsMatch(props, np):
		setScaling(props, np)
		props.NodeLabels = nodeLabels(np)
	}
	// A pool whose last operation failed is put again as it is, which
	// makes AKS retry it.
	if err := c.p.aks.PutAgentPool(ctx, c.p.resourceGroup, clusterName, np.Name, ap); err != nil {
		return fmt.Errorf("update agent pool %s: %w", np.Name, err)
	}
	return nil
}

func (c *nodePools) create(ctx context.Context, np *v1alpha1.NodePool, mc *armcontainerservice.ManagedCluster) error {
	subnet := clusterSubnet(mc)
	if subnet == "" {
		return fmt.Errorf("AKS cluster %s has no agent pool in a subnet to put agent pool %s in", np.Spec.ClusterRef.Name, np.Name)
	}
	// Every zone of the region: the subnet spans them all, and the NAT
	// gateway is zone-redundant, so a pool across zones keeps nodes when
	// one zone is lost. AKS can't move a pool to other zones later, so
	// this is fixed when the pool is made.
	region := deref(mc.Location)
	if region == "" {
		region = c.p.regionOf(np)
	}
	zones, err := c.p.regionZones(ctx, region)
	if err != nil {
		return err
	}
	props := &armcontainerservice.ManagedClusterAgentPoolProfileProperties{
		AvailabilityZones:   zonePointers(zones),
		Mode:                new(armcontainerservice.AgentPoolModeSystem),
		Type:                new(armcontainerservice.AgentPoolTypeVirtualMachineScaleSets),
		OSType:              new(armcontainerservice.OSTypeLinux),
		VMSize:              new(np.Spec.InstanceType),
		OrchestratorVersion: new(deref(mc.Properties.CurrentKubernetesVersion)),
		VnetSubnetID:        new(subnet),
		NodeLabels:          nodeLabels(np),
		Tags:                tags(np, np.Spec.ClusterRef.Name),
		// Replace nodes one at a time on upgrade, never more.
		UpgradeSettings: &armcontainerservice.AgentPoolUpgradeSettings{MaxSurge: new("1")},
	}
	setScaling(props, np)
	err = c.p.aks.PutAgentPool(ctx, c.p.resourceGroup, np.Spec.ClusterRef.Name, np.Name, armcontainerservice.AgentPool{Properties: props})
	if err != nil {
		return fmt.Errorf("create agent pool %s: %w", np.Name, err)
	}
	return nil
}

// Delete deletes the agent pool; AKS drains its nodes first. AKS refuses
// to delete a cluster's last system pool, and says so.
func (c *nodePools) Delete(ctx context.Context, np *v1alpha1.NodePool) error {
	st, err := c.load(ctx, np)
	if err != nil || st.ap == nil || deref(st.ap.Properties.ProvisioningState) == stateDeleting {
		return err
	}
	if err := c.p.aks.DeleteAgentPool(ctx, c.p.resourceGroup, np.Spec.ClusterRef.Name, np.Name); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete agent pool %s: %w", np.Name, err)
	}
	return nil
}

func (c *nodePools) load(ctx context.Context, np *v1alpha1.NodePool) (*nodePoolState, error) {
	st := &nodePoolState{}
	var err error
	if st.cluster, err = c.p.clusterFor(ctx, np.Spec.ClusterRef.Name); err != nil || st.cluster == nil {
		return st, err
	}
	ap, err := c.p.aks.GetAgentPool(ctx, c.p.resourceGroup, np.Spec.ClusterRef.Name, np.Name)
	switch {
	case isNotFound(err):
		return st, nil
	case err != nil:
		return nil, fmt.Errorf("agent pool %s: %w", np.Name, err)
	case ap.Properties == nil || !owns(ap.Properties.Tags, np):
		return nil, errNotOurs("agent pool", np.Name, np)
	}
	st.ap = ap
	return st, nil
}

// clusterSubnet is the subnet the cluster's agent pools are in.
func clusterSubnet(mc *armcontainerservice.ManagedCluster) string {
	for _, ap := range mc.Properties.AgentPoolProfiles {
		if ap != nil && deref(ap.VnetSubnetID) != "" {
			return *ap.VnetSubnetID
		}
	}
	return ""
}

// setScaling turns the autoscaler on with the spec's bounds, and keeps
// the current size inside them.
func setScaling(props *armcontainerservice.ManagedClusterAgentPoolProfileProperties, np *v1alpha1.NodePool) {
	props.EnableAutoScaling = new(true)
	props.MinCount = new(np.Spec.MinSize)
	props.MaxCount = new(np.Spec.MaxSize)
	props.Count = new(min(max(deref(props.Count), np.Spec.MinSize, 1), np.Spec.MaxSize))
}

func scalingMatches(props *armcontainerservice.ManagedClusterAgentPoolProfileProperties, np *v1alpha1.NodePool) bool {
	return deref(props.EnableAutoScaling) && deref(props.MinCount) == np.Spec.MinSize && deref(props.MaxCount) == np.Spec.MaxSize
}

func nodeLabels(np *v1alpha1.NodePool) map[string]*string {
	if len(np.Spec.Labels) == 0 {
		return nil
	}
	out := make(map[string]*string, len(np.Spec.Labels))
	for k, v := range np.Spec.Labels {
		out[k] = new(v)
	}
	return out
}

func labelsMatch(props *armcontainerservice.ManagedClusterAgentPoolProfileProperties, np *v1alpha1.NodePool) bool {
	have := make(map[string]string, len(props.NodeLabels))
	for k, v := range props.NodeLabels {
		have[k] = deref(v)
	}
	return maps.Equal(have, np.Spec.Labels) || (len(have) == 0 && len(np.Spec.Labels) == 0)
}
