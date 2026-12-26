// Package baremetal is the provider for machines at a site.
//
// Bare metal has no cloud to create anything in. Machines boot the installer,
// the boot server lists them as Machines, someone accepts them, and they join
// the cluster as nodes (docs/self-managed.md). So this provider only observes:
// a Cluster is Ready once one of its control-plane nodes is, and a NodePool
// once minSize of the nodes with its label are. It never powers a machine
// off or wipes one, whatever the deletionPolicy.
//
// Its "cloud" is the cluster its operator runs in, through
// provider.Credentials.Kube, and only that one: a Cluster that names another
// cluster, by status.externalID, is refused. The seed has no such client, so
// the provider can't be built there yet.
package baremetal

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// LabelControlPlane is the label kubeadm gives control-plane nodes.
const LabelControlPlane = "node-role.kubernetes.io/control-plane"

// errNoDelete is what Delete says: bare metal isn't wiped by deleting an
// object.
var errNoDelete = errors.New("crucible doesn't wipe or power off bare metal machines: " +
	"set deletionPolicy to Orphan to delete the object, and retire the Machines to take them out of the cluster")

func init() {
	provider.Register(v1alpha1.ProviderBareMetal, factory)
}

func factory(_ context.Context, _ *v1alpha1.ProviderConfig, creds provider.Credentials) (provider.Provider, error) {
	if creds.Kube == nil {
		return nil, errors.New("the BareMetal provider runs only in the cluster's own operator, which reads its Machines and nodes")
	}
	return New(creds.Kube), nil
}

// New returns a Provider for the cluster kube talks to.
func New(kube client.Client) provider.Provider { return &baremetal{kube: kube} }

type baremetal struct{ kube client.Client }

func (b *baremetal) Networks() provider.ExternalClient[*v1alpha1.Network] {
	return unsupported[*v1alpha1.Network]{"a Network: a bare metal cluster has none, so leave networkRef unset"}
}

func (b *baremetal) Clusters() provider.ExternalClient[*v1alpha1.Cluster] {
	return clusters{b.kube}
}

func (b *baremetal) NodePools() provider.ExternalClient[*v1alpha1.NodePool] {
	return nodePools{b.kube}
}

func (b *baremetal) Identities() provider.ExternalClient[*v1alpha1.Identity] {
	return unsupported[*v1alpha1.Identity]{"an Identity: bare metal has no workload identity"}
}

// Kubeconfig isn't for this provider yet: the seed at the site, which would
// need it, is to come.
func (b *baremetal) Kubeconfig(context.Context, *v1alpha1.Cluster) ([]byte, error) {
	return nil, fmt.Errorf("a kubeconfig from the BareMetal provider: %w", provider.ErrUnsupported)
}

type unsupported[T v1alpha1.Managed] struct{ what string }

func (u unsupported[T]) err() error { return fmt.Errorf("%s: %w", u.what, provider.ErrUnsupported) }

func (u unsupported[T]) Observe(context.Context, T) (provider.Observation, error) {
	return provider.Observation{}, u.err()
}
func (u unsupported[T]) Create(context.Context, T) error { return u.err() }
func (u unsupported[T]) Update(context.Context, T) error { return u.err() }
func (u unsupported[T]) Delete(context.Context, T) error { return u.err() }

type clusters struct{ kube client.Client }

// Observe reads the cluster the operator runs in. Its external ID is the UID
// of its kube-system namespace, which no other cluster shares.
func (c clusters) Observe(ctx context.Context, cl *v1alpha1.Cluster) (provider.Observation, error) {
	ns := &corev1.Namespace{}
	if err := c.kube.Get(ctx, types.NamespacedName{Name: "kube-system"}, ns); err != nil {
		return provider.Observation{}, fmt.Errorf("namespace kube-system: %w", err)
	}
	id := string(ns.UID)
	if got := cl.Status.ExternalID; got != "" && got != id {
		return provider.Observation{}, fmt.Errorf("cluster %s is %s, and this is %s: "+
			"the BareMetal provider reconciles only the cluster it runs in", cl.Name, got, id)
	}
	if err := c.status(ctx, cl); err != nil {
		return provider.Observation{}, err
	}

	nodes := &corev1.NodeList{}
	if err := c.kube.List(ctx, nodes, client.HasLabels{LabelControlPlane}); err != nil {
		return provider.Observation{}, fmt.Errorf("control-plane nodes: %w", err)
	}
	ready := readyNodes(nodes.Items)
	obs := provider.Observation{Exists: true, UpToDate: true, ExternalID: id, Ready: ready > 0}
	if ready < len(nodes.Items) || ready == 0 {
		obs.Message = fmt.Sprintf("%d of %d control-plane nodes are Ready", ready, len(nodes.Items))
	}
	return obs, nil
}

// status fills in the endpoint, version and Service range from what kubeadm
// wrote. A cluster kubeadm didn't make has neither ConfigMap, and keeps what
// it had.
func (c clusters) status(ctx context.Context, cl *v1alpha1.Cluster) error {
	info := &corev1.ConfigMap{}
	switch err := c.kube.Get(ctx, types.NamespacedName{Namespace: "kube-public", Name: "cluster-info"}, info); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return fmt.Errorf("configmap kube-public/cluster-info: %w", err)
	default:
		if raw := info.Data["kubeconfig"]; raw != "" {
			cfg, err := clientcmd.Load([]byte(raw))
			if err != nil {
				return fmt.Errorf("configmap kube-public/cluster-info: %w", err)
			}
			for _, k := range cfg.Clusters {
				// kubeadm writes the one cluster, with no name.
				cl.Status.Endpoint = k.Server
				break
			}
		}
	}

	kubeadm := &corev1.ConfigMap{}
	switch err := c.kube.Get(ctx, types.NamespacedName{Namespace: "kube-system", Name: "kubeadm-config"}, kubeadm); {
	case apierrors.IsNotFound(err):
	case err != nil:
		return fmt.Errorf("configmap kube-system/kubeadm-config: %w", err)
	default:
		var cc struct {
			KubernetesVersion string `json:"kubernetesVersion"`
			Networking        struct {
				ServiceSubnet string `json:"serviceSubnet"`
			} `json:"networking"`
		}
		if err := yaml.Unmarshal([]byte(kubeadm.Data["ClusterConfiguration"]), &cc); err != nil {
			return fmt.Errorf("configmap kube-system/kubeadm-config: %w", err)
		}
		if v := cc.KubernetesVersion; v != "" {
			cl.Status.Version = strings.TrimPrefix(v, "v")
		}
		// kubeadm allows two ranges, IPv4 and IPv6; the first is the one
		// the cluster's DNS address is in.
		if s, _, _ := strings.Cut(cc.Networking.ServiceSubnet, ","); s != "" {
			cl.Status.ServiceCIDR = s
		}
	}
	return nil
}

// Create has nothing to do: Observe always finds the cluster it runs in.
func (clusters) Create(context.Context, *v1alpha1.Cluster) error { return nil }

// Update has nothing to do: the release rollout, not the provider, changes
// what the nodes run.
func (clusters) Update(context.Context, *v1alpha1.Cluster) error { return nil }

func (clusters) Delete(context.Context, *v1alpha1.Cluster) error { return errNoDelete }

type nodePools struct{ kube client.Client }

func (n nodePools) members(ctx context.Context, p *v1alpha1.NodePool) ([]corev1.Node, error) {
	nodes := &corev1.NodeList{}
	if err := n.kube.List(ctx, nodes, client.MatchingLabels{v1alpha1.LabelNodePool: p.Name}); err != nil {
		return nil, fmt.Errorf("nodes of pool %s: %w", p.Name, err)
	}
	return nodes.Items, nil
}

// Observe counts the nodes with the pool's label. The pool is up to date
// when every one of them has the pool's labels.
func (n nodePools) Observe(ctx context.Context, p *v1alpha1.NodePool) (provider.Observation, error) {
	nodes, err := n.members(ctx, p)
	if err != nil {
		return provider.Observation{}, err
	}
	p.Status.Nodes = int32(len(nodes)) //nolint:gosec // a pool has nowhere near 2^31 nodes
	ready := readyNodes(nodes)
	obs := provider.Observation{
		Exists: true, UpToDate: true, ExternalID: p.Name,
		Ready: ready >= int(p.Spec.MinSize),
	}
	for _, node := range nodes {
		if len(missingLabels(node, p.Spec.Labels)) > 0 {
			obs.UpToDate = false
		}
	}
	if !obs.Ready {
		obs.Message = fmt.Sprintf("%d of the nodes labelled %s=%s are Ready, and minSize is %d: accept more Machines for the pool",
			ready, v1alpha1.LabelNodePool, p.Name, p.Spec.MinSize)
	}
	return obs, nil
}

// Create has nothing to do: machines join a pool by their machine config's
// label, not by being made.
func (nodePools) Create(context.Context, *v1alpha1.NodePool) error { return nil }

// Update gives the pool's nodes the pool's labels. It only adds and
// changes them; a label taken out of spec.labels stays on the nodes.
func (n nodePools) Update(ctx context.Context, p *v1alpha1.NodePool) error {
	nodes, err := n.members(ctx, p)
	if err != nil {
		return err
	}
	var errs []error
	for i := range nodes {
		node := &nodes[i]
		missing := missingLabels(*node, p.Spec.Labels)
		if len(missing) == 0 {
			continue
		}
		patch := client.MergeFrom(node.DeepCopy())
		if node.Labels == nil {
			node.Labels = map[string]string{}
		}
		maps.Copy(node.Labels, missing)
		if err := n.kube.Patch(ctx, node, patch); err != nil {
			errs = append(errs, fmt.Errorf("node %s: %w", node.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (nodePools) Delete(context.Context, *v1alpha1.NodePool) error { return errNoDelete }

// missingLabels are those of want that node doesn't have, or has another
// value for.
func missingLabels(node corev1.Node, want map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range want {
		if got, ok := node.Labels[k]; !ok || got != v {
			out[k] = v
		}
	}
	return out
}

func readyNodes(nodes []corev1.Node) int {
	n := 0
	for _, node := range nodes {
		for _, c := range node.Status.Conditions {
			if c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue {
				n++
			}
		}
	}
	return n
}
