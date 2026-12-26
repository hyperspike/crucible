// Package storage renders what a self-managed cluster's storage needs from
// its Cluster and Machines: the NetworkAttachmentDefinition that puts Ceph's
// pods on the storage network, and a CephCluster on the machines' storage
// disks with a pool, a filesystem and their StorageClasses.
//
// Both the seed, which applies them first, and the cluster's own operator,
// which keeps them, render from here, so the two never disagree.
package storage

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"

	"hyperspike.io/crucible/api/v1alpha1"
)

const (
	// Namespace is Rook's, where the CephCluster and its network are.
	Namespace = "rook-ceph"
	// NetworkName is the NetworkAttachmentDefinition's, which the
	// CephCluster selects as its cluster network.
	NetworkName = "ceph-cluster"
	// CephClusterName is the CephCluster's.
	CephClusterName = "rook-ceph"
)

// The kinds this package renders, for callers that look them up.
var (
	NetworkAttachmentDefinitionGVK = schema.GroupVersionKind{Group: "k8s.cni.cncf.io", Version: "v1", Kind: "NetworkAttachmentDefinition"}
	CephClusterGVK                 = schema.GroupVersionKind{Group: "ceph.rook.io", Version: "v1", Kind: "CephCluster"}
)

//go:embed ceph.yaml
var cephTemplate string

// Node is one of the CephCluster's spec.storage.nodes.
type Node struct {
	// Name is the Kubernetes node's.
	Name    string   `json:"name"`
	Devices []Device `json:"devices"`
}

// Device is a disk of a Node's.
type Device struct {
	Name string `json:"name"`
}

// Nodes are the machines whose disks Ceph is to use: those that have a
// node, aren't retired, and name storageDisks. They're sorted by node, so
// the same Machines always render the same list.
func Nodes(machines []v1alpha1.Machine) []Node {
	out := []Node{}
	for _, m := range machines {
		if m.Status.NodeName == "" || m.Spec.Retired || len(m.Spec.StorageDisks) == 0 {
			continue
		}
		n := Node{Name: m.Status.NodeName}
		for _, d := range m.Spec.StorageDisks {
			n.Devices = append(n.Devices, Device{Name: d})
		}
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b Node) int { return strings.Compare(a.Name, b.Name) })
	// Two Machines that claim the same node (one replaced the other, and
	// its status wasn't cleared) would give Rook the node twice.
	return slices.CompactFunc(out, func(a, b Node) bool { return a.Name == b.Name })
}

// macvlan is the CNI configuration of the storage network's definition.
type macvlan struct {
	CNIVersion string `json:"cniVersion"`
	Type       string `json:"type"`
	Master     string `json:"master"`
	Mode       string `json:"mode"`
	MTU        int32  `json:"mtu,omitempty"`
	IPAM       struct {
		Type  string `json:"type"`
		Range string `json:"range"`
	} `json:"ipam"`
}

// NetworkDefinition is the NetworkAttachmentDefinition that gives a pod in
// Rook's namespace a macvlan interface on the storage interface, with an
// address from the cluster side's podCIDR. Whereabouts hands the addresses
// out, so none is used twice across nodes.
func NetworkDefinition(sn *v1alpha1.StorageNetwork) (*unstructured.Unstructured, error) {
	if sn == nil {
		return nil, errors.New("no storageNetwork")
	}
	iface := sn.Interface
	if iface == "" {
		iface = "storage0"
	}
	if sn.Cluster.PodCIDR == "" {
		return nil, errors.New("storageNetwork.cluster.podCIDR is empty")
	}
	c := macvlan{CNIVersion: "0.3.1", Type: "macvlan", Master: iface, Mode: "bridge", MTU: sn.MTU}
	c.IPAM.Type, c.IPAM.Range = "whereabouts", sn.Cluster.PodCIDR
	config, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": NetworkName, "namespace": Namespace},
		"spec":     map[string]any{"config": string(config)},
	}}
	u.SetGroupVersionKind(NetworkAttachmentDefinitionGVK)
	return u, nil
}

// Ceph is the CephCluster, its block pool and filesystem, and their
// StorageClasses, with Ceph's replication on sn's cluster side and OSDs on
// nodes' devices. The CephCluster comes first.
func Ceph(sn *v1alpha1.StorageNetwork, nodes []Node) ([]*unstructured.Unstructured, error) {
	if sn == nil || sn.Cluster.PodCIDR == "" {
		return nil, errors.New("a CephCluster needs a storageNetwork with cluster.podCIDR")
	}
	if nodes == nil {
		nodes = []Node{}
	}
	list, err := json.Marshal(nodes)
	if err != nil {
		return nil, err
	}
	doc := strings.NewReplacer(
		"${CRUCIBLE_STORAGE_CIDR}", sn.Cluster.PodCIDR,
		"${CRUCIBLE_STORAGE_NODES}", string(list),
	).Replace(cephTemplate)
	if i := strings.Index(doc, "${CRUCIBLE_"); i >= 0 {
		return nil, fmt.Errorf("ceph template: unfilled placeholder at %q", doc[i:min(len(doc), i+40)])
	}
	dec := utilyaml.NewYAMLOrJSONDecoder(strings.NewReader(doc), 4096)
	var out []*unstructured.Unstructured
	for {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("ceph template: %w", err)
		}
		if len(u.Object) == 0 {
			continue
		}
		out = append(out, u)
	}
	return out, nil
}

// CephStorageNodes is the part of the CephCluster the operator keeps once
// it exists, to apply on its own: spec.storage.nodes, from nodes.
func CephStorageNodes(nodes []Node) (*unstructured.Unstructured, error) {
	if nodes == nil {
		nodes = []Node{}
	}
	// Through JSON, so the list is made of the plain maps and slices that
	// unstructured objects hold.
	raw, err := json.Marshal(nodes)
	if err != nil {
		return nil, err
	}
	var list []any
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"metadata": map[string]any{"name": CephClusterName, "namespace": Namespace},
		"spec":     map[string]any{"storage": map[string]any{"nodes": list}},
	}}
	u.SetGroupVersionKind(CephClusterGVK)
	return u, nil
}
