package storage

import (
	"encoding/json"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"hyperspike.io/crucible/api/v1alpha1"
)

func network() *v1alpha1.StorageNetwork {
	return &v1alpha1.StorageNetwork{Interface: "storage0", MTU: 9000,
		Cluster: v1alpha1.StorageNetworkRange{PodCIDR: "192.168.200.0/24"}}
}

func machine(name string, retired bool, disks ...string) v1alpha1.Machine {
	return v1alpha1.Machine{
		Name: name,
		Spec: v1alpha1.MachineSpec{Retired: retired, StorageDisks: disks},
	}
}

func node(name, machine string) corev1.Node {
	return corev1.Node{Name: name, Annotations: map[string]string{v1alpha1.AnnotationMachine: machine}}
}

func TestNodes(t *testing.T) {
	got := Nodes([]v1alpha1.Machine{
		machine("c", false, "/dev/disk/by-id/c"),
		machine("a", false, "/dev/disk/by-id/a1", "/dev/disk/by-id/a2"),
		machine("b", false, "/dev/disk/by-id/b"), // no node yet
		machine("d", true, "/dev/disk/by-id/d"),  // retired
		machine("e", false),                      // no disks for Ceph
		machine("f", false, "/dev/disk/by-id/f"), // two nodes say they're on it
	}, []corev1.Node{
		node("n3", "c"), node("n1", "a"), node("n4", "d"), node("n5", "e"),
		node("n6", "f"), node("n7", "f"),
		{Name: "n8"}, // says nothing
	})
	want := []Node{
		{Name: "n1", Devices: []Device{{Name: "/dev/disk/by-id/a1"}, {Name: "/dev/disk/by-id/a2"}}},
		{Name: "n3", Devices: []Device{{Name: "/dev/disk/by-id/c"}}},
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	if string(g) != string(w) {
		t.Fatalf("Nodes = %s, want %s", g, w)
	}
	if got := Nodes(nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("Nodes(nil) = %#v, want an empty list", got)
	}
}

func TestNetworkDefinition(t *testing.T) {
	u, err := NetworkDefinition(network())
	if err != nil {
		t.Fatal(err)
	}
	if u.GetName() != NetworkName || u.GetNamespace() != Namespace || u.GetKind() != "NetworkAttachmentDefinition" {
		t.Fatalf("got %s %s/%s", u.GetKind(), u.GetNamespace(), u.GetName())
	}
	config, _, _ := unstructured.NestedString(u.Object, "spec", "config")
	want := `{"cniVersion":"0.3.1","type":"macvlan","master":"storage0","mode":"bridge","mtu":9000,"ipam":{"type":"whereabouts","range":"192.168.200.0/24"}}`
	if config != want {
		t.Fatalf("config = %s\nwant     %s", config, want)
	}

	// No MTU: the interface's own, so none in the config.
	sn := network()
	sn.MTU, sn.Interface = 0, ""
	u, err = NetworkDefinition(sn)
	if err != nil {
		t.Fatal(err)
	}
	config, _, _ = unstructured.NestedString(u.Object, "spec", "config")
	want = `{"cniVersion":"0.3.1","type":"macvlan","master":"storage0","mode":"bridge","ipam":{"type":"whereabouts","range":"192.168.200.0/24"}}`
	if config != want {
		t.Fatalf("config = %s\nwant     %s", config, want)
	}

	if _, err := NetworkDefinition(nil); err == nil {
		t.Fatal("no error for no storageNetwork")
	}
}

func TestCeph(t *testing.T) {
	nodes := []Node{{Name: "n1", Devices: []Device{{Name: "/dev/disk/by-id/a"}}}}
	objs, err := Ceph(network(), nodes)
	if err != nil {
		t.Fatal(err)
	}
	kinds := make([]string, 0, len(objs))
	for _, o := range objs {
		kinds = append(kinds, o.GetKind())
	}
	want := []string{"CephCluster", "CephBlockPool", "StorageClass", "CephFilesystem", "StorageClass"}
	if len(kinds) != len(want) {
		t.Fatalf("kinds = %v, want %v", kinds, want)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("kinds = %v, want %v", kinds, want)
		}
	}
	cc := objs[0]
	if cc.GetName() != CephClusterName || cc.GetNamespace() != Namespace {
		t.Fatalf("CephCluster is %s/%s", cc.GetNamespace(), cc.GetName())
	}
	sel, _, _ := unstructured.NestedString(cc.Object, "spec", "network", "selectors", "cluster")
	if sel != Namespace+"/"+NetworkName {
		t.Fatalf("cluster selector = %q", sel)
	}
	ranges, _, _ := unstructured.NestedStringSlice(cc.Object, "spec", "network", "addressRanges", "cluster")
	if len(ranges) != 1 || ranges[0] != "192.168.200.0/24" {
		t.Fatalf("addressRanges.cluster = %v", ranges)
	}
	got, _, _ := unstructured.NestedSlice(cc.Object, "spec", "storage", "nodes")
	part, err := CephStorageNodes(nodes)
	if err != nil {
		t.Fatal(err)
	}
	fromPart, _, _ := unstructured.NestedSlice(part.Object, "spec", "storage", "nodes")
	g, _ := json.Marshal(got)
	p, _ := json.Marshal(fromPart)
	if string(g) != `[{"devices":[{"name":"/dev/disk/by-id/a"}],"name":"n1"}]` || string(g) != string(p) {
		t.Fatalf("storage.nodes = %s, CephStorageNodes = %s", g, p)
	}

	// No nodes yet still renders: Rook waits for some.
	objs, err = Ceph(network(), nil)
	if err != nil {
		t.Fatal(err)
	}
	got, found, _ := unstructured.NestedSlice(objs[0].Object, "spec", "storage", "nodes")
	if !found || len(got) != 0 {
		t.Fatalf("storage.nodes with none = %v (found %v)", got, found)
	}

	if _, err := Ceph(nil, nodes); err == nil {
		t.Fatal("no error for no storageNetwork")
	}
}
