package baremetal

import (
	"context"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// siteID is the UID of the test cluster's kube-system, its external ID.
const siteID = "site-a"

// poolName is the NodePool the tests observe.
const poolName = "system"

const clusterInfo = `apiVersion: v1
kind: Config
clusters:
- cluster:
    certificate-authority-data: ""
    server: https://192.168.100.10:6443
  name: ""
contexts: []
users: []
`

const clusterConfiguration = `apiVersion: kubeadm.k8s.io/v1beta4
kind: ClusterConfiguration
kubernetesVersion: v1.35.2
networking:
  serviceSubnet: 10.96.0.0/12,fd00:10:96::/112
`

func node(name string, ready bool, labels map[string]string) *corev1.Node {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	return &corev1.Node{
		Name: name, Labels: labels,
		Status: corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}}},
	}
}

func kube(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	all := make([]client.Object, 0, 3+len(objs))
	all = append(all,
		&corev1.Namespace{Name: "kube-system", UID: siteID},
		&corev1.ConfigMap{Namespace: "kube-public", Name: "cluster-info",
			Data: map[string]string{"kubeconfig": clusterInfo}},
		&corev1.ConfigMap{Namespace: "kube-system", Name: "kubeadm-config",
			Data: map[string]string{"ClusterConfiguration": clusterConfiguration}},
	)
	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(append(all, objs...)...).Build()
}

var cp = map[string]string{LabelControlPlane: ""}

func TestFactoryNeedsTheCluster(t *testing.T) {
	cfg := &v1alpha1.ProviderConfig{Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderBareMetal, Region: siteID}}
	if _, err := provider.New(context.Background(), cfg, provider.Credentials{}); err == nil {
		t.Fatal("built without a client for the cluster")
	}
	if _, err := provider.New(context.Background(), cfg, provider.Credentials{Kube: kube(t)}); err != nil {
		t.Fatal(err)
	}
}

func TestCluster(t *testing.T) {
	ctx := context.Background()
	p := New(kube(t, node("cp1", true, cp), node("cp2", false, cp), node("w1", true, nil)))
	cl := &v1alpha1.Cluster{Name: "site"}

	obs, err := provider.Ensure(ctx, p.Clusters(), cl)
	if err != nil {
		t.Fatal(err)
	}
	if !obs.Exists || !obs.UpToDate || !obs.Ready {
		t.Fatalf("observation = %+v", obs)
	}
	if obs.Message != "1 of 2 control-plane nodes are Ready" {
		t.Fatalf("message = %q", obs.Message)
	}
	if cl.Status.ExternalID != siteID {
		t.Fatalf("externalID = %q", cl.Status.ExternalID)
	}
	if cl.Status.Endpoint != "https://192.168.100.10:6443" || cl.Status.Version != "1.35.2" || cl.Status.ServiceCIDR != "10.96.0.0/12" {
		t.Fatalf("status = %+v", cl.Status)
	}

	// Another cluster's object, copied here, isn't this one's to reconcile.
	other := &v1alpha1.Cluster{Name: "site"}
	other.Status.ExternalID = "site-b"
	if _, err := p.Clusters().Observe(ctx, other); err == nil || !strings.Contains(err.Error(), "only the cluster it runs in") {
		t.Fatalf("observed another cluster: %v", err)
	}

	if err := p.Clusters().Delete(ctx, cl); err == nil {
		t.Fatal("Delete said it deleted bare metal")
	}
}

func TestClusterNotReady(t *testing.T) {
	obs, err := New(kube(t, node("cp1", false, cp))).Clusters().Observe(context.Background(), &v1alpha1.Cluster{})
	if err != nil {
		t.Fatal(err)
	}
	if obs.Ready || obs.Message != "0 of 1 control-plane nodes are Ready" {
		t.Fatalf("observation = %+v", obs)
	}
}

func TestNodePool(t *testing.T) {
	ctx := context.Background()
	pool := map[string]string{v1alpha1.LabelNodePool: poolName}
	k := kube(t,
		node("n1", true, pool),
		node("n2", false, map[string]string{v1alpha1.LabelNodePool: poolName, "tier": "old"}),
		node("n3", true, map[string]string{v1alpha1.LabelNodePool: "other"}),
	)
	p := New(k)
	np := &v1alpha1.NodePool{
		Name: poolName,
		Spec: v1alpha1.NodePoolSpec{MinSize: 2, MaxSize: 3, Labels: map[string]string{"tier": poolName}},
	}

	obs, err := provider.Ensure(ctx, p.NodePools(), np)
	if err != nil {
		t.Fatal(err)
	}
	// The labels were missing, so Ensure updated the pool.
	if obs.Ready || obs.Message != "updating" || np.Status.Nodes != 2 {
		t.Fatalf("observation = %+v, nodes = %d", obs, np.Status.Nodes)
	}
	for _, name := range []string{"n1", "n2"} {
		n := &corev1.Node{}
		if err := k.Get(ctx, types.NamespacedName{Name: name}, n); err != nil {
			t.Fatal(err)
		}
		if n.Labels["tier"] != poolName {
			t.Fatalf("node %s labels = %v", name, n.Labels)
		}
	}
	n3 := &corev1.Node{}
	if err := k.Get(ctx, types.NamespacedName{Name: "n3"}, n3); err != nil {
		t.Fatal(err)
	}
	if _, ok := n3.Labels["tier"]; ok {
		t.Fatal("labelled a node of another pool")
	}

	obs, err = p.NodePools().Observe(ctx, np)
	if err != nil {
		t.Fatal(err)
	}
	if !obs.UpToDate || obs.Ready || !strings.Contains(obs.Message, "1 of the nodes") {
		t.Fatalf("observation = %+v", obs)
	}

	np.Spec.MinSize = 1
	if obs, _ = p.NodePools().Observe(ctx, np); !obs.Ready {
		t.Fatalf("observation = %+v", obs)
	}
}

func TestUnsupported(t *testing.T) {
	p := New(kube(t))
	if _, err := p.Networks().Observe(context.Background(), &v1alpha1.Network{}); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("Network: %v", err)
	}
	if _, err := p.Identities().Observe(context.Background(), &v1alpha1.Identity{}); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("Identity: %v", err)
	}
	if _, err := p.Kubeconfig(context.Background(), &v1alpha1.Cluster{}); !errors.Is(err, provider.ErrUnsupported) {
		t.Fatalf("Kubeconfig: %v", err)
	}
}
