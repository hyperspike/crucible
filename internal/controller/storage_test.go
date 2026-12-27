package controller

import (
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/storage"
)

// storageTestCluster is the Cluster the storage specs reconcile.
const storageTestCluster = "site"

// installCRD serves a kind with any schema, standing in for Multus's or
// Rook's own CRD, and waits until the API server serves it.
func installCRD(group, kind, plural string) {
	installCRDAt(group, "v1", kind, plural, apiextensionsv1.NamespaceScoped)
}

// installCRDAt is installCRD for a version and a scope.
func installCRDAt(group, version, kind, plural string, scope apiextensionsv1.ResourceScope) {
	s := runtime.NewScheme()
	Expect(apiextensionsv1.AddToScheme(s)).To(Succeed())
	c, err := client.New(cfg, client.Options{Scheme: s})
	Expect(err).NotTo(HaveOccurred())
	preserve := true
	crd := &apiextensionsv1.CustomResourceDefinition{
		Name: plural + "." + group,
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: group, Scope: scope,
			Names: apiextensionsv1.CustomResourceDefinitionNames{Kind: kind, Plural: plural, ListKind: kind + "List"},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{
				Name: version, Served: true, Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
					Type: "object", XPreserveUnknownFields: &preserve,
				}},
			}},
		},
	}
	Expect(c.Create(ctx, crd)).To(Succeed())
	Eventually(func(g Gomega) {
		got := &apiextensionsv1.CustomResourceDefinition{}
		g.Expect(c.Get(ctx, client.ObjectKeyFromObject(crd), got)).To(Succeed())
		established := false
		for _, cond := range got.Status.Conditions {
			if cond.Type == apiextensionsv1.Established && cond.Status == apiextensionsv1.ConditionTrue {
				established = true
			}
		}
		g.Expect(established).To(BeTrue())
	}).Should(Succeed())
}

var _ = Describe("storage", Ordered, func() {
	var (
		ns string
		r  *StorageReconciler
		// The nodes the specs made, which outlive each spec but not these.
		nodes []*corev1.Node
		// The reconciler's client finds kinds that appear after it starts,
		// as the operator's does once the seed installs Rook.
		c client.Client
	)
	cluster := func() *v1alpha1.Cluster {
		got := &v1alpha1.Cluster{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: storageTestCluster}, got)).To(Succeed())
		return got
	}
	reconcile := func() *metav1.Condition {
		GinkgoHelper()
		_, err := r.Reconcile(ctx, ctrl.Request{Namespace: ns, Name: storageTestCluster})
		Expect(err).NotTo(HaveOccurred())
		return meta.FindStatusCondition(cluster().Status.Conditions, v1alpha1.ConditionStorageReady)
	}
	machine := func(id, node string, disks ...string) {
		GinkgoHelper()
		m := &v1alpha1.Machine{Namespace: ns, Name: strings.Repeat(id, 64)}
		m.Spec.Accepted, m.Spec.StorageDisks = true, disks
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		if node == "" {
			return
		}
		// The node says which machine it's on, as its agent does.
		n := &corev1.Node{Name: node, Annotations: map[string]string{v1alpha1.AnnotationMachine: m.Name}}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		nodes = append(nodes, n)
	}
	cephCluster := func() *unstructured.Unstructured {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(storage.CephClusterGVK)
		Expect(c.Get(ctx, client.ObjectKey{Namespace: storage.Namespace, Name: storage.CephClusterName}, u)).To(Succeed())
		return u
	}
	nodeNames := func(u *unstructured.Unstructured) []string {
		nodes, _, _ := unstructured.NestedSlice(u.Object, "spec", "storage", "nodes")
		var out []string
		for _, n := range nodes {
			name := n.(map[string]any)["name"].(string)
			if strings.HasPrefix(name, "storage-") {
				out = append(out, name)
			}
		}
		return out
	}

	BeforeAll(func() {
		var err error
		c, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		r = &StorageReconciler{Client: c, Reader: c}
		ns = newNamespace()
	})

	AfterAll(func() {
		for _, n := range nodes {
			Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed())
		}
	})

	It("needs a storageNetwork for rook", func() {
		cl := &v1alpha1.Cluster{Namespace: ns, Name: "no-network"}
		cl.Spec.Role, cl.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{Rook: &v1alpha1.Rook{}}
		Expect(k8sClient.Create(ctx, cl)).To(MatchError(ContainSubstring("rook needs a storageNetwork")))
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{StorageNetwork: &v1alpha1.StorageNetwork{
			Cluster: v1alpha1.StorageNetworkRange{PodCIDR: "192.168.200.1/24"},
		}}
		Expect(k8sClient.Create(ctx, cl)).To(MatchError(ContainSubstring("network address")))
	})

	It("waits for Multus, then applies the storage network's definition", func() {
		cl := &v1alpha1.Cluster{Namespace: ns, Name: storageTestCluster}
		cl.Spec.Role, cl.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{StorageNetwork: &v1alpha1.StorageNetwork{
			MTU: 9000, Cluster: v1alpha1.StorageNetworkRange{PodCIDR: "192.168.200.0/24"},
		}}
		Expect(k8sClient.Create(ctx, cl)).To(Succeed())
		Expect(cluster().Spec.SelfManaged.StorageNetwork.Interface).To(Equal("storage0"), "the default")

		cond := reconcile()
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(reasonWaitingForMultus))

		installCRD("k8s.cni.cncf.io", "NetworkAttachmentDefinition", "network-attachment-definitions")
		Eventually(func(g Gomega) {
			_, err := r.Reconcile(ctx, ctrl.Request{Namespace: ns, Name: storageTestCluster})
			g.Expect(err).NotTo(HaveOccurred())
			cond := meta.FindStatusCondition(cluster().Status.Conditions, v1alpha1.ConditionStorageReady)
			g.Expect(cond.Status).To(Equal(metav1.ConditionTrue), cond.Message)
		}).WithTimeout(30 * time.Second).Should(Succeed())

		rook := &corev1.Namespace{}
		Expect(c.Get(ctx, client.ObjectKey{Name: storage.Namespace}, rook)).To(Succeed())
		Expect(rook.Labels).To(HaveKeyWithValue("pod-security.kubernetes.io/enforce", "privileged"))

		nad := &unstructured.Unstructured{}
		nad.SetGroupVersionKind(storage.NetworkAttachmentDefinitionGVK)
		Expect(c.Get(ctx, client.ObjectKey{Namespace: storage.Namespace, Name: storage.NetworkName}, nad)).To(Succeed())
		config, _, _ := unstructured.NestedString(nad.Object, "spec", "config")
		Expect(config).To(ContainSubstring(`"master":"storage0"`))
		Expect(config).To(ContainSubstring(`"mtu":9000`))
		Expect(config).To(ContainSubstring(`"range":"192.168.200.0/24"`))
	})

	It("waits for Rook, then creates a CephCluster on the Machines' disks", func() {
		cl := cluster()
		cl.Spec.SelfManaged.Rook = &v1alpha1.Rook{}
		Expect(k8sClient.Update(ctx, cl)).To(Succeed())
		Expect(reconcile().Reason).To(Equal(reasonWaitingForRook))

		machine("a", "storage-n1", "/dev/disk/by-id/nvme-a")
		machine("b", "storage-n2") // no disks for Ceph
		machine("c", "", "/dev/disk/by-id/nvme-c")
		for _, k := range [][2]string{
			{"CephCluster", "cephclusters"}, {"CephBlockPool", "cephblockpools"}, {"CephFilesystem", "cephfilesystems"},
		} {
			installCRD("ceph.rook.io", k[0], k[1])
		}
		Eventually(func(g Gomega) {
			_, err := r.Reconcile(ctx, ctrl.Request{Namespace: ns, Name: storageTestCluster})
			g.Expect(err).NotTo(HaveOccurred())
			cond := meta.FindStatusCondition(cluster().Status.Conditions, v1alpha1.ConditionStorageReady)
			g.Expect(cond.Status).To(Equal(metav1.ConditionTrue), cond.Message)
		}).WithTimeout(30 * time.Second).Should(Succeed())

		Expect(nodeNames(cephCluster())).To(Equal([]string{"storage-n1"}))
		sc := &unstructured.Unstructured{}
		sc.SetAPIVersion("storage.k8s.io/v1")
		sc.SetKind("StorageClass")
		Expect(c.Get(ctx, client.ObjectKey{Name: "ceph-block"}, sc)).To(Succeed())
		Expect(c.Get(ctx, client.ObjectKey{Name: "ceph-filesystem"}, sc)).To(Succeed())
	})

	It("keeps only the CephCluster's nodes once git has it", func() {
		// Git changes the CephCluster, and removes the block pool.
		u := cephCluster()
		Expect(unstructured.SetNestedField(u.Object, int64(5), "spec", "mon", "count")).To(Succeed())
		Expect(c.Update(ctx, u)).To(Succeed())
		pool := &unstructured.Unstructured{}
		pool.SetAPIVersion("ceph.rook.io/v1")
		pool.SetKind("CephBlockPool")
		pool.SetNamespace(storage.Namespace)
		pool.SetName("block")
		Expect(c.Delete(ctx, pool)).To(Succeed())

		machine("d", "storage-n3", "/dev/disk/by-id/nvme-d")
		Expect(reconcile().Status).To(Equal(metav1.ConditionTrue))

		u = cephCluster()
		Expect(nodeNames(u)).To(Equal([]string{"storage-n1", "storage-n3"}))
		count, _, _ := unstructured.NestedInt64(u.Object, "spec", "mon", "count")
		Expect(count).To(Equal(int64(5)), "git's change stays")
		Expect(c.Get(ctx, client.ObjectKeyFromObject(pool), pool)).NotTo(Succeed(), "the pool git removed stays removed")
	})

	It("leaves storage alone once storageNetwork is taken out", func() {
		cl := cluster()
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{}
		Expect(k8sClient.Update(ctx, cl)).To(Succeed())
		Expect(reconcile()).To(BeNil())
		Expect(nodeNames(cephCluster())).To(HaveLen(2))
	})
})

var _ = Describe("the BareMetal provider", func() {
	It("reports on the cluster the operator runs in", func() {
		ns := newNamespace()
		pc := &v1alpha1.ProviderConfig{Name: "baremetal-" + ns}
		pc.Spec.Provider, pc.Spec.Region = v1alpha1.ProviderBareMetal, "site-a"
		Expect(k8sClient.Create(ctx, pc)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, pc))).To(Succeed()) })

		n := &corev1.Node{Name: "baremetal-cp-" + ns, Labels: map[string]string{controlPlaneLabel: ""}}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
		n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())

		cl := &v1alpha1.Cluster{Namespace: ns, Name: "metal"}
		cl.Spec.Role, cl.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		cl.Spec.ProviderConfigRef.Name = pc.Name
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{}
		Expect(k8sClient.Create(ctx, cl)).To(Succeed())

		kubeSystem := &corev1.Namespace{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem)).To(Succeed())
		Eventually(func(g Gomega) {
			got := &v1alpha1.Cluster{}
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cl), got)).To(Succeed())
			g.Expect(meta.IsStatusConditionTrue(got.Status.Conditions, v1alpha1.ConditionReady)).To(BeTrue(),
				"%v", got.Status.Conditions)
			g.Expect(got.Status.ExternalID).To(Equal(string(kubeSystem.UID)))
		}).WithTimeout(30 * time.Second).Should(Succeed())
	})
})
