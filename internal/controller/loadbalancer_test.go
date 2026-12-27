package controller

import (
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

var _ = Describe("load balancer", Ordered, func() {
	const (
		name  = "lb"
		first = "10.20.1.0/24"
	)
	block := func(cidr string) map[string]any { return map[string]any{"cidr": cidr} }
	var (
		ns string
		r  *LoadBalancerReconciler
		// Finds kinds that appear after it starts, as the operator's does
		// once the seed installs Cilium.
		c client.Client
	)
	cluster := func() *v1alpha1.Cluster {
		got := &v1alpha1.Cluster{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, got)).To(Succeed())
		return got
	}
	reconcile := func(g Gomega) *metav1.Condition {
		_, err := r.Reconcile(ctx, ctrl.Request{Namespace: ns, Name: name})
		g.Expect(err).NotTo(HaveOccurred())
		return meta.FindStatusCondition(cluster().Status.Conditions, v1alpha1.ConditionLoadBalancerReady)
	}
	cilium := func(kind string) *unstructured.Unstructured {
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(schema.GroupVersionKind{Group: "cilium.io", Version: "v2", Kind: kind})
		Expect(c.Get(ctx, client.ObjectKey{Name: LoadBalancerName}, u)).To(Succeed())
		return u
	}

	BeforeAll(func() {
		var err error
		c, err = client.New(cfg, client.Options{Scheme: scheme.Scheme})
		Expect(err).NotTo(HaveOccurred())
		r = &LoadBalancerReconciler{Client: c}
		ns = newNamespace()
	})

	It("takes only network addresses", func() {
		cl := &v1alpha1.Cluster{Namespace: ns, Name: "bad-addresses"}
		cl.Spec.Role, cl.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{
			LoadBalancer: &v1alpha1.SelfManagedLoadBalancer{Addresses: []string{first, "10.20.2.1/24"}}}
		Expect(k8sClient.Create(ctx, cl)).To(MatchError(ContainSubstring("network addresses in CIDR notation")))
		cl.Spec.SelfManaged.LoadBalancer.Addresses = nil
		Expect(k8sClient.Create(ctx, cl)).NotTo(Succeed())
	})

	It("waits for Cilium, then gives every Service but the API server's an address it announces", func() {
		cl := &v1alpha1.Cluster{Namespace: ns, Name: name}
		cl.Spec.Role, cl.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		cl.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{
			LoadBalancer: &v1alpha1.SelfManagedLoadBalancer{Addresses: []string{"10.20.2.0/24", first}}}
		Expect(k8sClient.Create(ctx, cl)).To(Succeed())

		cond := reconcile(Default)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Status).To(Equal(metav1.ConditionFalse))
		Expect(cond.Reason).To(Equal(reasonWaitingForCilium))

		for _, k := range [][2]string{
			{"CiliumLoadBalancerIPPool", "ciliumloadbalancerippools"},
			{"CiliumBGPAdvertisement", "ciliumbgpadvertisements"},
		} {
			installCRDAt("cilium.io", "v2", k[0], k[1], apiextensionsv1.ClusterScoped)
		}
		Eventually(func(g Gomega) {
			cond := reconcile(g)
			g.Expect(cond.Status).To(Equal(metav1.ConditionTrue), cond.Message)
		}).WithTimeout(30 * time.Second).Should(Succeed())

		notAPI := []any{map[string]any{"key": labelAPIAddress, "operator": "NotIn", "values": []any{"true"}}}
		pool := cilium("CiliumLoadBalancerIPPool")
		blocks, _, _ := unstructured.NestedSlice(pool.Object, "spec", "blocks")
		Expect(blocks).To(Equal([]any{block(first), block("10.20.2.0/24")}))
		selector, _, _ := unstructured.NestedSlice(pool.Object, "spec", "serviceSelector", "matchExpressions")
		Expect(selector).To(Equal(notAPI))
		firstLast, _, _ := unstructured.NestedString(pool.Object, "spec", "allowFirstLastIPs")
		Expect(firstLast).To(Equal("No"), "a range's network address went to a Service")

		ad := cilium("CiliumBGPAdvertisement")
		// What the site's BGP peering in api-address.yaml selects.
		Expect(ad.GetLabels()).To(HaveKeyWithValue(LabelAnnounce, LoadBalancerName))
		ads, _, _ := unstructured.NestedSlice(ad.Object, "spec", "advertisements")
		Expect(ads).To(HaveLen(1))
		Expect(ads[0]).To(HaveKeyWithValue("advertisementType", "Service"))
		selector, _, _ = unstructured.NestedSlice(ads[0].(map[string]any), "selector", "matchExpressions")
		Expect(selector).To(Equal(notAPI))
	})

	It("follows the addresses as they change, and leaves them once loadBalancer is taken out", func() {
		cl := cluster()
		cl.Spec.SelfManaged.LoadBalancer.Addresses = []string{"10.20.3.0/24"}
		Expect(k8sClient.Update(ctx, cl)).To(Succeed())
		Expect(reconcile(Default).Status).To(Equal(metav1.ConditionTrue))
		blocks, _, _ := unstructured.NestedSlice(cilium("CiliumLoadBalancerIPPool").Object, "spec", "blocks")
		Expect(blocks).To(Equal([]any{block("10.20.3.0/24")}))

		cl = cluster()
		cl.Spec.SelfManaged.LoadBalancer = nil
		Expect(k8sClient.Update(ctx, cl)).To(Succeed())
		Expect(reconcile(Default)).To(BeNil())
		cilium("CiliumLoadBalancerIPPool")
	})
})
