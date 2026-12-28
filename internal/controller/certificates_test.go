package controller

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

const day = 24 * time.Hour

// testCertificateFile is what the agents the tests play report.
const testCertificateFile = "pki/apiserver.crt"

func expiryNode(name string, controlPlane, ready bool, expires time.Time) corev1.Node {
	n := corev1.Node{Name: name}
	if controlPlane {
		n.Labels = map[string]string{controlPlaneLabel: ""}
	}
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}}
	if !expires.IsZero() {
		raw, _ := json.Marshal(v1alpha1.CertificatesExpiry{Time: expires.UTC().Format(time.RFC3339), File: testCertificateFile})
		n.Annotations = map[string]string{v1alpha1.AnnotationCertificatesExpire: string(raw)}
	}
	return n
}

func TestDueForRenewal(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	nodes := []corev1.Node{
		expiryNode("worker", false, true, now.Add(day)),
		expiryNode("cp-down", true, false, now.Add(2*day)),
		expiryNode("cp-late", true, true, now.Add(20*day)),
		expiryNode("cp-soon", true, true, now.Add(10*day)),
		expiryNode("cp-far", true, true, now.Add(300*day)),
		expiryNode("cp-silent", true, true, time.Time{}),
	}
	expiries := reported(nodes, nil)
	if len(expiries) != 5 {
		t.Fatalf("%d reports", len(expiries))
	}
	if e := earliest(expiries); e.node.Name != "worker" {
		t.Errorf("the earliest is %s: workers count", e.node.Name)
	}
	if e := dueForRenewal(expiries, 30*day, now); e != nil {
		t.Errorf("due: %s, but cp-down isn't Ready", e.node.Name)
	}
	nodes = slices.DeleteFunc(nodes, func(n corev1.Node) bool { return n.Name == "cp-down" })
	expiries = reported(nodes, nil)
	if e := dueForRenewal(expiries, 30*day, now); e == nil || e.node.Name != "cp-soon" {
		t.Errorf("due: %v, want cp-soon: the worker renews by itself", e)
	}
	if e := dueForRenewal(expiries, 5*day, now); e != nil {
		t.Errorf("due: %s, but none is within renewBefore", e.node.Name)
	}

	// A node that's renewed counts by its answer until it reports again.
	renewed := &v1alpha1.CertificateRenewal{Node: "cp-soon", Expires: &metav1.Time{Time: now.Add(365 * day)}}
	if e := dueForRenewal(reported(nodes, renewed), 30*day, now); e == nil || e.node.Name != "cp-late" {
		t.Errorf("due after a renewal: %v, want cp-late", e)
	}
}

func TestCertificatesValid(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *v1alpha1.CertificateExpiry {
		return &v1alpha1.CertificateExpiry{Node: "cp1", Time: metav1.NewTime(now.Add(d)), File: "admin.conf"}
	}
	for _, tc := range []struct {
		name    string
		expires *v1alpha1.CertificateExpiry
		reason  string
	}{
		{"nobody reported", nil, reasonNotReported},
		{"far off", at(300 * day), reasonCertificatesValid},
		{"due, but not yet late", at(20 * day), reasonCertificatesValid},
		{"within half", at(15 * day), reasonExpiresSoon},
		{"expired", at(-day), reasonExpiresSoon},
	} {
		c := certificatesValid(&v1alpha1.CertificatesStatus{Expires: tc.expires}, 30*day, now)
		if c.Reason != tc.reason || (c.Status == metav1.ConditionTrue) != (tc.reason == reasonCertificatesValid) {
			t.Errorf("%s: %s %s, want %s", tc.name, c.Status, c.Reason, tc.reason)
		}
	}
}

func TestRenewalNext(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	st := &v1alpha1.CertificatesStatus{Ordered: &v1alpha1.CertificateRenewalOrdered{}}
	if got := renewalNext(st, nil, 30*day, now); got != renewPoll {
		t.Errorf("with an order open: %v", got)
	}
	st = &v1alpha1.CertificatesStatus{LastFailure: "x", LastOrdered: &metav1.Time{Time: now.Add(-50 * time.Minute)}}
	if got := renewalNext(st, nil, 30*day, now); got != 10*time.Minute {
		t.Errorf("after a failure: %v", got)
	}
	n := expiryNode("cp1", true, true, now.Add(30*day+time.Minute))
	if got := renewalNext(&v1alpha1.CertificatesStatus{}, reported([]corev1.Node{n}, nil), 30*day, now); got != time.Minute {
		t.Errorf("before a node is due: %v", got)
	}
}

var _ = Describe("certificate renewal", func() {
	It("renews one control-plane node at a time, soonest first", func() {
		ns := newNamespace()
		clock := time.Now().Truncate(time.Second)
		nodes := map[string]*corev1.Node{}
		node := func(name string, controlPlane bool, ready corev1.ConditionStatus, expires time.Duration) {
			n := &corev1.Node{}
			n.Name = name
			if controlPlane {
				n.Labels = map[string]string{controlPlaneLabel: ""}
			}
			raw, _ := json.Marshal(v1alpha1.CertificatesExpiry{
				Time: clock.Add(expires).UTC().Format(time.RFC3339), File: testCertificateFile,
			})
			n.Annotations = map[string]string{v1alpha1.AnnotationCertificatesExpire: string(raw)}
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
			n.Status.Conditions = []corev1.NodeCondition{{
				Type: corev1.NodeReady, Status: ready, LastTransitionTime: metav1.NewTime(clock),
			}}
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
			nodes[name] = n
		}
		node("renew-cp1", true, corev1.ConditionTrue, 20*day)
		node("renew-cp2", true, corev1.ConditionTrue, 10*day)
		node("renew-cp3", true, corev1.ConditionFalse, 5*day)
		node("renew-worker", false, corev1.ConditionTrue, 2*day)

		c := &v1alpha1.Cluster{Namespace: ns, Name: "hub"}
		c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
		Expect(c.Spec.SelfManaged.Certificates.RenewBeforeOrDefault()).To(Equal(30 * day))

		agents := &handed{}
		r := &CertificatesReconciler{
			Client: k8sClient, Reader: k8sClient, Now: func() time.Time { return clock }, Orders: agents,
		}
		look := func() {
			_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(c)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
			for _, n := range nodes {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(n), n)).To(Succeed())
			}
		}
		ordered := func() (string, v1alpha1.CertificateRenewalOrder) {
			var found []string
			var order v1alpha1.CertificateRenewalOrder
			for name, n := range nodes {
				if raw, ok := n.Annotations[v1alpha1.AnnotationRenewCertificates]; ok {
					found = append(found, name)
					Expect(json.Unmarshal([]byte(raw), &order)).To(Succeed())
				}
			}
			Expect(len(found)).To(BeNumerically("<=", 1), "one order at a time")
			if len(found) == 0 {
				return "", order
			}
			return found[0], order
		}
		answer := func(name string, report v1alpha1.CertificateRenewalReport) {
			n := nodes[name]
			raw, _ := json.Marshal(report)
			n.Annotations[v1alpha1.AnnotationRenewedCertificates] = string(raw)
			Expect(k8sClient.Update(ctx, n)).To(Succeed())
		}
		condition := func() *metav1.Condition {
			return meta.FindStatusCondition(c.Status.Conditions, v1alpha1.ConditionCertificatesValid)
		}

		look()
		name, _ := ordered()
		Expect(name).To(BeEmpty(), "cp3 isn't Ready, so renewing another could take etcd's quorum")
		Expect(c.Status.Certificates.Expires.Node).To(Equal("renew-worker"))
		Expect(condition().Reason).To(Equal(reasonExpiresSoon))

		// cp3 is back, and is due first; the worker renews by itself.
		cp3 := nodes["renew-cp3"]
		cp3.Status.Conditions[0].Status = corev1.ConditionTrue
		Expect(k8sClient.Status().Update(ctx, cp3)).To(Succeed())
		look()
		name, order := ordered()
		Expect(name).To(Equal("renew-cp3"))
		Expect(order.ID).To(Equal(c.Status.Certificates.Ordered.ID))
		Expect(agents.orders()).To(Equal([]string{
			"renew-cp3 renew-certificates " + nodes["renew-cp3"].Annotations[v1alpha1.AnnotationRenewCertificates],
		}))
		Expect(order.Before).To(Equal(clock.Add(renewLasts).Unix()))
		Expect(c.Status.Certificates.Expires.Node).To(Equal("renew-worker"))
		Expect(condition().Reason).To(Equal(reasonExpiresSoon))
		Expect(condition().Message).To(ContainSubstring("renew-worker"))

		look()
		name, _ = ordered()
		Expect(name).To(Equal("renew-cp3"), "nothing else is ordered while it's open")

		// Each renews in turn, the one that runs out first first.
		for _, next := range []string{"renew-cp2", "renew-cp1"} {
			done := name
			clock = clock.Add(time.Minute)
			renewed := clock.Add(365 * day).UTC().Format(time.RFC3339)
			// As the agent does: the answer, and its report, at once.
			raw, _ := json.Marshal(v1alpha1.CertificatesExpiry{Time: renewed, File: testCertificateFile})
			nodes[done].Annotations[v1alpha1.AnnotationCertificatesExpire] = string(raw)
			answer(done, v1alpha1.CertificateRenewalReport{ID: order.ID, Expires: renewed})
			look()
			Expect(c.Status.Certificates.LastRenewed.Node).To(Equal(done))
			Expect(c.Status.Certificates.LastFailure).To(BeEmpty())
			name, order = ordered()
			Expect(name).To(Equal(next))
		}

		// It fails, and isn't ordered again for an hour.
		clock = clock.Add(time.Minute)
		answer("renew-cp1", v1alpha1.CertificateRenewalReport{ID: order.ID, Error: "etcd has no quorum without it"})
		look()
		Expect(c.Status.Certificates.LastFailure).To(ContainSubstring("etcd has no quorum"))
		name, _ = ordered()
		Expect(name).To(BeEmpty(), "the order is taken off")
		clock = clock.Add(30 * time.Minute)
		look()
		name, _ = ordered()
		Expect(name).To(BeEmpty(), "not before an hour")
		clock = clock.Add(31 * time.Minute)
		look()
		name, order = ordered()
		Expect(name).To(Equal("renew-cp1"))

		// It runs out.
		clock = clock.Add(renewLasts)
		look()
		Expect(c.Status.Certificates.LastFailure).To(ContainSubstring("didn't renew"))
		name, _ = ordered()
		Expect(name).To(BeEmpty())
		clock = clock.Add(renewRetry)
		look()
		name, _ = ordered()
		Expect(name).To(Equal("renew-cp1"), "again, an hour later")
	})

	It("says when nobody has reported, and when all is well", func() {
		ns := newNamespace()
		c := &v1alpha1.Cluster{Namespace: ns, Name: "quiet"}
		c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{
			Certificates: &v1alpha1.SelfManagedCertificates{RenewBefore: &metav1.Duration{Duration: 10 * day}},
		}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
		r := &CertificatesReconciler{Client: k8sClient, Reader: k8sClient}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(c)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
		Expect(c.Status.Certificates.Ordered).To(BeNil())
		// Other tests' nodes may be about, so either reason may hold; none is
		// within 5 days.
		cond := meta.FindStatusCondition(c.Status.Conditions, v1alpha1.ConditionCertificatesValid)
		Expect(cond).NotTo(BeNil())
		Expect(cond.Reason).To(BeElementOf(reasonNotReported, reasonCertificatesValid))
	})
})
