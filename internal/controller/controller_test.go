package controller

import (
	"context"
	"os"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider/fake"
	"hyperspike.io/crucible/pkg/seed"
)

const (
	timeout  = 10 * time.Second
	workload = "workload"
)

func ready(obj v1alpha1.Managed) func(Gomega) {
	return func(g Gomega) {
		g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(obj), obj)).To(Succeed())
		g.Expect(meta.IsStatusConditionTrue(obj.ManagedStatus().Conditions, v1alpha1.ConditionReady)).
			To(BeTrue(), "conditions: %+v", obj.ManagedStatus().Conditions)
	}
}

func newNamespace() string {
	ns := &corev1.Namespace{GenerateName: "crucible-test-"}
	Expect(k8sClient.Create(ctx, ns)).To(Succeed())
	return ns.Name
}

func fakeProviderConfig(name string) *v1alpha1.ProviderConfig {
	return &v1alpha1.ProviderConfig{
		Name: name,
		Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderFake, Region: "local"},
	}
}

// clusterObjects is a Network, Cluster and NodePool called name.
func clusterObjects(ns, name, pc string) (*v1alpha1.Network, *v1alpha1.Cluster, *v1alpha1.NodePool) {
	ms := v1alpha1.ManagedSpec{ProviderConfigRef: v1alpha1.LocalReference{Name: pc}}
	return &v1alpha1.Network{
		Namespace: ns, Name: name,
		Spec: v1alpha1.NetworkSpec{ManagedSpec: ms},
	}, &v1alpha1.Cluster{
		Namespace: ns, Name: name,
		Spec: v1alpha1.ClusterSpec{
			ManagedSpec: ms, Role: v1alpha1.RoleHub, Version: "1.37",
			NetworkRef: v1alpha1.LocalReference{Name: name},
		},
	}, &v1alpha1.NodePool{
		Namespace: ns, Name: name + "-system",
		Spec: v1alpha1.NodePoolSpec{
			ManagedSpec: ms, ClusterRef: v1alpha1.LocalReference{Name: name},
			InstanceType: "small", MinSize: 1, MaxSize: 2,
		},
	}
}

var _ = Describe("managed resources", func() {
	It("creates a cluster in dependency order and reports it Ready", func() {
		ns := newNamespace()
		pc := fakeProviderConfig("fake-" + ns)
		Expect(k8sClient.Create(ctx, pc)).To(Succeed())
		net, cl, np := clusterObjects(ns, "hub", pc.Name)

		// Created backwards: each waits for what it depends on.
		Expect(k8sClient.Create(ctx, np)).To(Succeed())
		Expect(k8sClient.Create(ctx, cl)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cl), cl)).To(Succeed())
			c := meta.FindStatusCondition(cl.Status.Conditions, v1alpha1.ConditionReady)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Reason).To(Equal(ReasonWaiting))
			g.Expect(c.Message).To(ContainSubstring("Network hub does not exist"))
		}, timeout).Should(Succeed())
		Expect(k8sClient.Create(ctx, net)).To(Succeed())

		Eventually(ready(net), timeout).Should(Succeed())
		Eventually(ready(cl), timeout).Should(Succeed())
		Eventually(ready(np), timeout).Should(Succeed())
		Expect(cl.Status.Endpoint).To(HavePrefix("https://"))
		Expect(cl.Status.ExternalID).NotTo(BeEmpty())
		Expect(cl.Finalizers).To(ContainElement(v1alpha1.Finalizer))
		Expect(fake.Default.Get(cl)).NotTo(BeNil())
	})

	It("adopts what a seed already created instead of creating it again", func() {
		ns := newNamespace()
		pc := fakeProviderConfig("fake-" + ns)
		Expect(k8sClient.Create(ctx, pc)).To(Succeed())
		net, cl, np := clusterObjects(ns, "adopted", pc.Name)

		bundle := &seed.Bundle{
			ProviderConfigs: []*v1alpha1.ProviderConfig{pc.DeepCopy()},
			Networks:        []*v1alpha1.Network{net.DeepCopy()},
			Clusters:        []*v1alpha1.Cluster{cl.DeepCopy()},
			NodePools:       []*v1alpha1.NodePool{np.DeepCopy()},
		}
		_, err := seed.Run(context.Background(), bundle, "adopted", seed.Options{PollInterval: time.Millisecond, Timeout: timeout})
		Expect(err).NotTo(HaveOccurred())
		before := fake.Default.Get(cl)
		Expect(before).NotTo(BeNil())
		count := fake.Default.Len()

		for _, o := range []client.Object{net, cl, np} {
			Expect(k8sClient.Create(ctx, o)).To(Succeed())
		}
		Eventually(ready(np), timeout).Should(Succeed())
		Eventually(ready(cl), timeout).Should(Succeed())
		Expect(cl.Status.ExternalID).To(Equal(before.ID))
		Expect(fake.Default.Len()).To(Equal(count))
	})

	It("deletes the cloud resource only when deletionPolicy is Delete", func() {
		ns := newNamespace()
		pc := fakeProviderConfig("fake-" + ns)
		Expect(k8sClient.Create(ctx, pc)).To(Succeed())
		orphan, _, _ := clusterObjects(ns, "orphan", pc.Name)
		doomed, _, _ := clusterObjects(ns, "doomed", pc.Name)
		doomed.Spec.DeletionPolicy = v1alpha1.DeletionDelete
		for _, n := range []*v1alpha1.Network{orphan, doomed} {
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			Eventually(ready(n), timeout).Should(Succeed())
		}
		for _, n := range []*v1alpha1.Network{orphan, doomed} {
			Expect(k8sClient.Delete(ctx, n)).To(Succeed())
			Eventually(func() bool {
				return apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(n), &v1alpha1.Network{}))
			}, timeout).Should(BeTrue())
		}
		Expect(fake.Default.Get(orphan)).NotTo(BeNil())
		Expect(fake.Default.Get(doomed)).To(BeNil())
	})

	It("reports a missing ProviderConfig without creating anything", func() {
		ns := newNamespace()
		net, _, _ := clusterObjects(ns, "lost", "no-such-config")
		Expect(k8sClient.Create(ctx, net)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(net), net)).To(Succeed())
			c := meta.FindStatusCondition(net.Status.Conditions, v1alpha1.ConditionSynced)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Reason).To(Equal(ReasonProviderError))
		}, timeout).Should(Succeed())
		Expect(fake.Default.Get(net)).To(BeNil())
	})
})

var _ = Describe("Seed", func() {
	seedFor := func(ns, manifests string, mutate ...func(*v1alpha1.Seed)) *v1alpha1.Seed {
		pc := fakeProviderConfig("seed-" + ns)
		Expect(k8sClient.Create(ctx, pc)).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.ConfigMap{
			Namespace: ns, Name: "workload-manifests",
			Data: map[string]string{"cluster.yaml": manifests},
		})).To(Succeed())
		s := &v1alpha1.Seed{
			Namespace: ns, Name: "workload",
			Spec: v1alpha1.SeedSpec{
				ProviderConfigRef: v1alpha1.LocalReference{Name: pc.Name},
				Method:            v1alpha1.SeedFunction,
				Function:          "local",
				PublicKey:         seedKey.PublicKey(),
				Manifests:         v1alpha1.LocalReference{Name: "workload-manifests"},
				Cluster:           workload,
			},
		}
		for _, m := range mutate {
			m(s)
		}
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		return s
	}

	workloadManifests := func(ns string) string {
		b, err := os.ReadFile("../../examples/fake/hub.yaml")
		Expect(err).NotTo(HaveOccurred())
		// The fake example is a hub; make it a workload cluster with its
		// own names, so it doesn't collide with other specs in the cloud.
		return replaceAll(string(b),
			"name: hub", "name: workload",
			"role: Hub", "role: Workload\n  hub:\n    principal: agent.hub.invalid:8443",
			"name: system", "name: "+ns+"-system",
			"name: fake\n", "name: fake-"+ns+"\n",
		)
	}

	It("bootstraps a workload cluster and completes", func() {
		ns := newNamespace()
		s := seedFor(ns, workloadManifests(ns))
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			g.Expect(s.Status.Phase).To(Equal(v1alpha1.SeedComplete), "conditions: %+v", s.Status.Conditions)
		}, timeout).Should(Succeed())
		Expect(s.Status.LaunchID).To(Equal(string(s.UID)))
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, v1alpha1.ConditionReady)).To(BeTrue())
		Expect(fake.Default.Get(&v1alpha1.Cluster{Namespace: seed.DefaultNamespace, Name: workload})).NotTo(BeNil())
		// The hub made the namespace its principal keeps the agent's
		// Applications in.
		Expect(k8sClient.Get(ctx, client.ObjectKey{Name: workload}, &corev1.Namespace{})).To(Succeed())
	})

	It("renews the agent's certificate on request, and stays Ready when that fails", func() {
		ns := newNamespace()
		s := seedFor(ns, workloadManifests(ns))
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			g.Expect(s.Status.Phase).To(Equal(v1alpha1.SeedComplete), "conditions: %+v", s.Status.Conditions)
		}, timeout).Should(Succeed())
		cert := s.Status.AgentCertificate
		Expect(cert).NotTo(BeNil())
		Expect(cert.NotAfter).NotTo(BeNil())
		Expect(cert.NotAfter.Time).To(BeTemporally("~", time.Now().Add(365*24*time.Hour), time.Hour))
		Expect(cert.PendingNotAfter).To(BeNil())
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, v1alpha1.ConditionAgentCertificateReady)).To(BeTrue())

		// This suite's seeds have no installer, so the renewal fails: the
		// workload stays Ready, and the failure shows on its own condition.
		patch := client.MergeFrom(s.DeepCopy())
		s.Annotations = map[string]string{v1alpha1.AnnotationRenewAgent: "now"}
		Expect(k8sClient.Patch(ctx, s, patch)).To(Succeed())
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			g.Expect(s.Status.AgentCertificate.Renewals).To(BeEquivalentTo(1))
			g.Expect(s.Status.Phase).To(Equal(v1alpha1.SeedComplete))
			c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionAgentCertificateReady)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Status).To(Equal(metav1.ConditionFalse))
			g.Expect(c.Message).To(ContainSubstring("can't renew"))
		}, timeout).Should(Succeed())
		Expect(meta.IsStatusConditionTrue(s.Status.Conditions, v1alpha1.ConditionReady)).To(BeTrue())
		Expect(s.Status.AgentCertificate.RenewRequest).To(Equal("now"))
		Expect(s.Status.AgentCertificate.NotAfter.Time).To(Equal(cert.NotAfter.Time))
		Expect(s.Status.AgentCertificate.PendingNotAfter).To(BeNil())
		// The same request isn't retried at once.
		Consistently(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			g.Expect(s.Status.AgentCertificate.Renewals).To(BeEquivalentTo(1))
		}, 500*time.Millisecond).Should(Succeed())
	})

	It("fails a seed whose public key isn't the seed's", func() {
		ns := newNamespace()
		other, err := seed.GenerateSeedKey()
		Expect(err).NotTo(HaveOccurred())
		s := seedFor(ns, workloadManifests(ns), func(s *v1alpha1.Seed) { s.Spec.PublicKey = other.PublicKey() })
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionReady)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Message).To(ContainSubstring("open the agent's key"))
		}, timeout).Should(Succeed())
	})

	const workloadToken, tokenKey = "workload-token", "token"

	// withSecretCredentials makes the manifests' ProviderConfig take its
	// token from a Secret, as on DigitalOcean.
	withSecretCredentials := func(manifests string) string {
		return replaceAll(manifests, "  region: local\n",
			"  region: local\n  credentials:\n    source: Secret\n    secretRef:\n"+
				"      namespace: crucible-system\n      name: cloud-token\n      key: token\n")
	}

	It("hands the seed the cluster's own token", func() {
		ns := newNamespace()
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			Namespace: ns, Name: workloadToken,
			Data: map[string][]byte{tokenKey: []byte("cluster-token")},
		})).To(Succeed())
		s := seedFor(ns, withSecretCredentials(workloadManifests(ns)), func(s *v1alpha1.Seed) {
			s.Spec.ClusterToken = &v1alpha1.LocalSecretKeyReference{Name: workloadToken, Key: tokenKey}
		})
		// The seed refuses to start without the token, so completing means
		// it had it.
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			g.Expect(s.Status.Phase).To(Equal(v1alpha1.SeedComplete), "conditions: %+v", s.Status.Conditions)
		}, timeout).Should(Succeed())
	})

	It("refuses to launch without a token the cluster needs", func() {
		ns := newNamespace()
		s := seedFor(ns, withSecretCredentials(workloadManifests(ns)))
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionReady)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Message).To(ContainSubstring("spec.clusterToken"))
		}, timeout).Should(Succeed())
		Expect(s.Status.Phase).To(Equal(v1alpha1.SeedPending))
	})

	It("refuses a token the cluster can't use", func() {
		ns := newNamespace()
		s := seedFor(ns, workloadManifests(ns), func(s *v1alpha1.Seed) {
			s.Spec.ClusterToken = &v1alpha1.LocalSecretKeyReference{Name: workloadToken, Key: tokenKey}
		})
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionReady)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Message).To(ContainSubstring("doesn't take its credentials from a Secret"))
		}, timeout).Should(Succeed())
	})

	It("refuses to seed a hub", func() {
		ns := newNamespace()
		b, err := os.ReadFile("../../examples/fake/hub.yaml")
		Expect(err).NotTo(HaveOccurred())
		s := seedFor(ns, replaceAll(string(b), "name: hub", "name: workload"))
		Eventually(func(g Gomega) {
			g.Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(s), s)).To(Succeed())
			c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionReady)
			g.Expect(c).NotTo(BeNil())
			g.Expect(c.Reason).To(Equal("InvalidManifests"))
			g.Expect(c.Message).To(ContainSubstring("crucible CLI"))
		}, timeout).Should(Succeed())
		Expect(s.Status.Phase).To(Equal(v1alpha1.SeedPending))
	})
})

func replaceAll(s string, pairs ...string) string {
	return strings.NewReplacer(pairs...).Replace(s)
}
