package controller

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

// fakeBMC has one machine, which is On or Off.
type fakeBMC struct {
	power, serial string
	said          []string
	broken        bool
}

func (b *fakeBMC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer GinkgoRecover()
	_, password, _ := r.BasicAuth()
	Expect(password).To(Equal("secret"))
	const path = "/redfish/v1/Systems/1"
	switch {
	case r.Method == http.MethodPatch:
		b.said = append(b.said, "network")
	case r.Method == http.MethodPost && b.broken:
		w.WriteHeader(http.StatusInternalServerError)
	case r.Method == http.MethodPost:
		var body struct{ ResetType string }
		Expect(json.NewDecoder(r.Body).Decode(&body)).To(Succeed())
		b.said = append(b.said, body.ResetType)
		b.power = "On"
	case r.URL.Path == path:
		_, _ = fmt.Fprintf(w, `{"SerialNumber": %q, "PowerState": %q,
			"Boot": {"BootSourceOverrideTarget@Redfish.AllowableValues": ["UefiHttp"]},
			"Actions": {"#ComputerSystem.Reset": {"target": "/reset"}}}`, b.serial, b.power)
	default:
		_, _ = fmt.Fprintf(w, `{"Members": [{"@odata.id": %q}]}`, path)
	}
}

var _ = Describe("a machine's BMC", func() {
	It("starts a node that's off, and one that doesn't answer", func() {
		ns, id := newNamespace(), strings.Repeat("cd", 32)
		bmc := &fakeBMC{power: "On", serial: "S2"}
		server := httptest.NewTLSServer(bmc)
		DeferCleanup(server.Close)
		secret := func(name string, kind corev1.SecretType) {
			Expect(k8sClient.Create(ctx, &corev1.Secret{
				Namespace: ns, Name: name, Type: kind,
				Data: map[string][]byte{"username": []byte("admin"), "password": []byte("secret")},
			})).To(Succeed())
		}
		secret("bmc", corev1.SecretTypeBasicAuth)
		secret("other", corev1.SecretTypeOpaque)
		m := &v1alpha1.Machine{Namespace: ns, Name: id}
		m.Spec.BMC = &v1alpha1.BMC{Address: server.URL, CredentialsSecretRef: v1alpha1.LocalSecretReference{Name: "other"}}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		m.Status.Serial = "S1"
		Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())

		checks := &BMCReconciler{Client: k8sClient, Reader: k8sClient}
		check := func() *metav1.Condition {
			_, err := checks.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(m)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			return meta.FindStatusCondition(m.Status.Conditions, v1alpha1.ConditionPowerControl)
		}
		Expect(check().Message).To(ContainSubstring("isn't of the type"))
		m.Spec.BMC.CredentialsSecretRef.Name = "bmc"
		Expect(k8sClient.Update(ctx, m)).To(Succeed())
		Expect(check().Message).To(ContainSubstring("isn't this machine's"))
		bmc.serial = "S1"
		Expect(check().Status).To(Equal(metav1.ConditionTrue))
		Expect(m.Status.BMC.CertificateSHA256).To(HaveLen(64))

		clock := time.Now().Truncate(time.Second)
		node := &corev1.Node{Name: "bmc-node", Annotations: map[string]string{
			v1alpha1.AnnotationMachine: id, v1alpha1.AnnotationBoot: thisBoot,
		}}
		up := &corev1.Node{Name: "bmc-up"}
		for n, ready := range map[*corev1.Node]corev1.ConditionStatus{node: corev1.ConditionUnknown, up: corev1.ConditionTrue} {
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, n)).To(Succeed()) })
			n.Status.Conditions = []corev1.NodeCondition{{
				Type: corev1.NodeReady, Status: ready, LastTransitionTime: metav1.NewTime(clock.Add(-time.Hour)),
			}}
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
		}
		r := &RepairReconciler{
			Client: k8sClient, Reader: k8sClient, Options: RepairOptions{Mode: RepairAutomatic},
			since: clock.Add(-time.Hour), now: func() time.Time { return clock },
		}
		look := func() string {
			_, err := r.Reconcile(ctx, ctrl.Request{})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			Expect(meta.IsStatusConditionTrue(m.Status.Conditions, v1alpha1.ConditionPowerControl)).To(BeTrue())
			c := meta.FindStatusCondition(m.Status.Conditions, v1alpha1.ConditionHealthy)
			return c.Reason + ": " + c.Message
		}

		By("waiting for a node that's on to follow its order")
		Expect(look()).To(HavePrefix(reasonRebooting))
		Expect(bmc.said).To(BeEmpty())
		By("turning it on if it's off, and only once")
		bmc.power, bmc.broken = "Off", true
		Expect(look()).To(ContainSubstring("its BMC can't help"))
		Expect(m.Status.Repair.Power).To(BeNil())
		bmc.broken = false
		Expect(look()).To(ContainSubstring("its BMC started it"))
		Expect(look()).To(ContainSubstring("its BMC started it"))
		Expect(bmc.said).To(Equal([]string{"On"}))
		Expect(m.Status.Repair.Power.Time).To(BeTemporally("==", clock))

		By("starting the installer from the network, as the node never came back")
		clock = clock.Add(DefaultRepairWait)
		Expect(look()).To(HavePrefix(reasonReinstalling))
		Expect(bmc.said).To(Equal([]string{"On", "network", "ForceRestart"}))

		By("leaving it to a person after that")
		clock = clock.Add(DefaultRepairWait)
		Expect(look()).To(HavePrefix(reasonSetAside))
		Expect(bmc.said).To(HaveLen(3))

		m.Spec.BMC = nil
		Expect(k8sClient.Update(ctx, m)).To(Succeed())
		Expect(check()).To(BeNil())
		Expect(m.Status.BMC).To(BeNil())
	})
})
