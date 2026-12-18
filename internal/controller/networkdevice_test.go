package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"strings"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/routeros/fake"
)

const (
	deviceName   = "router"
	deviceScript = "router-routeros"
)

var _ = Describe("a network device", func() {
	// Nodes are the cluster's, so every test's NetworkDevice sees them all:
	// each test makes its own, and takes them away again.
	node := func(name, mac, address string) *corev1.Node {
		n := &corev1.Node{}
		n.Name = name
		if mac != "" {
			n.Annotations = map[string]string{MACAnnotation: mac}
		}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, n) })
		n.Status.Addresses = []corev1.NodeAddress{
			{Type: corev1.NodeHostName, Address: name},
			{Type: corev1.NodeInternalIP, Address: address},
		}
		Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
		return n
	}
	reconcile := func(d *v1alpha1.NetworkDevice) {
		r := &NetworkDeviceReconciler{Client: k8sClient, Reader: k8sClient}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(d)})
		Expect(err).NotTo(HaveOccurred())
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d); !apierrors.IsNotFound(err) {
			Expect(err).NotTo(HaveOccurred())
		}
	}
	ready := func(d *v1alpha1.NetworkDevice) string {
		c := meta.FindStatusCondition(d.Status.Conditions, v1alpha1.ConditionReady)
		Expect(c).NotTo(BeNil())
		return string(c.Status) + " " + c.Reason + ": " + c.Message
	}
	device := func(ns string, mode v1alpha1.NetworkDeviceMode) *v1alpha1.NetworkDevice {
		d := &v1alpha1.NetworkDevice{}
		d.Namespace, d.Name = ns, deviceName
		d.Spec = v1alpha1.NetworkDeviceSpec{
			Platform:   v1alpha1.PlatformRouterOS,
			ClusterRef: v1alpha1.LocalReference{Name: "prod"},
			Mode:       mode,
			DHCP:       &v1alpha1.NetworkDeviceDHCP{Server: "site", BootServer: "http://10.9.0.5"},
			DNS:        &v1alpha1.NetworkDeviceDNS{Domain: "site.example.com"},
		}
		return d
	}

	It("renders a script for the nodes, and leaves one that removes their entries", func() {
		ns := newNamespace()
		node("nd-render-1", "52:54:00:aa:00:01", "10.9.0.11")
		node("nd-render-2", "52:54:00:aa:00:02", "10.9.0.12")
		// Its agent hasn't said which NIC it is yet.
		node("nd-render-3", "", "10.9.0.13")

		d := device(ns, v1alpha1.ModeRender)
		d.Spec.DeletionPolicy = v1alpha1.DeletionDelete
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(ready(d)).To(HavePrefix("True Rendered"))
		Expect(d.Status.Leases).To(Equal(int32(2)))
		Expect(d.Status.RenderedRef).To(Equal(&v1alpha1.LocalReference{Name: deviceScript}))
		Expect(d.Finalizers).To(ContainElement(v1alpha1.Finalizer))

		cm := &corev1.ConfigMap{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: deviceScript}, cm)).To(Succeed())
		script := cm.Data[ScriptKey]
		Expect(script).To(ContainSubstring(`mac-address="52:54:00:AA:00:01"`))
		Expect(script).To(ContainSubstring(`name="nd-render-2.site.example.com"`))
		Expect(script).NotTo(ContainSubstring("nd-render-3"))
		Expect(script).To(ContainSubstring("crucible.hyperspike.io/cluster=prod"))
		Expect(cm.OwnerReferences).To(HaveLen(1))

		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d))).To(BeTrue())
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: deviceScript}, cm)).To(Succeed())
		Expect(cm.OwnerReferences).To(BeEmpty())
		Expect(cm.Data[ScriptKey]).NotTo(ContainSubstring(" add "))
		Expect(cm.Data[ScriptKey]).To(ContainSubstring("remove $i"))
	})

	It("applies the entries on the router, and keeps them up to date", func() {
		ns := newNamespace()
		router := fake.New("prod", "secret")
		server := httptest.NewTLSServer(router)
		DeferCleanup(server.Close)
		sum := sha256.Sum256(server.Certificate().Raw)
		admin := router.Add("/ip/dhcp-server/lease", map[string]string{
			"server": "site", "mac-address": "52:54:00:00:00:99", "address": "10.9.0.99", "comment": "printer",
		})
		for name, kind := range map[string]corev1.SecretType{deviceName: corev1.SecretTypeBasicAuth, "opaque": corev1.SecretTypeOpaque} {
			s := &corev1.Secret{Type: kind, Data: map[string][]byte{corev1.BasicAuthUsernameKey: []byte("prod"), corev1.BasicAuthPasswordKey: []byte("secret")}}
			s.Namespace, s.Name = ns, name
			Expect(k8sClient.Create(ctx, s)).To(Succeed())
		}
		n := node("nd-apply-1", "52:54:00:bb:00:01", "10.9.0.21")

		d := device(ns, v1alpha1.ModeApply)
		d.Spec.Address = server.URL
		d.Spec.CertificateSHA256 = hex.EncodeToString(sum[:])
		d.Spec.CredentialsSecretRef = &v1alpha1.LocalReference{Name: "opaque"}
		d.Spec.DeletionPolicy = v1alpha1.DeletionDelete
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		// Only a basic-auth Secret's password is sent anywhere.
		reconcile(d)
		Expect(ready(d)).To(ContainSubstring("isn't of the type kubernetes.io/basic-auth"))
		Expect(router.Entries("/ip/dhcp-server/lease")).To(HaveLen(1))

		d.Spec.CredentialsSecretRef.Name = deviceName
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(ready(d)).To(HavePrefix("True Applied"))
		Expect(d.Status.Version).To(Equal("7.25.3 (stable)"))
		Expect(d.Status.Leases).To(Equal(int32(1)))
		Expect(router.Entries("/ip/dhcp-server/matcher")).To(HaveLen(1))
		Expect(router.Entries("/ip/dns/static")).To(ConsistOf(HaveKeyWithValue("address", "10.9.0.21")))

		// The node moves.
		n.Status.Addresses[1].Address = "10.9.0.22"
		Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
		reconcile(d)
		Expect(router.Entries("/ip/dns/static")).To(ConsistOf(HaveKeyWithValue("address", "10.9.0.22")))

		// A router whose certificate isn't the one pinned gets nothing.
		pinned := d.Spec.CertificateSHA256
		d.Spec.CertificateSHA256 = strings.Repeat("0", 64)
		Expect(k8sClient.Update(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(ready(d)).To(ContainSubstring("isn't the one pinned"))
		d.Spec.CertificateSHA256 = pinned
		Expect(k8sClient.Update(ctx, d)).To(Succeed())

		// Deleted, it takes its entries with it, and leaves the printer.
		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d))).To(BeTrue())
		Expect(router.Entries("/ip/dhcp-server/lease")).To(ConsistOf(HaveKeyWithValue(".id", admin)))
		for _, menu := range []string{"/ip/dns/static", "/ip/dhcp-server/matcher", "/ip/dhcp-server/option"} {
			Expect(router.Entries(menu)).To(BeEmpty(), menu)
		}
	})

	It("leaves the entries when it's orphaned", func() {
		ns := newNamespace()
		router := fake.New("prod", "secret")
		server := httptest.NewTLSServer(router)
		DeferCleanup(server.Close)
		sum := sha256.Sum256(server.Certificate().Raw)
		s := &corev1.Secret{Type: corev1.SecretTypeBasicAuth,
			Data: map[string][]byte{corev1.BasicAuthUsernameKey: []byte("prod"), corev1.BasicAuthPasswordKey: []byte("secret")}}
		s.Namespace, s.Name = ns, deviceName
		Expect(k8sClient.Create(ctx, s)).To(Succeed())
		node("nd-orphan-1", "52:54:00:cc:00:01", "10.9.0.31")

		d := device(ns, v1alpha1.ModeApply)
		d.Spec.DHCP = nil
		d.Spec.Address = server.URL
		d.Spec.CertificateSHA256 = hex.EncodeToString(sum[:])
		d.Spec.CredentialsSecretRef = &v1alpha1.LocalReference{Name: deviceName}
		Expect(k8sClient.Create(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(ready(d)).To(HavePrefix("True Applied"))
		// DNS alone.
		Expect(router.Entries("/ip/dhcp-server/lease")).To(BeEmpty())
		Expect(router.Entries("/ip/dns/static")).To(HaveLen(1))

		Expect(k8sClient.Delete(ctx, d)).To(Succeed())
		reconcile(d)
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(d), d))).To(BeTrue())
		Expect(router.Entries("/ip/dns/static")).To(HaveLen(1))
	})

	It("is refused what it can't use", func() {
		ns := newNamespace()
		for name, change := range map[string]func(*v1alpha1.NetworkDevice){
			"neither dhcp nor dns": func(d *v1alpha1.NetworkDevice) { d.Spec.DHCP, d.Spec.DNS = nil, nil },
			"Apply without credentials": func(d *v1alpha1.NetworkDevice) {
				d.Spec.Mode, d.Spec.Address = v1alpha1.ModeApply, "https://10.9.0.1"
			},
			"plain http": func(d *v1alpha1.NetworkDevice) {
				d.Spec.Mode, d.Spec.Address = v1alpha1.ModeApply, "http://10.9.0.1"
				d.Spec.CredentialsSecretRef = &v1alpha1.LocalReference{Name: deviceName}
			},
			"a quote in the boot server": func(d *v1alpha1.NetworkDevice) { d.Spec.DHCP.BootServer = "http://a'b" },
			"apiName alone":              func(d *v1alpha1.NetworkDevice) { d.Spec.DNS.APIName = "prod" },
		} {
			d := device(ns, v1alpha1.ModeRender)
			d.Name = strings.ToLower(strings.NewReplacer(" ", "-", "'", "").Replace(name))
			change(d)
			Expect(k8sClient.Create(ctx, d)).NotTo(Succeed(), name)
		}
	})
})
