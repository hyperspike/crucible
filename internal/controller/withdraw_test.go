package controller

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
)

// fakeKeyServer checks withdrawals as a key server does, and remembers them.
type fakeKeyServer struct {
	key      *ecdsa.PrivateKey
	withdraw *ecdsa.PublicKey
	down     bool
	got      []attest.Withdrawal
}

func (s *fakeKeyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer GinkgoRecover()
	if s.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	Expect(r.URL.Path).To(Equal(attest.WithdrawPath))
	var req attest.WithdrawRequest
	Expect(json.NewDecoder(r.Body).Decode(&req)).To(Succeed())
	digest := sha256.Sum256(append([]byte("crucible keyserver v1 withdraw\n"), req.Withdrawal...))
	Expect(ecdsa.VerifyASN1(s.withdraw, digest[:], req.Signature)).To(BeTrue())
	var what attest.Withdrawal
	Expect(json.Unmarshal(req.Withdrawal, &what)).To(Succeed())
	s.got = append(s.got, what)
	digest = sha256.Sum256(append([]byte("crucible keyserver v1 withdrawn\n"), req.Withdrawal...))
	signature, err := s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	Expect(err).NotTo(HaveOccurred())
	Expect(json.NewEncoder(w).Encode(attest.WithdrawAnswer{Signature: signature})).To(Succeed())
}

const cluster = "prod"

func p256() *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	Expect(err).NotTo(HaveOccurred())
	return key
}

var _ = Describe("withdrawing a machine", func() {
	It("has every key server withdraw a retired machine", func() {
		ns, id := newNamespace(), strings.Repeat("ef", 32)
		withdrawKey := p256()
		servers := KeyServers{Cluster: cluster}
		fakes := make([]*fakeKeyServer, 0, 2)
		for range 2 {
			f := &fakeKeyServer{key: p256(), withdraw: &withdrawKey.PublicKey}
			server := httptest.NewServer(f)
			DeferCleanup(server.Close)
			der, err := x509.MarshalPKIXPublicKey(f.key.Public())
			Expect(err).NotTo(HaveOccurred())
			servers.Servers = append(servers.Servers, KeyServer{URL: server.URL, Key: base64.StdEncoding.EncodeToString(der)})
			fakes = append(fakes, f)
		}
		now := time.Unix(1_800_000_000, 0)
		r := &WithdrawReconciler{
			Client: k8sClient, Reader: k8sClient, Config: types.NamespacedName{Namespace: ns, Name: "key-servers"},
			Now: func() time.Time { return now },
		}
		m := &v1alpha1.Machine{Namespace: ns, Name: id}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		reconcile := func() (ctrl.Result, *metav1.Condition) {
			result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(m)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			return result, meta.FindStatusCondition(m.Status.Conditions, v1alpha1.ConditionWithdrawn)
		}
		retire := func(retired bool) {
			m.Spec.Retired = retired
			Expect(k8sClient.Update(ctx, m)).To(Succeed())
		}

		_, c := reconcile()
		Expect(c).To(BeNil(), "it isn't retired")

		retire(true)
		result, c := reconcile()
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Message).To(ContainSubstring("key-servers"), "there's no Secret yet")
		Expect(result.RequeueAfter).To(Equal(withdrawRetry))

		key, err := x509.MarshalPKCS8PrivateKey(withdrawKey)
		Expect(err).NotTo(HaveOccurred())
		list, err := json.Marshal(servers)
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			Namespace: ns, Name: "key-servers",
			Data: map[string][]byte{
				KeyServersKey:  list,
				WithdrawKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
			},
		})).To(Succeed())

		fakes[1].down = true
		result, c = reconcile()
		Expect(c.Status).To(Equal(metav1.ConditionFalse))
		Expect(c.Reason).To(Equal(reasonWithdrawing))
		Expect(c.Message).To(HavePrefix("withdrawn on 1 of 2 key servers"))
		Expect(result.RequeueAfter).To(Equal(withdrawRetry))
		Expect(fakes[0].got).To(Equal([]attest.Withdrawal{{Cluster: cluster, Machine: id, Time: now.Unix()}}))

		fakes[1].down = false
		result, c = reconcile()
		Expect(c.Status).To(Equal(metav1.ConditionTrue))
		Expect(c.Message).To(Equal("withdrawn on all 2 key servers"))
		Expect(result.RequeueAfter).To(BeZero())
		Expect(fakes[1].got).To(HaveLen(1))

		// Done, and not undone by taking the retirement back.
		reconcile()
		retire(false)
		_, c = reconcile()
		Expect(c.Status).To(Equal(metav1.ConditionTrue))
		Expect(fakes[0].got).To(HaveLen(2), "only the first server was asked twice")
		Expect(fakes[1].got).To(HaveLen(1))

		// Retired again, as after a person restored it on the key servers.
		retire(true)
		_, c = reconcile()
		Expect(c.Status).To(Equal(metav1.ConditionTrue))
		Expect(fakes[1].got).To(HaveLen(2))
	})

	It("doesn't believe an answer from another server", func() {
		withdrawKey := p256()
		f := &fakeKeyServer{key: p256(), withdraw: &withdrawKey.PublicKey}
		server := httptest.NewServer(f)
		DeferCleanup(server.Close)
		other, err := x509.MarshalPKIXPublicKey(p256().Public())
		Expect(err).NotTo(HaveOccurred())
		req, err := attest.SignWithdrawal(withdrawKey, attest.Withdrawal{Cluster: cluster, Machine: strings.Repeat("ab", 32)})
		Expect(err).NotTo(HaveOccurred())
		Expect(attest.Withdraw(ctx, server.Client(), server.URL, base64.StdEncoding.EncodeToString(other), req)).
			To(MatchError(ContainSubstring("isn't signed with the key server's key")))
	})
})
