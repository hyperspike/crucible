package nodeorders

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"hyperspike.io/crucible/api/v1alpha1"
	nodeapi "hyperspike.io/crucible/internal/nodeapi/v1"
)

// agent answers Order as a node's agent does, and records who called.
type agent struct {
	nodeapi.UnimplementedAgentServer
	mu     sync.Mutex
	orders []string
}

func (a *agent) Order(ctx context.Context, r *nodeapi.OrderRequest) (*nodeapi.OrderResponse, error) {
	p, _ := peer.FromContext(ctx)
	by := p.AuthInfo.(credentials.TLSInfo).State.PeerCertificates[0].Subject.String()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.orders = append(a.orders, by+" "+r.GetKind()+" "+r.GetOrder())
	return &nodeapi.OrderResponse{}, nil
}

func (a *agent) given() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.orders)
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(g Gomega) testCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crucible-machine-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	g.Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	g.Expect(err).NotTo(HaveOccurred())
	return testCA{cert, key}
}

func (c testCA) sign(g Gomega, template *x509.Certificate, public any) []byte {
	template.SerialNumber = big.NewInt(time.Now().UnixNano())
	if template.NotAfter.IsZero() {
		template.NotBefore, template.NotAfter = time.Now().Add(-5*time.Minute), time.Now().Add(time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, c.cert, public, c.key)
	g.Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func (c testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

// serve starts an agent for the node w1, at 127.0.0.1, with a certificate
// from ca, and returns its port.
func serve(t *testing.T, g Gomega, ca testCA, a *agent) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	cert := ca.sign(g, &x509.Certificate{
		Subject: pkix.Name{CommonName: "w1"}, DNSNames: []string{"w1"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, key.Public())
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	g.Expect(err).NotTo(HaveOccurred())
	pair, err := tls.X509KeyPair(cert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	g.Expect(err).NotTo(HaveOccurred())
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
	})))
	nodeapi.RegisterAgentServer(server, a)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	return port
}

// signer signs the operator's requests as a control-plane node's agent does,
// after checking them, or refuses them if refuse is set. It returns the
// requests it saw.
func signer(t *testing.T, g Gomega, c client.Client, ca testCA, refuse bool) func() []string {
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	var mu sync.Mutex
	var seen []string
	go func() {
		for ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
			var list certificatesv1.CertificateSigningRequestList
			if c.List(ctx, &list) != nil {
				continue
			}
			for i := range list.Items {
				csr := &list.Items[i]
				if len(csr.Status.Certificate) > 0 || len(csr.Status.Conditions) > 0 {
					continue
				}
				mu.Lock()
				seen = append(seen, csr.Name)
				mu.Unlock()
				block, _ := pem.Decode(csr.Spec.Request)
				request, err := x509.ParseCertificateRequest(block.Bytes)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(request.CheckSignature()).To(Succeed())
				g.Expect(request.Subject.String()).To(Equal("CN=crucible-operator,O=crucible:node-operators"))
				g.Expect(csr.Spec.SignerName).To(Equal(Signer))
				g.Expect(csr.Spec.Usages).To(ConsistOf(certificatesv1.UsageDigitalSignature, certificatesv1.UsageClientAuth))
				g.Expect(*csr.Spec.ExpirationSeconds).To(BeEquivalentTo(7 * 24 * 3600))
				if refuse {
					csr.Status.Conditions = []certificatesv1.CertificateSigningRequestCondition{{
						Type: certificatesv1.CertificateDenied, Status: corev1.ConditionTrue, Message: "not you",
					}}
				} else {
					leaf := ca.sign(g, &x509.Certificate{
						Subject: request.Subject, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
						KeyUsage: x509.KeyUsageDigitalSignature,
					}, request.PublicKey)
					csr.Status.Certificate = append(leaf, ca.pem()...)
				}
				g.Expect(c.Status().Update(ctx, csr)).To(Succeed())
			}
		}
	}()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// selfManaged is the Node of w1, whose agent serve starts.
func selfManaged() *corev1.Node {
	return &corev1.Node{
		Name: "w1", Annotations: map[string]string{v1alpha1.AnnotationMachine: "m1"},
		Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{
			{Type: corev1.NodeHostName, Address: "w1"},
			{Type: corev1.NodeInternalIP, Address: "127.0.0.1"},
		}},
	}
}

func TestHandsAnOrderToTheNodesAgentWithACertificateFromARequest(t *testing.T) {
	g := NewWithT(t)
	ca := newCA(g)
	c := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).Build()
	requests := signer(t, g, c, ca, false)
	a := &agent{}
	d := &Deliverer{Client: c, Reader: c, Port: serve(t, g, ca, a), poll: 20 * time.Millisecond}

	order := RebootOrder("boot-1", false)
	g.Expect(order).To(Equal(`{"boot":"boot-1"}`))
	g.Expect(d.DeliverNow(t.Context(), selfManaged(), Reboot, order)).To(Succeed())
	g.Expect(a.given()).To(Equal([]string{`CN=crucible-operator,O=crucible:node-operators reboot {"boot":"boot-1"}`}))

	// In the background, with the certificate it has.
	d.Deliver(t.Context(), selfManaged(), RemoveEtcdMember, RemoveEtcdMemberOrder("cp3"))
	g.Eventually(a.given).Should(HaveLen(2))
	g.Expect(a.given()[1]).To(HaveSuffix(`remove-etcd-member {"name":"cp3"}`))
	g.Expect(requests()).To(HaveLen(1), "one certificate for both")

	// Due to be renewed: a new key, and a new request.
	d.mu.Lock()
	d.renewAt = time.Now().Add(-time.Second)
	d.mu.Unlock()
	g.Expect(d.DeliverNow(t.Context(), selfManaged(), Reboot, RebootOrder("boot-1", true))).To(Succeed())
	g.Eventually(requests).Should(HaveLen(2))
	g.Expect(a.given()[2]).To(HaveSuffix(`reboot {"boot":"boot-1","to":"installer"}`))
}

func TestAnAgentThatCantBeReachedChangesNothing(t *testing.T) {
	g := NewWithT(t)
	ca := newCA(g)
	c := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).Build()
	signer(t, g, c, ca, false)
	// Nothing listens there.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	g.Expect(listener.Close()).To(Succeed())
	d := &Deliverer{Client: c, Reader: c, Port: port, Timeout: time.Second, poll: 20 * time.Millisecond}

	node := selfManaged()
	start := time.Now()
	d.Deliver(t.Context(), node, Backup, `{"id":"b1"}`)
	g.Expect(time.Since(start)).To(BeNumerically("<", 100*time.Millisecond), "Deliver doesn't wait")
	err = d.DeliverNow(t.Context(), node, Backup, `{"id":"b1"}`)
	g.Expect(err).To(HaveOccurred())
	g.Expect(time.Since(start)).To(BeNumerically("<", 10*time.Second))
	g.Expect(node.Annotations).To(Equal(map[string]string{v1alpha1.AnnotationMachine: "m1"}))
}

func TestNothingIsAskedOfAClusterWithoutAgents(t *testing.T) {
	g := NewWithT(t)
	cloud := &corev1.Node{Name: "ip-10-0-0-1", Status: corev1.NodeStatus{
		Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "127.0.0.1"}},
	}}
	c := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).WithObjects(cloud).Build()
	d := &Deliverer{Client: c, Reader: c}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error)
	go func() { done <- d.Start(ctx) }()
	d.Deliver(ctx, cloud, Reboot, RebootOrder("boot-1", false))
	time.Sleep(200 * time.Millisecond)
	cancel()
	g.Expect(<-done).To(Succeed())
	var list certificatesv1.CertificateSigningRequestList
	g.Expect(c.List(t.Context(), &list)).To(Succeed())
	g.Expect(list.Items).To(BeEmpty(), "it asked for a certificate on a cluster with no agents")
}

func TestARefusedRequestIsAskedAgainLater(t *testing.T) {
	g := NewWithT(t)
	ca := newCA(g)
	c := fake.NewClientBuilder().WithScheme(clientgoscheme.Scheme).Build()
	requests := signer(t, g, c, ca, true)
	clock := time.Now()
	d := &Deliverer{Client: c, Reader: c, poll: 20 * time.Millisecond, Now: func() time.Time { return clock }}
	err := d.DeliverNow(t.Context(), selfManaged(), Reboot, RebootOrder("boot-1", false))
	g.Expect(err).To(MatchError(errNoCertificate))
	g.Expect(d.lastFailed).To(ContainSubstring("not you"))
	g.Expect(d.DeliverNow(t.Context(), selfManaged(), Reboot, "{}")).To(MatchError(errNoCertificate))
	g.Expect(requests()).To(HaveLen(1), "not again at once")
	clock = clock.Add(retryAfter)
	g.Expect(d.DeliverNow(t.Context(), selfManaged(), Reboot, "{}")).To(MatchError(errNoCertificate))
	g.Expect(requests()).To(HaveLen(2))
}

func TestTakesOnlyACertificateForItsKeyFromTheCAThatCameWithIt(t *testing.T) {
	g := NewWithT(t)
	ca, other := newCA(g), newCA(g)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	leaf := ca.sign(g, &x509.Certificate{Subject: pkix.Name{CommonName: commonName}}, key.Public())
	creds, expires, err := take(append(leaf, ca.pem()...), key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(creds.CA).To(Equal(ca.pem()))
	g.Expect(expires).To(BeTemporally("~", time.Now().Add(time.Hour), time.Minute))
	_, _, err = take(leaf, key)
	g.Expect(err).To(MatchError(ContainSubstring("isn't a certificate and its CA")))
	_, _, err = take(append(leaf, ca.pem()...), stranger)
	g.Expect(err).To(MatchError(ContainSubstring("another key")))
	_, _, err = take(append(leaf, other.pem()...), key)
	g.Expect(err).To(MatchError(ContainSubstring("isn't from the CA")))
}
