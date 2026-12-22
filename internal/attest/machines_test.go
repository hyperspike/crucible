package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"hyperspike.io/crucible/api/v1alpha1"
)

const testMAC = "3c:fd:fe:00:00:01"

// maker makes TPMs, with a root and an intermediate certificate.
type maker struct {
	root, intermediate *x509.Certificate
	key                *ecdsa.PrivateKey
}

func newMaker(g Gomega, name string) *maker {
	m := &maker{}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	m.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	ca := func(name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Unix(1e9, 0), NotAfter: time.Unix(4e9, 0),
		}
	}
	sign := func(c, parent *x509.Certificate, public any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, c, parent, public, rootKey)
		g.Expect(err).NotTo(HaveOccurred())
		c, err = x509.ParseCertificate(der)
		g.Expect(err).NotTo(HaveOccurred())
		return c
	}
	m.root = sign(ca(name+" root"), ca(name+" root"), rootKey.Public())
	m.intermediate = sign(ca(name), m.root, m.key.Public())
	return m
}

func (m *maker) bundle(g Gomega) *Makers {
	makers, err := ParseMakers([]byte(inPEM(m.intermediate) + inPEM(m.root)))
	g.Expect(err).NotTo(HaveOccurred())
	return makers
}

// certify is what makers do: no subject, a critical name crypto/x509 doesn't
// know, and here it has run out long ago.
func (m *maker) certify(g Gomega, tpm *machine, usage asn1.ObjectIdentifier) []byte {
	name, err := asn1.Marshal([]asn1.RawValue{{
		Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: []byte{0x30, 0},
	}})
	g.Expect(err).NotTo(HaveOccurred())
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), tpm.ek.PublicKey().Bytes())
	g.Expect(err).NotTo(HaveOccurred())
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Unix(1.1e9, 0), NotAfter: time.Unix(1.2e9, 0),
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{usage},
		ExtraExtensions:    []pkix.Extension{{Id: subjectAltName, Critical: true, Value: name}},
	}, m.intermediate, public, m.key)
	g.Expect(err).NotTo(HaveOccurred())
	return der
}

func TestOnlyATrustedMakersCertificateIsVerified(t *testing.T) {
	g := NewWithT(t)
	ours, theirs := newMaker(g, "ours"), newMaker(g, "theirs")
	tpm, other := newMachine(g), newMachine(g)
	ek := (&world{machine: tpm}).beginBody(g)
	var req beginRequest
	g.Expect(json.Unmarshal(ek, &req)).To(Succeed())
	makers := ours.bundle(g)

	padded := append(ours.certify(g, tpm, ekUsage), 0xff, 0xff)
	state, issuer, err := makers.check(req.EndorsementKey, padded)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(state).To(Equal(v1alpha1.TPMVerified))
	g.Expect(issuer).To(Equal("CN=ours"))

	for why, c := range map[string][]byte{
		"unknown authority":        theirs.certify(g, tpm, ekUsage),
		"for another key":          ours.certify(g, other, ekUsage),
		"isn't for an endorsement": ours.certify(g, tpm, asn1.ObjectIdentifier{1, 2, 3}),
		"asn1: syntax error":       {1},
		"asn1: structure error":    []byte("not a certificate, but long enough to be one"),
		"x509: malformed":          {0x30, 0},
	} {
		state, issuer, err := makers.check(req.EndorsementKey, c)
		g.Expect(state).To(Equal(v1alpha1.TPMUnverified))
		g.Expect(issuer).To(BeEmpty())
		if why[:4] != "asn1" {
			g.Expect(err).To(MatchError(ContainSubstring(why)))
		}
	}
	state, _, _ = makers.check(req.EndorsementKey, nil)
	g.Expect(state).To(Equal(v1alpha1.TPMMissing))
	state, _, err = (*Makers)(nil).check(req.EndorsementKey, padded)
	g.Expect(state).To(Equal(v1alpha1.TPMUnverified))
	g.Expect(err).To(MatchError(ContainSubstring("no TPM maker is trusted")))

	_, err = ParseMakers([]byte(inPEM(ours.intermediate)))
	g.Expect(err).To(HaveOccurred())
}

// announce goes through the exchange as an installer does, with changes to its
// last request, and returns the status of the answer.
func (w *world) announce(g Gomega, facts any, change func(*announceRequest)) int {
	code, _ := w.orders(g, facts, change)
	return code
}

// orders does the same, and returns the machine's orders too.
func (w *world) orders(g Gomega, facts any, change func(*announceRequest)) (int, Orders) {
	begin := w.beginBody(g)
	code, answer := w.post(AnnounceBeginPath, begin)
	g.Expect(code).To(Equal(http.StatusOK))
	var first beginAnswer
	g.Expect(json.Unmarshal(answer, &first)).To(Succeed())
	req := announceRequest{Session: first.Session, Facts: must(g, facts)}
	mac := hmac.New(sha256.New, w.activate(g, first.Credential, first.Secret))
	mac.Write([]byte("crucible machine v1 announce\n"))
	mac.Write(transcript(begin, answer, req.Facts))
	req.Proof = mac.Sum(nil)
	if change != nil {
		change(&req)
	}
	finish := must(g, req)
	code, last := w.post(AnnounceFinishPath, finish)
	var orders Orders
	if code == http.StatusOK {
		var a announceAnswer
		g.Expect(json.Unmarshal(last, &a)).To(Succeed())
		said := sha256.Sum256(slices.Concat([]byte("crucible machine v1 orders\n"), transcript(begin, answer, finish), a.Orders))
		public, ok := w.server.key.Public().(*ecdsa.PublicKey)
		g.Expect(ok).To(BeTrue())
		g.Expect(ecdsa.VerifyASN1(public, said[:], a.Signature)).To(BeTrue())
		g.Expect(json.Unmarshal(a.Orders, &orders)).To(Succeed())
	}
	return code, orders
}

func TestOnlyAnAcceptedMachineHasOrders(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	given := func(facts Facts) Orders {
		code, orders := w.orders(g, facts, nil)
		g.ExpectWithOffset(1, code).To(Equal(http.StatusOK))
		return orders
	}
	g.Expect(given(Facts{})).To(Equal(Orders{}))
	g.Expect(given(Facts{Damaged: true})).To(Equal(Orders{Repair: true}))

	order := []byte(`{"joinToken":"abcdef.0123456789abcdef","reinstall":"2026-12-17T10:00","reset":"2","wipe":"3"}`)
	g.Expect(os.WriteFile(w.file(), order, 0o600)).To(Succeed())
	g.Expect(given(Facts{})).To(Equal(Orders{Reinstall: "2026-12-17T10:00", Reset: "2", Wipe: "3"}))
	g.Expect(w.attest(g, nil)).To(Equal(&Secrets{JoinToken: "abcdef.0123456789abcdef"}), "it's no secret")

	bad := []byte(`{"joinToken":"abcdef.0123456789abcdef","reinstall":"a\nb"}`)
	g.Expect(os.WriteFile(w.file(), bad, 0o600)).To(Succeed())
	g.Expect(w.announce(g, Facts{}, nil)).To(Equal(http.StatusForbidden))

	g.Expect(os.Remove(w.file())).To(Succeed())
	g.Expect(given(Facts{Damaged: true})).To(Equal(Orders{}))
}

// recorder is the machines that were announced.
type recorder struct {
	Dir
	announced []Identity
	facts     []Facts
}

func (r *recorder) Announce(_ context.Context, id Identity, facts Facts) error {
	r.announced, r.facts = append(r.announced, id), append(r.facts, facts)
	return nil
}

func TestAMachineAnnouncesOnlyItself(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	known := &recorder{Dir: w.secrets}
	w.server.machines = known
	w.machine = newMachine(g) // nobody accepted this one
	facts := Facts{Manufacturer: "Supermicro", Serial: "S1", MACs: []string{testMAC}}

	g.Expect(w.announce(g, facts, nil)).To(Equal(http.StatusOK))
	g.Expect(known.announced).To(Equal([]Identity{{
		ID: w.id(), Certificate: v1alpha1.TPMMissing,
		EndorsementKey: tpm2.Marshal(w.ekPublic), AttestationKey: tpm2.Marshal(w.akPublic),
	}}))
	g.Expect(known.facts).To(Equal([]Facts{facts}))

	// Someone with another TPM, who has only seen this one's key.
	real := w.ek
	w.ek = newMachine(g).ek
	g.Expect(w.announce(g, facts, nil)).To(Equal(http.StatusForbidden))
	w.ek = real
	g.Expect(w.announce(g, facts, func(r *announceRequest) {
		r.Facts = must(g, Facts{Serial: "another"})
	})).To(Equal(http.StatusForbidden))
	for _, bad := range []any{
		Facts{Serial: "\x1b[2J"}, Facts{Model: string(slices.Repeat([]byte("x"), 129))},
		Facts{MACs: []string{"not one"}}, Facts{MACs: slices.Repeat([]string{testMAC}, 65)},
		map[string]string{"accepted": "true"},
		Facts{RecoveryRecord: []byte(recordStart)}, Facts{RecoveryRecord: make([]byte, recordSize)},
	} {
		g.Expect(w.announce(g, bad, nil)).To(Equal(http.StatusForbidden), fmt.Sprint(bad))
	}
	g.Expect(known.announced).To(HaveLen(1))

	// A session that nobody accepted the machine for is no way to the secrets.
	_, answer := w.post(AnnounceBeginPath, w.beginBody(g))
	var first beginAnswer
	g.Expect(json.Unmarshal(answer, &first)).To(Succeed())
	code, _ := w.post(FinishPath, must(g, finishRequest{Session: first.Session}))
	g.Expect(code).To(Equal(http.StatusForbidden))
	g.Expect(w.server.sessions).NotTo(HaveKey(first.Session))
}

func record(text string) []byte {
	return append([]byte(recordStart+text), make([]byte, recordSize-len(recordStart)-len(text))...)
}

func TestMachinesInADirectory(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	announced := func() *v1alpha1.Machine {
		raw, err := os.ReadFile(filepath.Join(string(w.secrets), w.id()+announcedSuffix))
		g.ExpectWithOffset(1, err).NotTo(HaveOccurred())
		m := &v1alpha1.Machine{}
		g.ExpectWithOffset(1, json.Unmarshal(raw, m)).To(Succeed())
		return m
	}
	g.Expect(w.announce(g, Facts{Serial: "S1", RecoveryRecord: record("a")}, nil)).To(Equal(http.StatusOK))
	m := announced()
	g.Expect(m.Name).To(Equal(w.id()))
	g.Expect(m.Kind).To(Equal("Machine"))
	g.Expect(m.Status.EndorsementKey).To(Equal(tpm2.Marshal(w.ekPublic)))
	g.Expect(m.Status.AttestationKey).To(Equal(tpm2.Marshal(w.akPublic)))
	g.Expect(m.Status.RecoveryRecord).To(Equal(record("a")))
	// The file that says so isn't one that accepts a machine.
	g.Expect(os.Remove(w.file())).To(Succeed())
	g.Expect(w.secrets.Accepted(t.Context(), Identity{ID: w.id()})).To(MatchError(ErrNotAccepted))

	g.Expect(w.announce(g, Facts{Serial: "S2"}, nil)).To(Equal(http.StatusOK))
	m = announced()
	g.Expect(m.Status.Serial).To(Equal("S2"))
	g.Expect(m.Status.RecoveryRecord).To(Equal(record("a")))

	g.Expect(os.WriteFile(w.file(), must(g, Secrets{VarKey: []byte("sealed")}), 0o600)).To(Succeed())
	want := func(want ...Secret) *Secrets {
		return w.attest(g, func(r *finishRequest) { r.Want = want })
	}
	g.Expect(want(WantVarKey)).To(Equal(&Secrets{VarKey: []byte("sealed")}))
	g.Expect(want(WantJoinToken)).To(BeNil(), "it has none")
	g.Expect(want(WantVarKey, WantJoinToken)).To(BeNil(), "it has only one of them")
	g.Expect(want()).To(BeNil(), "nothing")
	g.Expect(want("caKey")).To(BeNil(), "something unknown")
	g.Expect(want(WantVarKey, WantVarKey)).To(BeNil(), "twice")

	for i := range maxWaiting - 1 {
		g.Expect(os.WriteFile(filepath.Join(string(w.secrets), fmt.Sprint(i)+announcedSuffix), nil, 0o600)).To(Succeed())
	}
	g.Expect(w.announce(g, Facts{}, nil)).To(Equal(http.StatusOK), "a known machine")
	w.machine = newMachine(g)
	g.Expect(w.announce(g, Facts{}, nil)).To(Equal(http.StatusForbidden), "one too many")
}

func TestMachinesInACluster(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS isn't set; run make test")
	}
	g := NewWithT(t)
	env := &envtest.Environment{
		CRDDirectoryPaths: []string{filepath.Join("..", "..", "config", "crd", "bases")}, ErrorIfCRDPathMissing: true,
	}
	config, err := env.Start()
	g.Expect(err).NotTo(HaveOccurred())
	defer func() { g.Expect(env.Stop()).To(Succeed()) }()
	scheme := runtime.NewScheme()
	g.Expect(corev1.AddToScheme(scheme)).To(Succeed())
	g.Expect(v1alpha1.AddToScheme(scheme)).To(Succeed())
	c, err := client.New(config, client.Options{Scheme: scheme})
	g.Expect(err).NotTo(HaveOccurred())
	ctx := t.Context()
	const namespace = "default"

	w := newWorld(t, g)
	made := newMaker(g, "a maker")
	w.server.machines, w.server.makers = Cluster{Client: c, Namespace: namespace}, made.bundle(g)
	w.certificate = made.certify(g, w.machine, ekUsage)
	refused := func(why string) {
		code, _ := w.post(BeginPath, w.beginBody(g))
		g.ExpectWithOffset(1, code).To(Equal(http.StatusForbidden), why)
	}
	get := func() *v1alpha1.Machine {
		m := &v1alpha1.Machine{}
		g.ExpectWithOffset(1, c.Get(ctx, client.ObjectKey{Namespace: namespace, Name: w.id()}, m)).To(Succeed())
		return m
	}
	tokens := func() []corev1.Secret {
		var l corev1.SecretList
		g.ExpectWithOffset(1, c.List(ctx, &l, client.InNamespace("kube-system"))).To(Succeed())
		return l.Items
	}

	refused("it's unknown")
	g.Expect(w.announce(g, Facts{Serial: "S1", MACs: []string{testMAC}}, nil)).To(Equal(http.StatusOK))
	m := get()
	g.Expect(m.Spec).To(Equal(v1alpha1.MachineSpec{}))
	g.Expect(m.Status.Certificate).To(Equal(v1alpha1.TPMVerified))
	g.Expect(m.Status.CertificateIssuer).To(Equal("CN=a maker"))
	g.Expect(m.Status.Serial).To(Equal("S1"))
	refused("nobody accepted it")

	// The boot server gives the machine its Machine's release, by its MAC.
	mac, err := net.ParseMAC(testMAC)
	g.Expect(err).NotTo(HaveOccurred())
	machines := Cluster{Client: c, Namespace: namespace}
	g.Expect(machines.Release(ctx, mac)).To(BeEmpty())
	m.Spec.Release = strings.Repeat("2", 64)
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(machines.Release(ctx, mac)).To(Equal(m.Spec.Release))
	g.Expect(machines.Release(ctx, net.HardwareAddr{2, 0, 0, 0, 0, 9})).To(BeEmpty(), "another machine")
	m = get()
	m.Spec.Release = ""
	g.Expect(c.Update(ctx, m)).To(Succeed())
	m = get()

	orders := func() Orders {
		code, orders := w.orders(g, Facts{Serial: "S1", MACs: []string{testMAC}}, nil)
		g.ExpectWithOffset(1, code).To(Equal(http.StatusOK))
		return orders
	}
	m.Spec.Reinstall = "1"
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(orders()).To(Equal(Orders{}), "nobody accepted it")
	m = get()
	m.Spec.Accepted = true
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(orders()).To(Equal(Orders{Reinstall: "1"}))
	m = get()
	since := metav1.NewTime(time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC))
	for step, want := range map[v1alpha1.RepairStep]Orders{
		v1alpha1.RepairReboot:    {Reinstall: "1"},
		v1alpha1.RepairReinstall: {Reinstall: "1", Reset: "2026-12-17T10:00:00Z"},
		v1alpha1.RepairWipe:      {Reinstall: "1", Wipe: "2026-12-17T10:00:00Z"},
		v1alpha1.RepairSetAside:  {Reinstall: "1"},
	} {
		m.Status.Repair = &v1alpha1.MachineRepair{Step: step, Since: since}
		g.Expect(c.Status().Update(ctx, m)).To(Succeed())
		g.Expect(orders()).To(Equal(want), string(step))
		m = get()
	}
	m.Spec.Retired = true
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(orders()).To(Equal(Orders{}), "it's retired")
	g.Expect(w.server.machines.Accepted(ctx, Identity{ID: w.id()})).To(MatchError(ErrNotAccepted), "it's retired")
	m = get()
	m.Spec.Retired = false
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(tokens()).To(BeEmpty())
	first, second := w.attest(g, nil), w.attest(g, nil)
	g.Expect(first).NotTo(BeNil())
	g.Expect(first).NotTo(Equal(second))
	g.Expect(first.JoinToken).To(MatchRegexp(`^[a-z0-9]{6}\.[a-z0-9]{16}$`))
	made2 := tokens()
	g.Expect(made2).To(HaveLen(2))
	token := made2[slices.IndexFunc(made2, func(s corev1.Secret) bool {
		return s.Name == "bootstrap-token-"+first.JoinToken[:6]
	})]
	g.Expect(token.Type).To(Equal(corev1.SecretTypeBootstrapToken))
	g.Expect(string(token.Data["token-secret"])).To(Equal(first.JoinToken[7:]))
	expires, err := time.Parse(time.RFC3339, string(token.Data["expiration"]))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(expires).To(BeTemporally("~", time.Now().Add(time.Hour), time.Minute))
	g.Expect(get().Status.LastAttested).NotTo(BeNil())

	// What it boots still counts, and no token is made for one that's refused.
	w.boot([]byte("another site"), w.good())
	g.Expect(w.attest(g, nil)).To(BeNil())
	g.Expect(tokens()).To(HaveLen(2))
	w.boot(w.site, w.good())

	// Another machine's disk: its key is given out without a token.
	wantKey := func(r *finishRequest) { r.Want = []Secret{WantVarKey} }
	g.Expect(w.attest(g, wantKey)).To(BeNil(), "there's none yet")
	g.Expect(w.announce(g, Facts{Serial: "S1", RecoveryRecord: record("b")}, nil)).To(Equal(http.StatusOK))
	m = get()
	g.Expect(m.Status.RecoveryRecord).To(Equal(record("b")))
	g.Expect(m.Status.EndorsementCertificate).To(Equal(w.certificate))
	m.Spec.VarKey = make([]byte, 4096)
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(w.attest(g, wantKey)).To(Equal(&Secrets{VarKey: m.Spec.VarKey}))
	g.Expect(tokens()).To(HaveLen(2))
	m = get()
	m.Spec.VarKey = make([]byte, 4200)
	g.Expect(c.Update(ctx, m)).NotTo(Succeed())

	// Announcing again leaves it accepted, and no certificate needs saying so.
	certificate := w.certificate
	w.certificate = nil
	g.Expect(w.announce(g, Facts{Serial: "S1"}, nil)).To(Equal(http.StatusOK))
	m = get()
	g.Expect(m.Spec.Accepted).To(BeTrue())
	g.Expect(m.Status.Certificate).To(Equal(v1alpha1.TPMMissing))
	refused("its TPM has no certificate")
	m.Spec.AcceptWithoutCertificate = true
	g.Expect(c.Update(ctx, m)).To(Succeed())
	g.Expect(w.attest(g, nil)).NotTo(BeNil())
	w.certificate = certificate

	m = get()
	m.Spec = v1alpha1.MachineSpec{AcceptWithoutCertificate: true}
	g.Expect(c.Update(ctx, m)).To(Succeed())
	refused("it's no longer accepted")

	g.Expect(c.Create(ctx, &v1alpha1.Machine{Namespace: namespace, Name: "rack1-u21"})).
		To(MatchError(ContainSubstring("a Machine's name is its ID")))

	// Strangers can't fill the cluster.
	for i := range maxWaiting - 1 {
		g.Expect(c.Create(ctx, &v1alpha1.Machine{
			Namespace: namespace, Name: fmt.Sprintf("%064x", i),
		})).To(Succeed())
	}
	g.Expect(w.announce(g, Facts{}, nil)).To(Equal(http.StatusOK), "a known machine")
	w.machine = newMachine(g)
	g.Expect(w.announce(g, Facts{}, nil)).To(Equal(http.StatusForbidden), "one too many")
}
