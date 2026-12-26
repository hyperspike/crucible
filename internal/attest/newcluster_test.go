package attest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

// nodesCluster is what crates/agent made on 2027-01-15. Its test writes these
// files if CRUCIBLE_WRITE_TESTDATA names a directory.
func nodesCluster(g Gomega) NewCluster {
	ca, err := os.ReadFile(filepath.Join("testdata", "ca.crt"))
	g.Expect(err).NotTo(HaveOccurred())
	admin, err := os.ReadFile(filepath.Join("testdata", "admin.crt"))
	g.Expect(err).NotTo(HaveOccurred())
	machineCA, err := os.ReadFile(filepath.Join("testdata", "machine-ca.crt"))
	g.Expect(err).NotTo(HaveOccurred())
	nodeAdmin, err := os.ReadFile(filepath.Join("testdata", "node-admin.crt"))
	g.Expect(err).NotTo(HaveOccurred())
	return NewCluster{CA: string(ca), Admin: string(admin), MachineCA: string(machineCA), NodeAdmin: string(nodeAdmin)}
}

// ca signs whatever it's told to.
type ca struct {
	*x509.Certificate
	key *ecdsa.PrivateKey
}

func newCA(g Gomega, now time.Time, isCA bool) ca {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	c := ca{key: key, Certificate: &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(1000 * time.Hour), IsCA: isCA, BasicConstraintsValid: true,
	}}
	c.Certificate = c.sign(g, c.Certificate)
	return c
}

func (c ca) sign(g Gomega, template *x509.Certificate) *x509.Certificate {
	der, err := x509.CreateCertificate(rand.Reader, template, c.Certificate, c.key.Public(), c.key)
	g.Expect(err).NotTo(HaveOccurred())
	out, err := x509.ParseCertificate(der)
	g.Expect(err).NotTo(HaveOccurred())
	return out
}

func inPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

func TestANewClustersCertificatesAreChecked(t *testing.T) {
	g := NewWithT(t)
	now := time.Unix(1_800_000_000, 0)
	made := nodesCluster(g)
	_, err := made.check(now)
	g.Expect(err).NotTo(HaveOccurred())

	ours, theirs := newCA(g, now, true), newCA(g, now, true)
	admin := func(by ca, life time.Duration, change func(*x509.Certificate)) string {
		c := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "admin"}, NotBefore: now, NotAfter: now.Add(life),
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true,
		}
		if change != nil {
			change(c)
		}
		return inPEM(by.sign(g, c))
	}
	_, err = NewCluster{CA: inPEM(ours.Certificate), Admin: admin(ours, 24*time.Hour, nil)}.check(now)
	g.Expect(err).NotTo(HaveOccurred())
	server := func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }
	leaf := newCA(g, now, false)
	for why, c := range map[string]NewCluster{
		"clock says it was 2027-01-14": {CA: made.CA, Admin: func() string {
			return admin(ca{ours.Certificate, ours.key}, -time.Second, func(c *x509.Certificate) {
				c.NotBefore = now.Add(-24 * time.Hour)
			})
		}()},
		"unknown authority":     {CA: inPEM(ours.Certificate), Admin: admin(theirs, time.Hour, nil)},
		"more than a day":       {CA: inPEM(ours.Certificate), Admin: admin(ours, 26*time.Hour, nil)},
		"more than an admin":    {CA: inPEM(ours.Certificate), Admin: admin(ours, time.Hour, func(c *x509.Certificate) { c.IsCA = true })},
		"incompatible key usag": {CA: inPEM(ours.Certificate), Admin: admin(ours, time.Hour, server)},
		"isn't a CA":            {CA: inPEM(leaf.Certificate), Admin: admin(leaf, time.Hour, nil)},
		"one certificate":       {CA: made.CA + made.CA, Admin: made.Admin},
		"machine CA: it isn't one certificate": {
			CA: made.CA, Admin: made.Admin, NodeAdmin: made.NodeAdmin,
		},
		"machine CA: it's the cluster's CA": {
			CA: made.CA, Admin: made.Admin, MachineCA: made.CA, NodeAdmin: made.Admin,
		},
		"node admin's certificate: x509: certificate signed by unknown authority": {
			CA: made.CA, Admin: made.Admin, MachineCA: inPEM(theirs.Certificate), NodeAdmin: made.NodeAdmin,
		},
		"node admin's certificate: it isn't for crucible:node-admins": {
			CA: made.CA, Admin: made.Admin, MachineCA: inPEM(theirs.Certificate), NodeAdmin: admin(theirs, time.Hour, nil),
		},
		"node admin's certificate: it's for another key": {
			CA: made.CA, Admin: made.Admin, MachineCA: inPEM(theirs.Certificate),
			NodeAdmin: admin(theirs, time.Hour, func(c *x509.Certificate) { c.Subject.Organization = []string{NodeAdmins} }),
		},
	} {
		_, err := c.check(now)
		g.Expect(err).To(MatchError(ContainSubstring(why)))
	}
}

func TestANodeVouchesForItsCluster(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	with := func(cluster, covered []byte) func(*finishRequest) {
		return func(r *finishRequest) {
			secret := w.secret(g, r.Session)
			digest := sha256.Sum256(covered)
			extra := sha256.Sum256(slices.Concat([]byte("crucible attest v1 quote, new cluster\n"), secret, digest[:]))
			r.Cluster = cluster
			r.Quote, r.Signature = w.quote(g, extra[:])
		}
	}
	made := nodesCluster(g)
	raw := must(g, made)
	file := func(suffix string) string { return filepath.Join(string(w.secrets), w.id()+suffix) }

	g.Expect(w.attest(g, func(r *finishRequest) { r.Cluster = raw })).To(BeNil(), "a quote that doesn't cover it")
	g.Expect(w.attest(g, with(raw, []byte("another")))).To(BeNil(), "a quote of another")
	g.Expect(w.attest(g, with(nil, nil))).To(BeNil(), "a quote of one that isn't there")
	g.Expect(w.attest(g, with([]byte(`{"ca":"","admin":""}`), []byte(`{"ca":"","admin":""}`)))).To(BeNil(), "no CA")
	g.Expect(file(caSuffix)).NotTo(BeAnExistingFile())

	// Again, as after a power cut.
	for range 2 {
		g.Expect(w.attest(g, with(raw, raw))).NotTo(BeNil())
		g.Expect(os.ReadFile(file(caSuffix))).To(BeEquivalentTo(made.CA))
		g.Expect(os.ReadFile(file(adminSuffix))).To(BeEquivalentTo(made.Admin))
		g.Expect(os.ReadFile(file(machineCASuffix))).To(BeEquivalentTo(made.MachineCA))
		g.Expect(os.ReadFile(file(nodeAdminSuffix))).To(BeEquivalentTo(made.NodeAdmin))
	}
	g.Expect(w.secrets.Clusters()).To(HaveKeyWithValue(w.id(), made))

	other := newCA(g, w.clock, true)
	another := must(g, NewCluster{CA: inPEM(other.Certificate), Admin: inPEM(other.sign(g, &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: w.clock, NotAfter: w.clock.Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}))})
	g.Expect(w.attest(g, with(another, another))).To(BeNil(), "another CA")
	g.Expect(os.ReadFile(file(caSuffix))).To(BeEquivalentTo(made.CA))

	// A machine of a cluster that's there already can't make one.
	g.Expect(Cluster{}.Made(t.Context(), Identity{}, made)).NotTo(Succeed())
}

// secret is the one of a session that's open.
func (w *world) secret(g Gomega, session string) []byte {
	w.server.mu.Lock()
	defer w.server.mu.Unlock()
	g.Expect(w.server.sessions).To(HaveKey(session))
	return w.server.sessions[session].secret
}
