package seed_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"hyperspike.io/crucible/pkg/seed"
	"hyperspike.io/crucible/pkg/seed/seedtest"
)

func issuer(t *testing.T) *seed.AgentIssuer {
	t.Helper()
	i, err := seed.NewAgentIssuer(seedtest.CA(t, "argocd", "argocd-agent-ca"))
	if err != nil {
		t.Fatal(err)
	}
	return i
}

// TestAgentCertificate: the agent's certificate is a client certificate
// for the cluster, from the hub's CA, and matches its key.
func TestAgentCertificate(t *testing.T) {
	creds, err := issuer(t).Issue("prod-use1")
	if err != nil {
		t.Fatal(err)
	}
	verifyAgent(t, creds, "prod-use1")
}

func verifyAgent(t *testing.T, creds *seed.AgentCredentials, cluster string) {
	t.Helper()
	pair, err := tls.X509KeyPair(creds.Cert, creds.Key)
	if err != nil {
		t.Fatalf("certificate and key don't match: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(creds.CA) {
		t.Fatal("the CA isn't PEM")
	}
	if strings.Contains(string(creds.CA), "PRIVATE KEY") {
		t.Fatal("the CA handed to the agent carries a private key")
	}
	cert := pair.Leaf
	if cert.Subject.CommonName != cluster {
		t.Errorf("CN %q, want %q", cert.Subject.CommonName, cluster)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Errorf("certificate doesn't verify as a client certificate from the CA: %v", err)
	}
}

func TestSealOpen(t *testing.T) {
	key, err := seed.GenerateSeedKey()
	if err != nil {
		t.Fatal(err)
	}
	creds, err := issuer(t).Issue("prod-use1")
	if err != nil {
		t.Fatal(err)
	}
	p, err := creds.Seal("prod-use1", key.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if p.Key != "" || len(p.SealedKey) == 0 {
		t.Fatalf("the key isn't sealed: %+v", p)
	}
	if strings.Contains(string(p.SealedKey), "PRIVATE KEY") {
		t.Fatal("the sealed key is readable")
	}

	// The key round-trips through its text form, as through
	// $CRUCIBLE_SEED_KEY.
	parsed, err := seed.ParseSeedKey(key.String() + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.PublicKey() != key.PublicKey() {
		t.Fatal("a parsed key has another public key")
	}
	got, err := p.Open("prod-use1", parsed)
	if err != nil {
		t.Fatal(err)
	}
	verifyAgent(t, got, "prod-use1")

	other, _ := seed.GenerateSeedKey()
	if _, err := p.Open("prod-use1", other); err == nil {
		t.Error("another seed's key opened the agent's key")
	}
	// Sealed for one cluster, it can't be replayed into another's payload.
	if _, err := p.Open("prod-euw1", parsed); err == nil {
		t.Error("the key opened for another cluster")
	}
	if _, err := p.Open("prod-use1", nil); err == nil || !strings.Contains(err.Error(), seed.SeedKeyEnv) {
		t.Errorf("opening without a seed key: %v", err)
	}
}

func TestSealInTheClear(t *testing.T) {
	creds, err := issuer(t).Issue("prod-nyc3")
	if err != nil {
		t.Fatal(err)
	}
	p, err := creds.Seal("prod-nyc3", "")
	if err != nil {
		t.Fatal(err)
	}
	got, err := p.Open("prod-nyc3", nil)
	if err != nil {
		t.Fatal(err)
	}
	verifyAgent(t, got, "prod-nyc3")
}

func TestBadKeys(t *testing.T) {
	for _, s := range []string{"", "crucible-seed-private-1:!!", "crucible-seed-public-1:AAAA"} {
		if _, err := seed.ParseSeedKey(s); err == nil {
			t.Errorf("ParseSeedKey(%q) succeeded", s)
		}
	}
	creds, _ := issuer(t).Issue("c")
	for _, s := range []string{"nope", "crucible-seed-public-1:AAAA"} {
		if _, err := creds.Seal("c", s); err == nil {
			t.Errorf("Seal to %q succeeded", s)
		}
	}
}

// TestIssuerTakesRSAPKCS1: a CA with an RSA key in PKCS#1, as older tools
// write it, issues too.
func TestIssuerTakesRSAPKCS1(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := &corev1.Secret{Data: map[string][]byte{
		corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	}}
	i, err := seed.NewAgentIssuer(s)
	if err != nil {
		t.Fatal(err)
	}
	creds, err := i.Issue("c")
	if err != nil {
		t.Fatal(err)
	}
	verifyAgent(t, creds, "c")
}

func TestIssuerRefuses(t *testing.T) {
	ca := seedtest.CA(t, "argocd", "argocd-agent-ca")
	noKey := ca.DeepCopy()
	delete(noKey.Data, corev1.TLSPrivateKeyKey)
	notCA := ca.DeepCopy()
	creds, _ := issuer(t).Issue("leaf")
	notCA.Data[corev1.TLSCertKey], notCA.Data[corev1.TLSPrivateKeyKey] = creds.Cert, creds.Key
	for name, s := range map[string]*corev1.Secret{"no key": noKey, "not a CA": notCA} {
		if _, err := seed.NewAgentIssuer(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
