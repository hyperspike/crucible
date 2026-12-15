// Package seedtest makes what tests of seeds need: a hub's argocd-agent CA
// and the agent credentials a hub would issue from it.
package seedtest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"

	corev1 "k8s.io/api/core/v1"

	"hyperspike.io/crucible/pkg/seed"
)

// T is the part of testing.TB the helpers use, which Ginkgo's GinkgoT
// has too.
type T interface {
	Helper()
	Fatal(args ...any)
}

// CA makes an argocd-agent CA Secret, as `argocd-agentctl pki init` would,
// in namespace/name.
func CA(t T, namespace, name string) *corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "argocd-agent-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return &corev1.Secret{
		APIVersion: "v1", Kind: "Secret",
		Namespace: namespace, Name: name,
		Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{
			corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		},
	}
}

// Agent issues cluster's agent credentials from a new CA, and packs them
// as a hub would: sealed to publicKey, or in the clear if it is empty.
func Agent(t T, cluster, publicKey string) *seed.AgentPayload {
	t.Helper()
	issuer, err := seed.NewAgentIssuer(CA(t, "argocd", "argocd-agent-ca"))
	if err != nil {
		t.Fatal(err)
	}
	creds, err := issuer.Issue(cluster)
	if err != nil {
		t.Fatal(err)
	}
	p, err := creds.Seal(cluster, publicKey)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
