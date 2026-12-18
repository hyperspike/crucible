package seed

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// The workload's argocd-agent authenticates to the hub's principal with a
// client certificate from the hub's CA, whose subject CN is the agent's
// name: the Cluster's name. The hub issues it when it launches the seed,
// and the seed writes it to the new cluster.
//
// The certificate and the CA are public. The private key is not, and a
// seed's payload crosses the cloud's invoke API, which records or shows
// it in places (a Cloud Run execution's overrides, a Droplet's user data).
// So the hub seals the key with HPKE to the seed's public key, and only
// the seed, which holds the private half, can open it.

// Names on the workload cluster that argocd-agent reads.
const (
	AgentNamespace     = "argocd"
	AgentClientSecret  = "argocd-agent-client-tls" //nolint:gosec // a name
	AgentCASecret      = "argocd-agent-ca"         //nolint:gosec // a name
	AgentParamsConfig  = "argocd-agent-params"
	agentCredsMTLS     = "mtls:any"
	defaultAgentPort   = "443"
	agentCertValidity  = 365 * 24 * time.Hour
	agentCertBackdate  = 5 * time.Minute
	publicKeyPrefix    = "crucible-seed-public-1:"
	privateKeyPrefix   = "crucible-seed-private-1:"
	agentKeyInfoPrefix = "crucible seed agent key v1 "
)

// kindSecret is a Secret's kind.
const kindSecret = "Secret"

// SeedKeyEnv is the environment variable a seed reads its private key
// from: `crucible account init` sets it on the seed function.
const SeedKeyEnv = "CRUCIBLE_SEED_KEY"

// The HPKE suite: hybrid ML-KEM-768 and X25519, so a key recorded today
// stays sealed against a quantum computer later.
var (
	sealKEM  = hpke.MLKEM768X25519()
	sealKDF  = hpke.HKDFSHA256()
	sealAEAD = hpke.ChaCha20Poly1305()
)

// SeedKey is a seed's private key: it opens what the hub seals to the
// seed's public key.
type SeedKey struct{ k hpke.PrivateKey }

// GenerateSeedKey makes a new seed key.
func GenerateSeedKey() (*SeedKey, error) {
	k, err := sealKEM.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &SeedKey{k}, nil
}

// ParseSeedKey reads a private key in the form SeedKey.String writes.
func ParseSeedKey(s string) (*SeedKey, error) {
	raw, ok := strings.CutPrefix(strings.TrimSpace(s), privateKeyPrefix)
	if !ok {
		return nil, errors.New("not a crucible seed private key")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("seed private key: %w", err)
	}
	k, err := sealKEM.NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("seed private key: %w", err)
	}
	return &SeedKey{k}, nil
}

// String encodes the private key. Keep it secret.
func (k *SeedKey) String() string {
	b, err := k.k.Bytes()
	if err != nil {
		// A key from GenerateSeedKey or ParseSeedKey always serializes.
		panic(err)
	}
	return privateKeyPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// PublicKey encodes the matching public key, for a Seed's
// spec.publicKey.
func (k *SeedKey) PublicKey() string {
	return publicKeyPrefix + base64.RawURLEncoding.EncodeToString(k.k.PublicKey().Bytes())
}

// ParsePublicKey reads a seed's public key, in the form PublicKey writes.
func ParsePublicKey(s string) (hpke.PublicKey, error) { return parsePublicKey(s) }

// HPKE is the key itself, which opens a snapshot of etcd sealed to the seed
// for a restore.
func (k *SeedKey) HPKE() hpke.PrivateKey { return k.k }

func parsePublicKey(s string) (hpke.PublicKey, error) {
	raw, ok := strings.CutPrefix(strings.TrimSpace(s), publicKeyPrefix)
	if !ok {
		return nil, errors.New("not a crucible seed public key")
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("seed public key: %w", err)
	}
	pk, err := sealKEM.NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("seed public key: %w", err)
	}
	return pk, nil
}

// AgentCredentials are what the workload's argocd-agent connects with,
// all PEM.
type AgentCredentials struct {
	CA   []byte
	Cert []byte
	Key  []byte
}

// AgentPayload carries AgentCredentials in a seed's payload: the key
// sealed to the seed's public key, or, for a seed without one, as it is.
type AgentPayload struct {
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	// SealedKey is the private key, sealed with HPKE to the Seed's
	// spec.publicKey.
	SealedKey []byte `json:"sealedKey,omitempty"`
	// Key is the private key in the clear, for a Seed without a public
	// key.
	Key string `json:"key,omitempty"`
}

// sealInfo binds a sealed key to its cluster, so a sealed key can't be
// replayed into another cluster's payload.
func sealInfo(cluster string) []byte { return []byte(agentKeyInfoPrefix + cluster) }

// Seal packs creds for the seed of cluster. With publicKey empty, the key
// goes in the clear.
func (c *AgentCredentials) Seal(cluster, publicKey string) (*AgentPayload, error) {
	p := &AgentPayload{CA: string(c.CA), Cert: string(c.Cert)}
	if publicKey == "" {
		p.Key = string(c.Key)
		return p, nil
	}
	pk, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	if p.SealedKey, err = hpke.Seal(pk, sealKDF, sealAEAD, sealInfo(cluster), c.Key); err != nil {
		return nil, fmt.Errorf("seal the agent's key: %w", err)
	}
	return p, nil
}

// Open unpacks the credentials for cluster. A sealed key needs the seed's
// key.
func (p *AgentPayload) Open(cluster string, key *SeedKey) (*AgentCredentials, error) {
	c := &AgentCredentials{CA: []byte(p.CA), Cert: []byte(p.Cert), Key: []byte(p.Key)}
	if len(p.SealedKey) > 0 {
		if key == nil {
			return nil, fmt.Errorf("the agent's key is sealed, but this seed has no key ($%s)", SeedKeyEnv)
		}
		var err error
		if c.Key, err = hpke.Open(key.k, sealKDF, sealAEAD, sealInfo(cluster), p.SealedKey); err != nil {
			return nil, fmt.Errorf("open the agent's key: it was sealed to another seed's key, or for another cluster: %w", err)
		}
	}
	if len(c.Key) == 0 || len(c.Cert) == 0 || len(c.CA) == 0 {
		return nil, errors.New("agent credentials need a CA, a certificate and a key")
	}
	return c, nil
}

// AgentIssuer issues argocd-agent client certificates from the hub's CA:
// the kubernetes.io/tls Secret `argocd-agentctl pki init` makes.
type AgentIssuer struct {
	caPEM []byte
	ca    *x509.Certificate
	key   any
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// NewAgentIssuer reads a CA from a kubernetes.io/tls Secret's data.
func NewAgentIssuer(s *corev1.Secret) (*AgentIssuer, error) {
	certPEM, keyPEM := s.Data[corev1.TLSCertKey], s.Data[corev1.TLSPrivateKeyKey]
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, fmt.Errorf("secret %s/%s needs %s and %s", s.Namespace, s.Name, corev1.TLSCertKey, corev1.TLSPrivateKeyKey)
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("secret %s/%s: %s is not a PEM certificate", s.Namespace, s.Name, corev1.TLSCertKey)
	}
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, fmt.Errorf("secret %s/%s: %w", s.Namespace, s.Name, err)
	}
	if !ca.IsCA {
		return nil, fmt.Errorf("secret %s/%s: the certificate is not a CA", s.Namespace, s.Name)
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("secret %s/%s: %w", s.Namespace, s.Name, err)
	}
	// Only the CA certificate goes to the workload: argocd-agent refuses a
	// CA Secret holding a key, and a chain file may carry more than one
	// certificate.
	return &AgentIssuer{caPEM: pem.EncodeToMemory(cb), ca: ca, key: key}, nil
}

func parsePrivateKey(data []byte) (any, error) {
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("the CA key is not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("the CA key is not a PKCS#8, PKCS#1 or EC private key")
}

// Issue makes a client certificate for the agent called name, with a new
// P-256 key.
func (i *AgentIssuer) Issue(name string) (*AgentCredentials, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if i.Now != nil {
		now = i.Now()
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    now.Add(-agentCertBackdate),
		NotAfter:     now.Add(agentCertValidity),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.ca, &key.PublicKey, i.key)
	if err != nil {
		return nil, fmt.Errorf("sign the agent certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &AgentCredentials{
		CA:   i.caPEM,
		Cert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		Key:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// secrets are the Secrets argocd-agent reads on the workload
// cluster.
// NotAfter is when the certificate expires.
func (c *AgentCredentials) NotAfter() (time.Time, error) {
	block, _ := pem.Decode(c.Cert)
	if block == nil {
		return time.Time{}, errors.New("the agent's certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("the agent's certificate: %w", err)
	}
	return cert.NotAfter, nil
}

// AgentDeploymentLabel selects argocd-agent's own Deployment: the one
// that reads the client certificate when it starts.
const AgentDeploymentLabel = "app.kubernetes.io/name=argocd-agent-agent"

func (c *AgentCredentials) secrets() []*corev1.Secret {
	return []*corev1.Secret{
		{
			APIVersion: "v1", Kind: kindSecret,
			Namespace: AgentNamespace, Name: AgentClientSecret,
			Type: corev1.SecretTypeTLS,
			Data: map[string][]byte{corev1.TLSCertKey: c.Cert, corev1.TLSPrivateKeyKey: c.Key},
		},
		{
			APIVersion: "v1", Kind: kindSecret,
			Namespace: AgentNamespace, Name: AgentCASecret,
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{"ca.crt": c.CA},
		},
	}
}
