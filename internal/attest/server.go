// Package attest gives self-managed nodes their secrets, once a node's TPM has
// proved which machine it is and what it booted. docs/node-attestation.md is
// the protocol.
package attest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sync"
	"time"

	"hyperspike.io/crucible/api/v1alpha1"
)

const (
	// BeginPath and FinishPath are the two requests of a node that attests.
	BeginPath  = "/v1/attest/begin"
	FinishPath = "/v1/attest/finish"
	// AnnounceBeginPath and AnnounceFinishPath are those of a machine that
	// isn't a node yet.
	AnnounceBeginPath  = "/v1/machines/begin"
	AnnounceFinishPath = "/v1/machines/finish"

	quoteLabel = "crucible attest v1 quote\n"
	// The quote of a node that makes a cluster also vouches for its CA.
	clusterQuoteLabel = "crucible attest v1 quote, new cluster\n"

	answerInfo  = "crucible attest v1 answer"
	answerLabel = answerInfo + "\n"

	sessionTime = 2 * time.Minute
	// Of all machines together. Each takes a few hundred bytes.
	maxSessions = 4096
	maxBegin    = 16 << 10
	// A server with many devices can have an event log of some 100 KiB.
	maxFinish = 4 << 20
)

// Secret is something a node can ask for.
type Secret string

const (
	// WantJoinToken is a token to join the cluster with.
	WantJoinToken Secret = "joinToken"
	// WantVarKey is the key of a /var that another machine made.
	WantVarKey Secret = "varKey"
)

// Secrets is what a node is given: what it asked for, and nothing else.
type Secrets struct {
	JoinToken string `json:"joinToken,omitempty"`
	// VarKey is encrypted to the node's TPM already, so it's opaque here.
	VarKey []byte `json:"varKey,omitempty"`
}

// ErrNotAccepted means a machine isn't one of the site's.
var ErrNotAccepted = errors.New("the machine isn't accepted")

// Identity is a machine, as its TPM has it.
type Identity struct {
	// ID is the SHA-256 of the TPM's endorsement key, in lower-case hex.
	ID string
	// Certificate says whether a maker vouches that the key is in a TPM.
	// Anyone can make a key in software and name a machine after it.
	Certificate v1alpha1.TPMCertificate
	// Issuer of the certificate, if it's Verified.
	Issuer string

	// EndorsementKey and AttestationKey are TPMT_PUBLICs, and
	// EndorsementCertificate is in DER, if there is one.
	EndorsementKey, EndorsementCertificate, AttestationKey []byte
}

// Machines knows which machines are the site's.
type Machines interface {
	// Announce records a machine that may not be accepted yet.
	Announce(ctx context.Context, machine Identity, facts Facts) error
	// Accepted returns nil for an accepted machine, or ErrNotAccepted.
	Accepted(ctx context.Context, machine Identity) error
	// Secrets returns all that an accepted machine wants, or an error, which
	// is ErrNotAccepted if it isn't accepted. It's asked only once the machine
	// has attested.
	Secrets(ctx context.Context, machine Identity, want []Secret) (*Secrets, error)
	// Made records the CA of the cluster that an accepted machine makes. It
	// comes before Secrets, and may come again if the machine has to retry.
	Made(ctx context.Context, machine Identity, cluster NewCluster) error
}

// Server answers nodes that attest.
type Server struct {
	machines Machines
	key      crypto.Signer
	policy   Policy
	makers   *Makers
	log      *slog.Logger
	now      func() time.Time

	mu       sync.Mutex
	sessions map[string]*session
}

// purpose keeps a session for one kind of exchange out of the other.
type purpose bool

const (
	attesting  purpose = false
	announcing purpose = true
)

type session struct {
	purpose purpose
	machine Identity
	ak      *ecdsa.PublicKey
	secret  []byte
	// The first request and its answer, as they were sent.
	begin, answer []byte
	expires       time.Time
}

// New makes a server that signs its answers with a P-256 key, whose public
// half is in the machine configs. Without makers, no TPM's certificate is
// Verified.
func New(machines Machines, key crypto.Signer, policy Policy, makers *Makers, log *slog.Logger) (*Server, error) {
	if public, ok := key.Public().(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P256() {
		return nil, errors.New("the server's key isn't an ECDSA P-256 key")
	}
	if err := policy.validate(); err != nil {
		return nil, err
	}
	return &Server{
		machines: machines, key: key, policy: policy, makers: makers, log: log,
		now: time.Now, sessions: map[string]*session{},
	}, nil
}

// PublicKey is the server's key as a machine config has it.
func (s *Server) PublicKey() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(s.key.Public())
	return base64.StdEncoding.EncodeToString(der), err
}

// Register adds the server's endpoints to a mux.
func (s *Server) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST "+BeginPath, s.handle(maxBegin, s.begin(attesting)))
	mux.HandleFunc("POST "+AnnounceBeginPath, s.handle(maxBegin, s.begin(announcing)))
	mux.HandleFunc("POST "+AnnounceFinishPath, s.handle(maxBegin, s.announce))
	mux.HandleFunc("POST "+FinishPath, s.handle(maxFinish, s.finish))
}

func (s *Server) handle(limit int64, do func(context.Context, []byte) (string, []byte, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
		if err != nil {
			http.Error(w, "can't read the request", http.StatusBadRequest)
			return
		}
		machine, answer, err := do(r.Context(), body)
		log := s.log.With("path", r.URL.Path, "machine", machine, "from", r.RemoteAddr)
		if err != nil {
			// Which check failed would only help someone who's trying.
			log.Warn("refused a node", "error", err)
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		log.Info("answered a node")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(answer)
	}
}

type beginRequest struct {
	EndorsementKey         []byte `json:"endorsementKey"`
	EndorsementCertificate []byte `json:"endorsementCertificate,omitempty"`
	AttestationKey         []byte `json:"attestationKey"`
}

type beginAnswer struct {
	Session    string `json:"session"`
	Credential []byte `json:"credential"`
	Secret     []byte `json:"secret"`
}

func (s *Server) begin(purpose purpose) func(context.Context, []byte) (string, []byte, error) {
	return func(ctx context.Context, body []byte) (string, []byte, error) {
		var req beginRequest
		if err := decode(body, &req); err != nil {
			return "", nil, err
		}
		digest := sha256.Sum256(req.EndorsementKey)
		machine := Identity{
			ID: hex.EncodeToString(digest[:]), EndorsementKey: req.EndorsementKey,
			EndorsementCertificate: req.EndorsementCertificate, AttestationKey: req.AttestationKey,
		}
		var unverified error
		machine.Certificate, machine.Issuer, unverified = s.makers.check(req.EndorsementKey, req.EndorsementCertificate)
		if unverified != nil {
			s.log.Warn("a TPM's certificate isn't verified", "machine", machine.ID, "error", unverified)
		}
		if purpose == attesting {
			if err := s.machines.Accepted(ctx, machine); err != nil {
				return machine.ID, nil, err
			}
		}
		ak, name, err := AttestationKey(req.AttestationKey)
		if err != nil {
			return machine.ID, nil, fmt.Errorf("attestation key: %w", err)
		}
		secret := make([]byte, 32)
		_, _ = rand.Read(secret) // never fails
		credential, encrypted, err := MakeCredential(req.EndorsementKey, name, secret)
		if err != nil {
			return machine.ID, nil, fmt.Errorf("endorsement key: %w", err)
		}
		session := &session{purpose: purpose, machine: machine, ak: ak, secret: secret, begin: body}
		token := rand.Text()
		session.answer, err = json.Marshal(beginAnswer{Session: token, Credential: credential, Secret: encrypted})
		if err != nil {
			return machine.ID, nil, err
		}
		return machine.ID, session.answer, s.open(token, session)
	}
}

func (s *Server) open(token string, new *session) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for t, old := range s.sessions {
		if now.After(old.expires) {
			delete(s.sessions, t)
		}
	}
	if len(s.sessions) >= maxSessions {
		return errors.New("too many nodes are attesting at once")
	}
	new.expires = now.Add(sessionTime)
	s.sessions[token] = new
	return nil
}

// take ends a session, so it's good for one attempt.
func (s *Server) take(token string, purpose purpose) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[token]
	delete(s.sessions, token)
	if !ok || session.purpose != purpose || s.now().After(session.expires) {
		return nil, errors.New("there's no such session, or it has ended")
	}
	return session, nil
}

type finishRequest struct {
	Session   string   `json:"session"`
	Want      []Secret `json:"want"`
	Quote     []byte   `json:"quote"`
	Signature []byte   `json:"signature"`
	PCRs      [][]byte `json:"pcrs"`
	EventLog  []byte   `json:"eventLog"`
	// Cluster is a NewCluster as JSON, as the bytes that the quote covers.
	Cluster []byte `json:"cluster,omitempty"`
}

type finishAnswer struct {
	Sealed    []byte `json:"sealed"`
	Signature []byte `json:"signature"`
}

func (s *Server) finish(ctx context.Context, body []byte) (string, []byte, error) {
	var req finishRequest
	if err := decode(body, &req); err != nil {
		return "", nil, err
	}
	session, err := s.take(req.Session, attesting)
	if err != nil {
		return "", nil, err
	}
	if err := checkWant(req.Want); err != nil {
		return session.machine.ID, nil, err
	}
	fresh := sha256.Sum256(append([]byte(quoteLabel), session.secret...))
	if len(req.Cluster) > 0 {
		digest := sha256.Sum256(req.Cluster)
		fresh = sha256.Sum256(slices.Concat([]byte(clusterQuoteLabel), session.secret, digest[:]))
	}
	if err := checkQuote(session.ak, req.Quote, req.Signature, fresh[:], req.PCRs); err != nil {
		return session.machine.ID, nil, fmt.Errorf("quote: %w", err)
	}
	if err := s.policy.check(req.PCRs, req.EventLog); err != nil {
		return session.machine.ID, nil, fmt.Errorf("what it booted: %w", err)
	}
	if len(req.Cluster) > 0 {
		if err := s.made(ctx, session.machine, req.Cluster); err != nil {
			return session.machine.ID, nil, fmt.Errorf("the cluster it makes: %w", err)
		}
	}
	// Asked again, because it may have been dropped in the meantime.
	secrets, err := s.machines.Secrets(ctx, session.machine, req.Want)
	if err != nil {
		return session.machine.ID, nil, err
	}
	plain, err := json.Marshal(secrets)
	if err != nil {
		return session.machine.ID, nil, err
	}
	answer, err := s.seal(plain, session, body)
	return session.machine.ID, answer, err
}

func checkWant(want []Secret) error {
	for i, w := range want {
		if w != WantJoinToken && w != WantVarKey || slices.Contains(want[:i], w) {
			return fmt.Errorf("it wants %q, which isn't a secret, or asks for it twice", w)
		}
	}
	if len(want) == 0 {
		return errors.New("it doesn't say what it wants")
	}
	return nil
}

// seal encrypts the secrets so that only the TPM that recovered the session's
// secret can read them, and signs them so the node knows who they're from.
func (s *Server) seal(plain []byte, session *session, finish []byte) ([]byte, error) {
	transcript := transcript(session.begin, session.answer, finish)
	key, err := hkdf.Key(sha256.New, session.secret, transcript, answerInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// The key is new for every answer, so the nonce needn't be.
	sealed := gcm.Seal(nil, make([]byte, gcm.NonceSize()), plain, nil)
	digest := sha256.Sum256(slices.Concat([]byte(answerLabel), transcript, sealed))
	signature, err := s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign the answer: %w", err)
	}
	return json.Marshal(finishAnswer{Sealed: sealed, Signature: signature})
}

func transcript(messages ...[]byte) []byte {
	h := sha256.New()
	for _, m := range messages {
		_ = binary.Write(h, binary.BigEndian, uint64(len(m)))
		h.Write(m)
	}
	return h.Sum(nil)
}

func decode(body []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return fmt.Errorf("read the request: %w", err)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("read the request: there's more after it")
	}
	return nil
}
