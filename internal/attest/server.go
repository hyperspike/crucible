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
	beginLabel  = "crucible attest v1 begin\n"
	vouchLabel  = "crucible attest v1 vouch\n"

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
	// WantBootKey is a key that the node gave this server before, and can't
	// open its /var without.
	WantBootKey Secret = "bootKey"
	// WantVouch is this server's signature that the node attested, for a
	// control-plane node that the cluster's keys are asked of. It's no secret.
	WantVouch Secret = "vouch"
	// WantBackup is a token that uploads one snapshot of etcd, with the
	// SHA-256 and size that the request names, to a backup server.
	WantBackup Secret = "backup"
	// WantRestore is what downloads the snapshot of etcd that a seed
	// restores a cluster from, for the machine it restores onto.
	WantRestore Secret = "restore"
)

// Secrets is what a node is given: what it asked for, and nothing else.
type Secrets struct {
	JoinToken string `json:"joinToken,omitempty"`
	// VarKey is encrypted to the node's TPM already, so it's opaque here.
	VarKey []byte `json:"varKey,omitempty"`
	// BootKey is in no --secrets file: only BootKeys has them.
	BootKey []byte `json:"bootKey,omitempty"`
	// Vouch comes from the Server itself too.
	Vouch []byte `json:"vouch,omitempty"`
	// Backup is in no --secrets file either: only Backups give them.
	Backup string `json:"backup,omitempty"`
	// Restore comes from a Restore only.
	Restore *RestoreGrant `json:"restore,omitempty"`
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
	// Orders returns what an accepted machine is to do, which is nothing if it
	// has none, or ErrNotAccepted.
	Orders(ctx context.Context, machine Identity) (Orders, error)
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
	policies Policies
	makers   *Makers
	restore  *Restore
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
func New(machines Machines, key crypto.Signer, policies Policies, makers *Makers, log *slog.Logger) (*Server, error) {
	if public, ok := key.Public().(*ecdsa.PublicKey); !ok || public.Curve != elliptic.P256() {
		return nil, errors.New("the server's key isn't an ECDSA P-256 key")
	}
	if p, ok := policies.(Policy); ok {
		if err := p.validate(); err != nil {
			return nil, err
		}
	}
	return &Server{
		machines: machines, key: key, policies: policies, makers: makers, log: log,
		now: time.Now, sessions: map[string]*session{},
	}, nil
}

// PublicKey is the server's key as a machine config has it.
func (s *Server) PublicKey() (string, error) {
	der, err := x509.MarshalPKIXPublicKey(s.key.Public())
	return base64.StdEncoding.EncodeToString(der), err
}

// Restoring has the server give a snapshot to restore a cluster from, which
// Check has opened, to the machine whose config says to.
func (s *Server) Restoring(r *Restore) { s.restore = r }

// Register adds the server's endpoints to a mux.
func (s *Server) Register(mux *http.ServeMux) {
	s.RegisterNodes(mux)
	mux.HandleFunc("POST "+AnnounceBeginPath, s.handle(maxBegin, s.begin(announcing)))
	mux.HandleFunc("POST "+AnnounceFinishPath, s.handle(maxBegin, s.announce))
}

// RegisterNodes adds only the endpoints for nodes, and none for machines that
// want to become one.
func (s *Server) RegisterNodes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+BeginPath, s.handle(maxBegin, s.begin(attesting)))
	mux.HandleFunc("POST "+FinishPath, s.handle(maxFinish, s.finish))
	if s.restore != nil {
		s.restore.Register(mux)
	}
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
	// Nonce is 32 random bytes. Without it someone could replay an answer from
	// an earlier boot, and the machine would use that session's keys again, or
	// follow its orders.
	Nonce []byte `json:"nonce,omitempty"`
}

type beginAnswer struct {
	Session    string `json:"session"`
	Credential []byte `json:"credential"`
	Secret     []byte `json:"secret"`
	// Signature is how a node knows that it's talking to its site's server,
	// before it says anything that's secret. Anyone can make the rest, to a
	// session secret of their own. Only a node that attests gets it.
	Signature []byte `json:"signature,omitempty"`
}

func (s *Server) begin(purpose purpose) func(context.Context, []byte) (string, []byte, error) {
	return func(ctx context.Context, body []byte) (string, []byte, error) {
		var req beginRequest
		if err := decode(body, &req); err != nil {
			return "", nil, err
		}
		if purpose == attesting && len(req.Nonce) != 32 {
			return "", nil, errors.New("its nonce isn't 32 bytes")
		}
		digest := sha256.Sum256(req.EndorsementKey)
		machine := Identity{
			ID: hex.EncodeToString(digest[:]), EndorsementKey: req.EndorsementKey,
			EndorsementCertificate: req.EndorsementCertificate, AttestationKey: req.AttestationKey,
		}
		var unverified error
		machine.Certificate, machine.Issuer, unverified = s.makers.check(req.EndorsementKey, req.EndorsementCertificate)
		if unverified != nil && s.makers != nil {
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
		answer := beginAnswer{Session: token, Credential: credential, Secret: encrypted}
		if purpose == attesting {
			said := transcript(body, []byte(token), credential, encrypted)
			if answer.Signature, err = s.sign([]byte(beginLabel), said); err != nil {
				return machine.ID, nil, err
			}
		}
		session.answer, err = json.Marshal(answer) //nolint:gosec // the secret is encrypted to the TPM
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
	// BootKeyID says which boot key it wants.
	BootKeyID string `json:"bootKeyID,omitempty"`
	// GiveBootKey is a new boot key, encrypted with the session's secret.
	GiveBootKey []byte `json:"giveBootKey,omitempty"`
	// VouchNonce is from whoever wants to know that the node attests now.
	VouchNonce []byte `json:"vouchNonce,omitempty"`
	// Cluster is a NewCluster as JSON, as the bytes that the quote covers.
	Cluster []byte `json:"cluster,omitempty"`
	// BackupDigest and BackupSize are the SHA-256 and size of the snapshot
	// that the node wants to upload.
	BackupDigest []byte `json:"backupDigest,omitempty"`
	BackupSize   int64  `json:"backupSize,omitempty"`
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
	if err := req.checkWant(); err != nil {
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
	policy, err := s.policies.For(ctx, session.machine)
	if err != nil {
		return session.machine.ID, nil, err
	}
	if err := policy.validate(); err != nil {
		return session.machine.ID, nil, err
	}
	// A node uploads snapshots long after it closed PCR 14, which stops a pod
	// that gets root from asking for secrets in its name. An upload is no
	// secret: the token takes one snapshot, named for this machine, and root
	// on a control-plane node has etcd's data and the cluster's keys already.
	// So asking for that alone, the PCR may be closed.
	uploadOnly := slices.Equal(req.Want, []Secret{WantBackup})
	if err := policy.check(req.PCRs, req.EventLog, uploadOnly); err != nil {
		return session.machine.ID, nil, fmt.Errorf("what it booted: %w", err)
	}
	if len(req.Cluster) > 0 {
		if err := s.made(ctx, session.machine, req.Cluster); err != nil {
			return session.machine.ID, nil, fmt.Errorf("the cluster it makes: %w", err)
		}
	}
	// Asked again, because it may have been dropped in the meantime.
	secrets, err := s.secrets(ctx, session, &req)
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

func (s *Server) secrets(ctx context.Context, session *session, req *finishRequest) (*Secrets, error) {
	if err := s.machines.Accepted(ctx, session.machine); err != nil {
		return nil, err
	}
	out := &Secrets{}
	if slices.Contains(req.Want, WantVouch) {
		var err error
		if out.Vouch, err = s.sign([]byte(vouchLabel), []byte(session.machine.ID), req.VouchNonce); err != nil {
			return nil, err
		}
	}
	others := slices.DeleteFunc(slices.Clone(req.Want), func(w Secret) bool {
		return w == WantBootKey || w == WantVouch || w == WantBackup || w == WantRestore
	})
	if slices.Contains(req.Want, WantRestore) {
		if s.restore == nil {
			return nil, errors.New("this server has no snapshot to restore from")
		}
		var err error
		if out.Restore, err = s.restore.Grant(ctx, session.machine); err != nil {
			return nil, err
		}
	}
	if slices.Contains(req.Want, WantBackup) {
		backups, ok := s.machines.(Backups)
		if !ok {
			return nil, errors.New("this server keeps no backups")
		}
		var err error
		if out.Backup, err = backups.Upload(ctx, session.machine, [32]byte(req.BackupDigest), req.BackupSize); err != nil {
			return nil, err
		}
	}
	if slices.Contains(req.Want, WantBootKey) || len(req.GiveBootKey) > 0 {
		keys, ok := s.machines.(BootKeys)
		if !ok {
			return nil, errors.New("this server keeps no boot keys")
		}
		if err := bootKeys(ctx, keys, session, req, out); err != nil {
			return nil, err
		}
	}
	if len(others) == 0 {
		return out, nil
	}
	rest, err := s.machines.Secrets(ctx, session.machine, others)
	if err != nil {
		return nil, err
	}
	out.JoinToken, out.VarKey = rest.JoinToken, rest.VarKey
	return out, nil
}

func (r *finishRequest) checkWant() error {
	want := r.Want
	if slices.Contains(want, WantBootKey) != bootKeyID.MatchString(r.BootKeyID) {
		return errors.New("a boot key and the ID of one go together")
	}
	if slices.Contains(want, WantVouch) != (len(r.VouchNonce) > 0) || len(r.VouchNonce) > 0 && len(r.VouchNonce) != 32 {
		return errors.New("to be vouched for takes a nonce of 32 bytes")
	}
	if slices.Contains(want, WantBackup) != (len(r.BackupDigest) > 0) ||
		len(r.BackupDigest) > 0 && (len(r.BackupDigest) != sha256.Size || r.BackupSize <= 0) {
		return errors.New("an upload takes the SHA-256 and the size of what's uploaded")
	}
	known := []Secret{WantJoinToken, WantVarKey, WantBootKey, WantVouch, WantBackup, WantRestore}
	for i, w := range want {
		if !slices.Contains(known, w) || slices.Contains(want[:i], w) {
			return fmt.Errorf("it wants %q, which isn't a secret, or asks for it twice", w)
		}
	}
	if len(want) == 0 && len(r.GiveBootKey) == 0 {
		return errors.New("it doesn't say what it wants")
	}
	return nil
}

// seal encrypts the secrets so that only the TPM that recovered the session's
// secret can read them, and signs them so the node knows who they're from.
func (s *Server) seal(plain []byte, session *session, finish []byte) ([]byte, error) {
	transcript := transcript(session.begin, session.answer, finish)
	gcm, err := session.cipher(transcript, answerInfo)
	if err != nil {
		return nil, err
	}
	// The key is new for every answer, so the nonce needn't be.
	sealed := gcm.Seal(nil, make([]byte, gcm.NonceSize()), plain, nil) //nolint:gosec // see above
	signature, err := s.sign([]byte(answerLabel), transcript, sealed)
	if err != nil {
		return nil, err
	}
	return json.Marshal(finishAnswer{Sealed: sealed, Signature: signature})
}

func (s *Server) sign(parts ...[]byte) ([]byte, error) {
	digest := sha256.Sum256(slices.Concat(parts...))
	signature, err := s.key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign the answer: %w", err)
	}
	return signature, nil
}

// cipher has a key for one message of this session, so the message's nonce can
// be fixed.
func (s *session) cipher(transcript []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, s.secret, transcript, info, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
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
