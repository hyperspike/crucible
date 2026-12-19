package attest

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"hyperspike.io/crucible/internal/backup"
	"hyperspike.io/crucible/pkg/machineconfig"
)

const (
	// RestorePath, then the token from an attestation, sends the snapshot
	// to restore with GET.
	RestorePath = "/v1/restore/"

	// restoreTime is how long a token works.
	restoreTime = 30 * time.Minute
	// RestoreChunk is the most a chunk of the stream holds.
	RestoreChunk = 1 << 20
	// Of all machines together. There's one to restore onto, which may try
	// again.
	maxRestores = 16
)

// Restores is a Machines that gives a snapshot of etcd to the machine that
// restores a cluster from it.
type Restores interface {
	// Grant returns what downloads the snapshot, for an attested machine.
	Grant(ctx context.Context, machine Identity) (*RestoreGrant, error)
}

// RestoreGrant is what a node gets to download the snapshot with.
type RestoreGrant struct {
	// Token is for one GET of RestorePath.
	Token string `json:"token"`
	// Key, 32 bytes, encrypts what that sends.
	Key []byte `json:"key"`
}

// Restore is the snapshot that a seed restores a cluster from
// (docs/self-managed.md, "Restoring"), sealed to the seed's key by
// `crucible backup open`. It goes only to a machine whose signed config says
// to restore a cluster whose CA is the snapshot's.
type Restore struct {
	// Snapshot is the file.
	Snapshot string
	// Key is the seed's, which opens it.
	Key hpke.PrivateKey
	// Machines is the directory of signed machine configs, <machine ID>.json,
	// and Site the key that signs them.
	Machines string
	Site     *ecdsa.PublicKey
	Log      *slog.Logger
	Now      func() time.Time

	header *backup.Header
	mu     sync.Mutex
	grants map[string]*grant
}

type grant struct {
	machine string
	key     []byte
	expires time.Time
}

// What Restore needs of a machine's config.
type restoreConfig struct {
	Kubeadm struct {
		Action     string `json:"action"`
		CACertHash string `json:"caCertHash"`
	} `json:"kubeadm"`
}

// Check opens the whole snapshot once, so that one that's damaged, or
// sealed to another key, is found before any machine waits for it. It
// returns its header.
func (r *Restore) Check() (*backup.Header, error) {
	f, err := os.Open(r.Snapshot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h, plain, err := backup.Open(f, r.Key)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", r.Snapshot, err)
	}
	if _, err := backup.ReadKeys(plain); err != nil {
		return nil, fmt.Errorf("%s: %w", r.Snapshot, err)
	}
	if _, err := io.Copy(io.Discard, plain); err != nil {
		return nil, fmt.Errorf("%s: %w", r.Snapshot, err)
	}
	r.header = h
	return h, nil
}

func (r *Restore) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Grant implements Restores.
func (r *Restore) Grant(_ context.Context, machine Identity) (*RestoreGrant, error) {
	if r.header == nil {
		return nil, errors.New("the snapshot hasn't been checked")
	}
	if !machineID.MatchString(machine.ID) {
		return nil, errors.New("the machine's ID is malformed")
	}
	raw, err := os.ReadFile(filepath.Join(r.Machines, machine.ID+".json")) //nolint:gosec // the ID is only hex digits
	if err != nil {
		return nil, fmt.Errorf("its machine config: %w", err)
	}
	signed, err := machineconfig.Verify(r.Site, raw)
	if err != nil {
		return nil, fmt.Errorf("its machine config: %w", err)
	}
	if signed.Machine != machine.ID {
		return nil, errors.New("its machine config is another machine's")
	}
	var c restoreConfig
	if err := json.Unmarshal(signed.Config, &c); err != nil {
		return nil, fmt.Errorf("its machine config: %w", err)
	}
	if c.Kubeadm.Action != "Restore" {
		return nil, errors.New("its machine config doesn't say to restore a cluster")
	}
	if c.Kubeadm.CACertHash != r.header.CAHash {
		return nil, fmt.Errorf("its machine config restores the cluster whose CA is %s, and the snapshot's is %s",
			c.Kubeadm.CACertHash, r.header.CAHash)
	}
	g := &grant{machine: machine.ID, key: make([]byte, 32), expires: r.now().Add(restoreTime)}
	_, _ = rand.Read(g.key) // never fails
	token := rand.Text()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.grants == nil {
		r.grants = map[string]*grant{}
	}
	for t, old := range r.grants {
		if r.now().After(old.expires) {
			delete(r.grants, t)
		}
	}
	if len(r.grants) >= maxRestores {
		return nil, errors.New("too many restores are under way")
	}
	r.grants[token] = g
	return &RestoreGrant{Token: token, Key: g.key}, nil
}

func (r *Restore) take(token string) (*grant, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g, ok := r.grants[token]
	delete(r.grants, token)
	if !ok || r.now().After(g.expires) {
		return nil, errors.New("there's no such restore, or its time has run out")
	}
	return g, nil
}

// Register adds the download to a mux.
func (r *Restore) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET "+RestorePath+"{token}", func(w http.ResponseWriter, req *http.Request) {
		log := r.Log.With("path", RestorePath, "from", req.RemoteAddr)
		g, err := r.take(req.PathValue("token"))
		if err != nil {
			log.Warn("refused a restore", "error", err)
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		log = log.With("machine", g.machine)
		f, err := os.Open(r.Snapshot)
		if err != nil {
			log.Error("can't open the snapshot", "error", err)
			http.Error(w, "can't open the snapshot", http.StatusInternalServerError)
			return
		}
		defer func() { _ = f.Close() }()
		_, plain, err := backup.Open(f, r.Key)
		if err != nil {
			log.Error("can't open the snapshot", "error", err)
			http.Error(w, "can't open the snapshot", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		out := bufio.NewWriter(w)
		// A node finds a stream that stops before its last chunk cut short.
		if err := EncryptRestore(out, plain, g.key); err != nil {
			log.Error("the snapshot stopped", "error", err)
			return
		}
		if err := out.Flush(); err != nil {
			log.Warn("the snapshot stopped", "error", err)
			return
		}
		log.Info("sent the snapshot to restore from")
	})
}

// EncryptRestore writes what it reads in chunks of AES-256-GCM, each with
// its length, 4 bytes big-endian, in front. A chunk's nonce is 4 zero bytes
// and its number, 8 bytes big-endian, counted from 0, and its additional
// data a byte that's 1 for the last and 0 for the others, so a stream can't
// be cut short or put together from others without the node finding out.
// The last may be empty.
func EncryptRestore(w io.Writer, r io.Reader, key []byte) error {
	gcm, err := restoreCipher(key)
	if err != nil {
		return err
	}
	in := bufio.NewReaderSize(r, RestoreChunk)
	buf := make([]byte, RestoreChunk)
	for n := uint64(0); ; n++ {
		read, err := io.ReadFull(in, buf)
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			return err
		}
		last := err != nil
		if !last {
			// A full chunk is the last only if nothing follows it.
			_, peek := in.Peek(1)
			last = errors.Is(peek, io.EOF)
			if peek != nil && !last {
				return peek
			}
		}
		sealed := gcm.Seal(nil, restoreNonce(n), buf[:read], restoreAAD(last))
		if _, err := w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))); err != nil { //nolint:gosec // at most a chunk and a tag
			return err
		}
		if _, err := w.Write(sealed); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}

// DecryptRestore reads what EncryptRestore wrote, as a node does, for the
// tests.
func DecryptRestore(w io.Writer, r io.Reader, key []byte) error {
	gcm, err := restoreCipher(key)
	if err != nil {
		return err
	}
	in := bufio.NewReader(r)
	for n := uint64(0); ; n++ {
		var size [4]byte
		if _, err := io.ReadFull(in, size[:]); err != nil {
			return errors.New("the stream is cut short")
		}
		sealed := make([]byte, binary.BigEndian.Uint32(size[:]))
		if len(sealed) > RestoreChunk+gcm.Overhead() {
			return errors.New("a chunk is too large")
		}
		if _, err := io.ReadFull(in, sealed); err != nil {
			return errors.New("the stream is cut short")
		}
		_, peek := in.Peek(1)
		last := errors.Is(peek, io.EOF)
		plain, err := gcm.Open(nil, restoreNonce(n), sealed, restoreAAD(last))
		if err != nil {
			return errors.New("the stream is damaged, or cut short")
		}
		if _, err := w.Write(plain); err != nil {
			return err
		}
		if last {
			return nil
		}
	}
}

func restoreCipher(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("the key isn't 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func restoreNonce(n uint64) []byte { return binary.BigEndian.AppendUint64(make([]byte, 4), n) }

func restoreAAD(last bool) []byte {
	if last {
		return []byte{1}
	}
	return []byte{0}
}
