// Package backup reads and writes etcd's snapshots as crucible keeps them:
// sealed with HPKE to a recovery key, in chunks, with a header in the clear
// that says whose they are (docs/self-managed.md, "Backup and restore").
// node/crates/recovery/src/backup.rs writes them on the nodes, so the two
// have to agree on the format, which is described there.
package backup

import (
	"bufio"
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

const (
	magic = "crucible-backup 1\n"
	info  = "crucible backup 1\n"
	// Chunk is the most a chunk holds before it's sealed.
	Chunk = 1 << 20
	// MaxHeader is the most a header may be.
	MaxHeader = 64 << 10
	// The ChaCha20-Poly1305 tag.
	tagSize = 16
	// encapsulatedSize is an ML-KEM-768 ciphertext and an X25519 public key.
	encapsulatedSize = 1088 + 32
	// MaxKeys is the most the cluster's keys may be, in front of etcd's data.
	MaxKeys = 1 << 20
)

// The suite of internal/recovery and pkg/seed.
var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.ChaCha20Poly1305()
)

// Header says whose snapshot it is. It's in the clear, so a snapshot can be
// listed without the key that opens it, and can't be changed without it
// failing to open.
type Header struct {
	// Cluster is the name of the Cluster object that ordered it.
	Cluster string `json:"cluster"`
	// Node and Machine took it.
	Node    string `json:"node"`
	Machine string `json:"machine,omitempty"`
	// ID is the order's.
	ID   string    `json:"id"`
	Time time.Time `json:"time"`
	// Revision is etcd's just before the snapshot: it has at least this one.
	Revision int64 `json:"revision,omitempty"`
	// CAHash is the cluster's CA, as in kubeadm's caCertHashes.
	CAHash string `json:"caHash"`
}

// ReadHeader reads only a snapshot's header, and the hash of the public key
// it's sealed to.
func ReadHeader(r io.Reader) (*Header, [32]byte, error) {
	h, _, sealedTo, err := readHead(r)
	return h, sealedTo, err
}

func readHead(r io.Reader) (h *Header, head []byte, sealedTo [32]byte, err error) {
	start := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, start); err != nil {
		return nil, nil, sealedTo, fmt.Errorf("not a crucible backup: %w", err)
	}
	if !bytes.HasPrefix(start, []byte(magic)) {
		return nil, nil, sealedTo, errors.New("not a crucible backup")
	}
	n := binary.BigEndian.Uint32(start[len(magic):])
	if n > MaxHeader {
		return nil, nil, sealedTo, errors.New("the backup's header is too long")
	}
	head = make([]byte, len(start)+int(n)+sha256.Size)
	copy(head, start)
	if _, err := io.ReadFull(r, head[len(start):]); err != nil {
		return nil, nil, sealedTo, fmt.Errorf("the backup is cut short: %w", err)
	}
	h = &Header{}
	if err := json.Unmarshal(head[len(start):len(start)+int(n)], h); err != nil {
		return nil, nil, sealedTo, fmt.Errorf("the backup's header: %w", err)
	}
	copy(sealedTo[:], head[len(head)-sha256.Size:])
	return h, head, sealedTo, nil
}

// Open starts to read a snapshot sealed to key. What the reader returns has
// been checked, but the snapshot is whole only once it returns io.EOF: a
// snapshot that's cut short ends with an error.
func Open(r io.Reader, key hpke.PrivateKey) (*Header, io.Reader, error) {
	br := bufio.NewReader(r)
	h, head, sealedTo, err := readHead(br)
	if err != nil {
		return nil, nil, err
	}
	if sealedTo != sha256.Sum256(key.PublicKey().Bytes()) {
		return nil, nil, errors.New("the backup is sealed to another key")
	}
	encapsulated := make([]byte, encapsulatedSize)
	if _, err := io.ReadFull(br, encapsulated); err != nil {
		return nil, nil, fmt.Errorf("the backup is cut short: %w", err)
	}
	recipient, err := hpke.NewRecipient(encapsulated, key, kdf, aead, []byte(info))
	if err != nil {
		return nil, nil, fmt.Errorf("the backup is damaged: %w", err)
	}
	return h, &opener{r: br, recipient: recipient, bound: sha256.Sum256(head)}, nil
}

type opener struct {
	r         *bufio.Reader
	recipient *hpke.Recipient
	bound     [32]byte
	plain     []byte
	done      bool
}

func (o *opener) Read(p []byte) (int, error) {
	for len(o.plain) == 0 {
		if o.done {
			return 0, io.EOF
		}
		if err := o.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, o.plain)
	o.plain = o.plain[n:]
	return n, nil
}

func (o *opener) next() error {
	var size [4]byte
	if _, err := io.ReadFull(o.r, size[:]); err != nil {
		return fmt.Errorf("the backup is cut short: %w", io.ErrUnexpectedEOF)
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < tagSize || n > Chunk+tagSize {
		return errors.New("the backup is damaged: a chunk has the wrong size")
	}
	sealed := make([]byte, n)
	if _, err := io.ReadFull(o.r, sealed); err != nil {
		return fmt.Errorf("the backup is cut short: %w", io.ErrUnexpectedEOF)
	}
	// Whether it's the last is known only from what follows it.
	_, err := o.r.Peek(1)
	last := errors.Is(err, io.EOF)
	if err != nil && !last {
		return err
	}
	aad := append([]byte{0}, o.bound[:]...)
	if last {
		aad[0] = 1
	}
	plain, err := o.recipient.Open(aad, sealed)
	if err != nil {
		return errors.New("the backup is damaged, or was changed")
	}
	o.plain, o.done = plain, last
	return nil
}

// Seal starts to write a snapshot sealed to key. Close seals the rest, and
// has to be called, or the snapshot won't open.
func Seal(w io.Writer, key hpke.PublicKey, h *Header) (io.WriteCloser, error) {
	header, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if len(header) > MaxHeader {
		return nil, errors.New("the backup's header is too long")
	}
	head := []byte(magic)
	head = binary.BigEndian.AppendUint32(head, uint32(len(header))) //nolint:gosec // at most MaxHeader
	head = append(head, header...)
	sealedTo := sha256.Sum256(key.Bytes())
	head = append(head, sealedTo[:]...)
	encapsulated, sender, err := hpke.NewSender(key, kdf, aead, []byte(info))
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append(head, encapsulated...)); err != nil {
		return nil, err
	}
	return &sealer{w: w, sender: sender, bound: sha256.Sum256(head)}, nil
}

type sealer struct {
	w      io.Writer
	sender *hpke.Sender
	bound  [32]byte
	buf    []byte
	closed bool
}

func (s *sealer) Write(p []byte) (int, error) {
	if s.closed {
		return 0, errors.New("the backup is closed")
	}
	s.buf = append(s.buf, p...)
	// Only a full chunk with more after it: the last one is Close's.
	for len(s.buf) > Chunk {
		if err := s.seal(Chunk, false); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (s *sealer) seal(n int, last bool) error {
	aad := append([]byte{0}, s.bound[:]...)
	if last {
		aad[0] = 1
	}
	sealed, err := s.sender.Seal(aad, s.buf[:n])
	if err != nil {
		return err
	}
	if _, err := s.w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(sealed)))); err != nil { //nolint:gosec // at most Chunk and a tag
		return err
	}
	if _, err := s.w.Write(sealed); err != nil {
		return err
	}
	s.buf = s.buf[n:]
	return nil
}

func (s *sealer) Close() error {
	if s.closed {
		return nil
	}
	s.closed = true
	return s.seal(len(s.buf), true)
}

// Reseal opens a snapshot with one key and seals it to another, as it reads
// it: what's in it is never whole in memory, and never on a disk in the
// clear. The header stays as it was.
func Reseal(w io.Writer, r io.Reader, from hpke.PrivateKey, to hpke.PublicKey) (*Header, error) {
	h, plain, err := Open(r, from)
	if err != nil {
		return nil, err
	}
	out, err := Seal(w, to, h)
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(out, plain); err != nil {
		return nil, err
	}
	return h, out.Close()
}

// ReadKeys reads the cluster's keys, which come first in an opened snapshot:
// the files of /etc/kubernetes/pki that every control-plane node has the
// same of, by name. etcd's snapshot follows them.
func ReadKeys(plain io.Reader) (map[string]string, error) {
	var size [4]byte
	if _, err := io.ReadFull(plain, size[:]); err != nil {
		return nil, fmt.Errorf("the backup has no keys: %w", err)
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > MaxKeys {
		return nil, errors.New("the backup's keys are too long")
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(plain, raw); err != nil {
		return nil, fmt.Errorf("the backup's keys are cut short: %w", err)
	}
	keys := map[string]string{}
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, fmt.Errorf("the backup's keys: %w", err)
	}
	return keys, nil
}
