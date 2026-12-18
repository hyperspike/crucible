// Package recovery opens a node's /var without its TPM. Each node seals its
// disk's key to the site's recovery key, whose private half is kept offline,
// and leaves it at the start of /var's partition (node/crates/recovery).
package recovery

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	publicKeyPrefix  = "crucible-recovery-public-1:"
	privateKeyPrefix = "crucible-recovery-private-1:"

	// What node/crates/recovery writes, and where in the partition.
	recordOffset = 4096
	recordSize   = 4096
	magic        = "crucible-recovery 1\n"
	info         = "crucible var recovery 1\n"
	machineSize  = 2 * sha256.Size
	headSize     = len(magic) + machineSize + sha256.Size
	// An ML-KEM-768 ciphertext and an X25519 public key, then the two halves
	// of an AES-256 XTS key and a tag.
	sealedSize = 1088 + 32 + KeySize + 16

	// KeySize is the size of a disk's key.
	KeySize = 64
	// DataOffset is where the encrypted filesystem starts in the partition,
	// in sectors of 512 bytes.
	DataOffset = 32768
)

// The suite of pkg/seed: hybrid, as a disk copied today can wait for a
// quantum computer.
var (
	kem  = hpke.MLKEM768X25519()
	kdf  = hpke.HKDFSHA256()
	aead = hpke.ChaCha20Poly1305()
)

// Key is a site's recovery key. It opens the disk of every node whose
// machine config has its public half.
type Key struct{ k hpke.PrivateKey }

// GenerateKey makes a recovery key.
func GenerateKey() (*Key, error) {
	k, err := kem.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &Key{k}, nil
}

// ParseKey reads a private key in the form Private writes.
func ParseKey(s string) (*Key, error) {
	encoded, ok := strings.CutPrefix(strings.TrimSpace(s), privateKeyPrefix)
	if !ok {
		return nil, errors.New("not a crucible recovery private key")
	}
	b, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("the recovery private key isn't valid base64")
	}
	k, err := kem.NewPrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("recovery private key: %w", err)
	}
	return &Key{k}, nil
}

// Private encodes the private key. Keep it offline.
func (k *Key) Private() (string, error) {
	b, err := k.k.Bytes()
	if err != nil {
		return "", err
	}
	return privateKeyPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// HPKE is the key itself, which also opens etcd's snapshots
// (internal/backup).
func (k *Key) HPKE() hpke.PrivateKey { return k.k }

// Public encodes the public key, for recoveryKey in machine configs.
func (k *Key) Public() string {
	return publicKeyPrefix + base64.RawURLEncoding.EncodeToString(k.k.PublicKey().Bytes())
}

// Record is a disk's key, sealed to a recovery key.
type Record struct {
	// Machine is the ID of the machine that made the disk.
	Machine string
	raw     []byte
}

// ReadRecord finds the record in /var's partition, or in an image of it.
func ReadRecord(partition io.ReaderAt) (*Record, error) {
	raw := make([]byte, recordSize)
	if _, err := partition.ReadAt(raw, recordOffset); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return ParseRecord(raw)
}

// ParseRecord reads a record as it is in the partition.
func ParseRecord(raw []byte) (*Record, error) {
	if len(raw) != recordSize || !bytes.HasPrefix(raw, []byte(magic)) {
		return nil, errors.New("there's no recovery record: it isn't the crucible-var partition of a node, " +
			"or the node's machine config had no recoveryKey")
	}
	return &Record{Machine: string(raw[len(magic) : len(magic)+machineSize]), raw: raw[:headSize+sealedSize]}, nil
}

// Open returns the disk's key.
func (r *Record) Open(k *Key) ([]byte, error) {
	head, sealed := r.raw[:headSize], r.raw[headSize:]
	if hash := sha256.Sum256(k.k.PublicKey().Bytes()); !bytes.Equal(hash[:], head[len(magic)+machineSize:]) {
		return nil, errors.New("the disk's key is sealed to another recovery key")
	}
	encapsulated, ciphertext := sealed[:len(sealed)-KeySize-16], sealed[len(sealed)-KeySize-16:]
	recipient, err := hpke.NewRecipient(encapsulated, k.k, kdf, aead, []byte(info))
	if err != nil {
		return nil, fmt.Errorf("the recovery record is damaged: %w", err)
	}
	key, err := recipient.Open(head, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("the recovery record is damaged: %w", err)
	}
	return key, nil
}
