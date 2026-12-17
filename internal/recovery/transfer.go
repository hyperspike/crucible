package recovery

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"hyperspike.io/crucible/internal/attest"
)

// node/crates/recovery reads what this starts.
const transferMagic = "crucible-transfer 1\n"

// Target is the TPM that gets a disk's key, as the machine announced it.
type Target struct {
	// EndorsementKey is a TPMT_PUBLIC. Its SHA-256 is the machine's ID.
	EndorsementKey []byte
	// AttestationKey is a TPMT_PUBLIC. The TPM decrypts only for a caller that
	// has loaded this key, and it makes the same one at every boot.
	AttestationKey []byte
}

// Machine is the ID of the machine with this TPM.
func (t Target) Machine() string {
	sum := sha256.Sum256(t.EndorsementKey)
	return hex.EncodeToString(sum[:])
}

// Transfer opens the record and encrypts the disk's key to another TPM. The
// TPM decrypts it whatever the machine booted, so the result goes only to a
// machine that has attested.
func (r *Record) Transfer(k *Key, to Target) ([]byte, error) {
	if to.Machine() == r.Machine {
		return nil, errors.New("the disk is from that machine already")
	}
	disk, err := r.Open(k)
	if err != nil {
		return nil, err
	}
	defer clear(disk)
	_, name, err := attest.AttestationKey(to.AttestationKey)
	if err != nil {
		return nil, fmt.Errorf("the new machine's attestation key: %w", err)
	}
	// A credential has room for 32 bytes, half of the disk's key.
	wrapping := make([]byte, 32)
	_, _ = rand.Read(wrapping) // never fails
	defer clear(wrapping)
	credential, secret, err := attest.MakeCredential(to.EndorsementKey, name, wrapping)
	if err != nil {
		return nil, fmt.Errorf("the new machine's endorsement key: %w", err)
	}
	head := slices.Concat([]byte(transferMagic), []byte(r.Machine), []byte(to.Machine()), credential, secret)
	return wrap(wrapping, head, disk)
}

// wrap appends the disk's key to the head, encrypted and bound to it. Each
// wrapping key is used once, so the nonce can be zero.
func wrap(wrapping, head, disk []byte) ([]byte, error) {
	block, err := aes.NewCipher(wrapping)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(slices.Clone(head), make([]byte, gcm.NonceSize()), disk, head), nil //nolint:gosec // each key is used once
}
