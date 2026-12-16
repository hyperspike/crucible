package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/google/go-tpm/tpm2"
)

// A quote covers the PCRs of the firmware, 0 to 7, and the one the node's agent
// records its site in, which comes last.
const (
	firmwarePCRs = 8
	sitePCR      = 14
	quotedPCRs   = firmwarePCRs + 1
)

// quoted is the same as a TPMS_PCR_SELECTION has it.
var quoted = []byte{0xff, 1 << (sitePCR - 8), 0}

// parse reads a TPM structure, and refuses one that has more to it than the
// parser saw.
func parse[T tpm2.Marshallable, P interface {
	*T
	tpm2.Unmarshallable
}](raw []byte) (*T, error) {
	v, err := tpm2.Unmarshal[T, P](raw)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(tpm2.Marshal(*v), raw) {
		return nil, errors.New("it isn't in the TPM's own form")
	}
	return v, nil
}

// MakeCredential encrypts a secret so that only the TPM with this endorsement
// key can recover it, and only if it holds the key with this name too.
func MakeCredential(endorsementKey, name, secret []byte) (credential, encrypted []byte, err error) {
	ek, err := parse[tpm2.TPMTPublic](endorsementKey)
	if err != nil {
		return nil, nil, err
	}
	// In any other key the TPM might recover secrets for the wrong caller.
	blank := *ek
	blank.Unique = tpm2.ECCEKTemplate.Unique
	if !bytes.Equal(tpm2.Marshal(blank), tpm2.Marshal(tpm2.ECCEKTemplate)) {
		return nil, nil, errors.New("it isn't made from template L-2")
	}
	// This also checks that its point is on the curve.
	key, err := tpm2.ImportEncapsulationKey(ek)
	if err != nil {
		return nil, nil, err
	}
	id, seed, err := tpm2.CreateCredential(rand.Reader, key, name, secret)
	if err != nil {
		return nil, nil, err
	}
	// The TPM takes both with their length in front.
	return tpm2.Marshal(tpm2.TPM2BData{Buffer: id}), tpm2.Marshal(tpm2.TPM2BData{Buffer: seed}), nil
}

// AttestationKey returns a key and its name, if it's one that signs only what
// the TPM itself says.
func AttestationKey(raw []byte) (*ecdsa.PublicKey, []byte, error) {
	public, err := parse[tpm2.TPMTPublic](raw)
	if err != nil {
		return nil, nil, err
	}
	if public.Type != tpm2.TPMAlgECC || public.NameAlg != tpm2.TPMAlgSHA256 {
		return nil, nil, errors.New("it isn't an ECC key named with SHA-256")
	}
	// Restricted is what keeps it from signing a quote someone made up.
	a := public.ObjectAttributes
	if !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.Restricted || !a.SignEncrypt || a.Decrypt {
		return nil, nil, errors.New("it isn't a restricted signing key that never leaves its TPM")
	}
	detail, err := public.Parameters.ECCDetail()
	if err != nil {
		return nil, nil, err
	}
	if detail.CurveID != tpm2.TPMECCNistP256 || detail.Scheme.Scheme != tpm2.TPMAlgECDSA {
		return nil, nil, errors.New("it isn't a P-256 key for ECDSA")
	}
	scheme, err := detail.Scheme.Details.ECDSA()
	if err != nil {
		return nil, nil, err
	}
	if scheme.HashAlg != tpm2.TPMAlgSHA256 {
		return nil, nil, errors.New("it doesn't sign with SHA-256")
	}
	key, err := tpm2.Pub(*public)
	if err != nil {
		return nil, nil, err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, errors.New("it isn't an ECDSA key")
	}
	if _, err := ec.ECDH(); err != nil {
		return nil, nil, err // its point isn't on the curve
	}
	name, err := tpm2.ObjectName(public)
	if err != nil {
		return nil, nil, err
	}
	return ec, name.Buffer, nil
}

// checkQuote checks that the key's TPM vouches for these PCRs, now.
func checkQuote(key *ecdsa.PublicKey, quote, signature, fresh []byte, pcrs [][]byte) error {
	sig, err := parse[tpm2.TPMTSignature](signature)
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	ec, err := sig.Signature.ECDSA()
	if err != nil {
		return fmt.Errorf("signature: %w", err)
	}
	digest := sha256.Sum256(quote)
	r, s := new(big.Int).SetBytes(ec.SignatureR.Buffer), new(big.Int).SetBytes(ec.SignatureS.Buffer)
	if ec.Hash != tpm2.TPMAlgSHA256 || !ecdsa.Verify(key, digest[:], r, s) {
		return errors.New("it isn't signed by the attestation key")
	}
	attest, err := parse[tpm2.TPMSAttest](quote)
	if err != nil {
		return err
	}
	if attest.Magic != tpm2.TPMGeneratedValue || attest.Type != tpm2.TPMSTAttestQuote {
		return errors.New("it isn't a quote")
	}
	if !bytes.Equal(attest.ExtraData.Buffer, fresh) {
		return errors.New("it was made for another exchange")
	}
	info, err := attest.Attested.Quote()
	if err != nil {
		return err
	}
	all := info.PCRSelect.PCRSelections
	if len(all) != 1 || all[0].Hash != tpm2.TPMAlgSHA256 || !bytes.Equal(all[0].PCRSelect, quoted) {
		return errors.New("it doesn't cover exactly PCRs 0 to 7 and 14")
	}
	if len(pcrs) != quotedPCRs || slices.ContainsFunc(pcrs, func(p []byte) bool { return len(p) != sha256.Size }) {
		return errors.New("there aren't nine PCR values")
	}
	if digest := sha256.Sum256(slices.Concat(pcrs...)); !bytes.Equal(digest[:], info.PCRDigest.Buffer) {
		return errors.New("the PCR values aren't the ones it covers")
	}
	return nil
}
