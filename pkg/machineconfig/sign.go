// Package machineconfig signs the machine configs of self-managed nodes.
//
// A node takes a config only if its site signed it, it names that machine,
// and it's newer than the last one. node/crates/trust is the other half.
package machineconfig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// PayloadType is what a signature covers besides the config, so that a
// signature made for something else can't pass for one of a machine config.
const PayloadType = "application/vnd.crucible.machine-config.v1+json"

// Envelope is a DSSE envelope (github.com/secure-systems-lab/dsse).
type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     []byte      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

// Signature is an ECDSA P-256 signature in ASN.1, with the key that made it.
type Signature struct {
	// KeyID is the site's public key, as DER-encoded SubjectPublicKeyInfo.
	KeyID []byte `json:"keyid"`
	Sig   []byte `json:"sig"`
}

type payload struct {
	Machine string          `json:"machine"`
	Serial  uint64          `json:"serial"`
	Config  json.RawMessage `json:"config"`
}

// Sign signs a machine config with the site's key, which may be in an HSM or
// a KMS. The machine is the SHA-256 of its TPM's endorsement key, in hex. A
// machine never takes a config with a lower serial than its last one, or a
// different config with the same serial.
func Sign(site crypto.Signer, machine string, serial uint64, config any) ([]byte, error) {
	public, ok := site.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return nil, errors.New("the site key isn't an ECDSA P-256 key")
	}
	if id, err := hex.DecodeString(machine); err != nil || len(id) != sha256.Size || hex.EncodeToString(id) != machine {
		return nil, fmt.Errorf("machine %q isn't a SHA-256 in lower-case hex", machine)
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return nil, fmt.Errorf("encode the machine config: %w", err)
	}
	body, err := json.Marshal(payload{Machine: machine, Serial: serial, Config: raw})
	if err != nil {
		return nil, fmt.Errorf("encode the payload: %w", err)
	}
	keyID, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return nil, fmt.Errorf("encode the site's public key: %w", err)
	}
	digest := sha256.Sum256(signedBytes(body))
	sig, err := site.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign the machine config: %w", err)
	}
	return json.Marshal(Envelope{
		PayloadType: PayloadType,
		Payload:     body,
		Signatures:  []Signature{{KeyID: keyID, Sig: sig}},
	})
}

// signedBytes is DSSE's pre-authentication encoding.
func signedBytes(body []byte) []byte {
	return append(fmt.Appendf(nil, "DSSEv1 %d %s %d ", len(PayloadType), PayloadType, len(body)), body...)
}

// Config is a machine config whose signature checked out.
type Config struct {
	// Machine is the SHA-256 of the machine's endorsement key, in hex.
	Machine string
	Serial  uint64
	// Config is the config itself, as JSON.
	Config json.RawMessage
}

// Verify checks that the site's key signed a machine config, and returns
// it. A node checks more (that the config is for it, and newer than its
// last); this is for servers that read configs, such as a site's DHCP
// server, and must not act on one that someone else wrote.
func Verify(site *ecdsa.PublicKey, envelope []byte) (*Config, error) {
	var e Envelope
	if err := json.Unmarshal(envelope, &e); err != nil {
		return nil, fmt.Errorf("decode the envelope: %w", err)
	}
	if e.PayloadType != PayloadType {
		return nil, fmt.Errorf("it's a %q, not a machine config", e.PayloadType)
	}
	digest := sha256.Sum256(signedBytes(e.Payload))
	signed := false
	for _, s := range e.Signatures {
		if ecdsa.VerifyASN1(site, digest[:], s.Sig) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, errors.New("the site's key didn't sign it")
	}
	var p payload
	if err := json.Unmarshal(e.Payload, &p); err != nil {
		return nil, fmt.Errorf("decode the payload: %w", err)
	}
	return &Config{Machine: p.Machine, Serial: p.Serial, Config: p.Config}, nil
}
