package attest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"

	eventlog "github.com/google/go-attestation/attest"
)

// Event types, from the TCG's "PC Client Platform Firmware Profile".
const (
	evSeparator              = 0x4
	evEFIBootServicesProgram = 0x80000003
	evEFIAction              = 0x80000007
)

// What a firmware says in PCR 4 about the boot options it goes through.
var bootActions = map[string]bool{
	"Calling EFI Application from Boot Option":        true,
	"Returning from EFI Application from Boot Option": true,
}

// Policy is what a node must have booted.
type Policy struct {
	// Certificate is the one the site's kernels are signed with.
	Certificate *x509.Certificate
	// Kernels are the Authenticode digests (see KernelDigest) of the kernels a
	// node may run: those of the current release and, during an upgrade, of
	// the one before.
	Kernels [][sha256.Size]byte
	// Site is the public key that signs the site's machine configs, as DER
	// SubjectPublicKeyInfo.
	Site []byte
}

// Policies knows what each node must have booted.
type Policies interface {
	For(ctx context.Context, machine Identity) (Policy, error)
}

// For implements Policies, with the same for every machine.
func (p Policy) For(context.Context, Identity) (Policy, error) { return p, nil }

func (p Policy) validate() error {
	if p.Certificate == nil || len(p.Kernels) == 0 || len(p.Site) == 0 {
		return errors.New("a policy needs the site's key and certificate, and at least one kernel")
	}
	return nil
}

// check decides from PCR values that a TPM vouched for, and a log that nothing
// vouches for until it's replayed against them. Even then only the digests in
// it are certain: a node that was broken into can call an event something else.
// So what isn't understood is refused, not skipped.
//
// closed allows PCR 14 to have been closed: the node has had its secrets, and
// may have run anything since.
func (p Policy) check(pcrs [][]byte, log []byte, closed bool) error {
	if err := p.checkSite(pcrs[firmwarePCRs], closed); err != nil {
		return err
	}
	events, err := replay(pcrs[:firmwarePCRs], log)
	if err != nil {
		return err
	}
	if err := p.checkPrograms(events); err != nil {
		return err
	}
	state, err := eventlog.ParseSecurebootState(events)
	if err != nil {
		return fmt.Errorf("secure boot: %w", err)
	}
	if !state.Enabled {
		return errors.New("secure boot is off")
	}
	// Before the separator there may be others, such as Microsoft's for the
	// firmware of a network card.
	if len(state.PostSeparatorAuthority) == 0 {
		return errors.New("secure boot: no certificate verified what was started")
	}
	for _, c := range state.PostSeparatorAuthority {
		if !c.Equal(p.Certificate) {
			return fmt.Errorf("secure boot: something signed by %q was started", c.Subject)
		}
	}
	return nil
}

// checkSite checks whose machine config the node runs. The firmware's PCRs are
// the same with anyone's, and a machine without a site takes the first that
// comes, whose author then is root on it.
func (p Policy) checkSite(pcr []byte, closed bool) error {
	site := sha256.Sum256(p.Site)
	open := sha256.Sum256(append(make([]byte, sha256.Size), site[:]...))
	if bytes.Equal(pcr, open[:]) {
		return nil
	}
	if closed {
		label := sha256.Sum256([]byte(closedLabel))
		after := sha256.Sum256(append(open[:], label[:]...))
		if bytes.Equal(pcr, after[:]) {
			return nil
		}
		return errors.New("it runs another site's config")
	}
	return errors.New("it runs another site's config, or it has already had its secrets")
}

// closedLabel is what the agent extends PCR 14 with once it has its secrets
// (node/crates/trust).
const closedLabel = "crucible attest closed\n"

func replay(pcrs [][]byte, log []byte) ([]eventlog.Event, error) {
	parsed, err := eventlog.ParseEventLog(log)
	if err != nil {
		return nil, fmt.Errorf("event log: %w", err)
	}
	values := make([]eventlog.PCR, len(pcrs))
	for i, digest := range pcrs {
		values[i] = eventlog.PCR{Index: i, Digest: digest, DigestAlg: crypto.SHA256}
	}
	events, err := parsed.Verify(values)
	if err != nil {
		return nil, fmt.Errorf("event log: %w", err)
	}
	// The library takes a PCR without any events for verified, whatever its
	// value is.
	seen := map[int]bool{}
	for _, e := range events {
		seen[e.Index] = true
	}
	for i, digest := range pcrs {
		if !seen[i] && !bytes.Equal(digest, make([]byte, sha256.Size)) {
			return nil, fmt.Errorf("event log: it doesn't explain PCR %d", i)
		}
	}
	return events, nil
}

// checkPrograms checks that the firmware loaded nothing but our kernels.
//
// The certificates in PCR 7 don't show that. A firmware records each only the
// first time it's used, so after a network card's firmware signed by Microsoft,
// a boot loader signed by Microsoft leaves no trace there.
func (p Policy) checkPrograms(events []eventlog.Event) error {
	started := false
	for _, e := range events {
		if e.Index != 4 {
			continue
		}
		digest := sha256.Sum256(e.Data)
		says := bytes.Equal(digest[:], e.Digest)
		switch {
		case e.Type == evEFIBootServicesProgram:
			if !p.knows(e.Digest) {
				return fmt.Errorf("the firmware loaded a program that isn't a current kernel: %x", e.Digest)
			}
			started = true
		case e.Type == evSeparator && says && bytes.Equal(e.Data, make([]byte, 4)):
		case e.Type == evEFIAction && says && bootActions[string(e.Data)]:
		default:
			return fmt.Errorf("PCR 4 has an event that isn't understood: type %#x, %x", uint32(e.Type), e.Digest)
		}
	}
	if !started {
		return errors.New("the firmware didn't load a kernel")
	}
	return nil
}

func (p Policy) knows(digest []byte) bool {
	for _, k := range p.Kernels {
		if bytes.Equal(k[:], digest) {
			return true
		}
	}
	return false
}
