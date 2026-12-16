package attest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"unicode"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"hyperspike.io/crucible/api/v1alpha1"
)

const (
	announceLabel = "crucible machine v1 announce\n"
	maxFact       = 128
	maxMACs       = 64

	recordSize  = 4096
	recordStart = "crucible-recovery 1\n"
)

// Facts are what a machine says of itself before it's accepted. Its TPM doesn't
// vouch for them.
type Facts struct {
	Manufacturer string   `json:"manufacturer,omitempty"`
	Model        string   `json:"model,omitempty"`
	Serial       string   `json:"serial,omitempty"`
	MACs         []string `json:"macs,omitempty"`
	// RecoveryRecord is from the start of the disk's /var, if it has one.
	RecoveryRecord []byte `json:"recoveryRecord,omitempty"`
}

// status is a Machine's after it announced itself.
func (f Facts) status(id Identity, before v1alpha1.MachineStatus) v1alpha1.MachineStatus {
	now := metav1.Now()
	s := before
	s.Certificate, s.CertificateIssuer = id.Certificate, id.Issuer
	s.Manufacturer, s.Model, s.Serial, s.MACs = f.Manufacturer, f.Model, f.Serial, f.MACs
	s.EndorsementKey, s.EndorsementCertificate = id.EndorsementKey, id.EndorsementCertificate
	s.AttestationKey, s.LastAnnounced = id.AttestationKey, &now
	// An installer that doesn't find one, because a disk is slow to appear
	// for example, doesn't make the last one wrong.
	if f.RecoveryRecord != nil {
		s.RecoveryRecord = f.RecoveryRecord
	}
	return s
}

func (f Facts) check() error {
	for _, s := range []string{f.Manufacturer, f.Model, f.Serial} {
		if len(s) > maxFact || !utf8.ValidString(s) {
			return errors.New("a fact is too long, or isn't text")
		}
		for _, r := range s {
			// They end up on the terminal of whoever accepts the machine.
			if !unicode.IsPrint(r) {
				return errors.New("a fact has characters that can't be printed")
			}
		}
	}
	if r := f.RecoveryRecord; r != nil && (len(r) != recordSize || !bytes.HasPrefix(r, []byte(recordStart))) {
		return errors.New("the recovery record isn't one")
	}
	if len(f.MACs) > maxMACs {
		return errors.New("there are too many MAC addresses")
	}
	for _, mac := range f.MACs {
		if a, err := net.ParseMAC(mac); err != nil || a.String() != mac {
			return errors.New("a MAC address is malformed")
		}
	}
	return nil
}

type announceRequest struct {
	Session string `json:"session"`
	// Facts as JSON. They're sent as the bytes that Proof covers.
	Facts []byte `json:"facts"`
	Proof []byte `json:"proof"`
}

// announce records a machine, accepted or not, that has proved which one it is.
func (s *Server) announce(ctx context.Context, body []byte) (string, []byte, error) {
	var req announceRequest
	if err := decode(body, &req); err != nil {
		return "", nil, err
	}
	session, err := s.take(req.Session, announcing)
	if err != nil {
		return "", nil, err
	}
	mac := hmac.New(sha256.New, session.secret)
	mac.Write([]byte(announceLabel))
	mac.Write(transcript(session.begin, session.answer, req.Facts))
	if !hmac.Equal(mac.Sum(nil), req.Proof) {
		return session.machine.ID, nil, errors.New("it doesn't hold the endorsement key it sent")
	}
	var facts Facts
	if err := decode(req.Facts, &facts); err != nil {
		return session.machine.ID, nil, err
	}
	if err := facts.check(); err != nil {
		return session.machine.ID, nil, fmt.Errorf("facts: %w", err)
	}
	if err := s.machines.Announce(ctx, session.machine, facts); err != nil {
		return session.machine.ID, nil, err
	}
	s.log.Info("a machine announced itself", "machine", session.machine.ID,
		"certificate", session.machine.Certificate, "issuer", session.machine.Issuer,
		"manufacturer", facts.Manufacturer, "model", facts.Model, "serial", facts.Serial, "macs", facts.MACs,
		"recoveryRecord", facts.RecoveryRecord != nil)
	return session.machine.ID, []byte("{}"), nil
}
