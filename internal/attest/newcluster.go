package attest

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// The node makes the admin's certificate last a day. The rest is for clocks
// that don't agree.
const maxAdminLife = 25 * time.Hour

// NewCluster is what the node that makes a cluster says of it. The CA's key
// never leaves that node.
type NewCluster struct {
	// CA is the cluster's CA certificate, in PEM.
	CA string `json:"ca"`
	// Admin is a certificate from that CA, in PEM, for the admin key in the
	// node's machine config.
	Admin string `json:"admin"`
}

func (c NewCluster) check(now time.Time) (*x509.Certificate, error) {
	ca, err := onlyCertificate(c.CA)
	if err != nil {
		return nil, fmt.Errorf("CA: %w", err)
	}
	admin, err := onlyCertificate(c.Admin)
	if err != nil {
		return nil, fmt.Errorf("admin's certificate: %w", err)
	}
	if err := ca.CheckSignatureFrom(ca); err != nil || !ca.IsCA {
		return nil, errors.New("CA: it isn't a CA that signed itself")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := admin.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return nil, fmt.Errorf("admin's certificate: %w (the node's clock says it was %s)",
			err, admin.NotBefore.UTC().Format(time.RFC3339))
	}
	if admin.IsCA || admin.NotAfter.Sub(now) > maxAdminLife {
		return nil, errors.New("admin's certificate: it's good for more than a day, or for more than an admin")
	}
	return ca, nil
}

func onlyCertificate(text string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) > 0 {
		return nil, errors.New("it isn't one certificate in PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

func (s *Server) made(ctx context.Context, machine Identity, raw []byte) error {
	var cluster NewCluster
	if err := decode(raw, &cluster); err != nil {
		return err
	}
	ca, err := cluster.check(s.now())
	if err != nil {
		return err
	}
	if err := s.machines.Made(ctx, machine, cluster); err != nil {
		return err
	}
	// As kubeadm wants it in a join configuration.
	digest := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
	s.log.Info("a machine is making a cluster", "machine", machine.ID,
		"caCertHash", "sha256:"+hex.EncodeToString(digest[:]))
	return nil
}
