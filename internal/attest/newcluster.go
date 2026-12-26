package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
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
	// MachineCA is the CA of the node agents' API, in PEM. The node makes it
	// with the cluster's. A node from before there was one sends none.
	MachineCA string `json:"machineCA,omitempty"`
	// NodeAdmin is a certificate from the machine CA, in PEM, for the same
	// admin key: what `crucible node` calls the agents with. It's good for as
	// long as the CA, because it's for when nothing else works.
	NodeAdmin string `json:"nodeAdmin,omitempty"`
}

// NodeAdmins is the group a client certificate of the agents' API has to be
// in, as its subject's organization.
const NodeAdmins = "crucible:node-admins"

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
	if err := c.checkMachineCA(admin, now); err != nil {
		return nil, err
	}
	return ca, nil
}

// checkMachineCA checks the machine CA and the node admin's certificate, if
// there are any: both, from a CA that isn't the cluster's, and for the same
// key as the admin's certificate.
func (c NewCluster) checkMachineCA(admin *x509.Certificate, now time.Time) error {
	if c.MachineCA == "" && c.NodeAdmin == "" {
		return nil
	}
	ca, err := onlyCertificate(c.MachineCA)
	if err != nil {
		return fmt.Errorf("machine CA: %w", err)
	}
	nodeAdmin, err := onlyCertificate(c.NodeAdmin)
	if err != nil {
		return fmt.Errorf("node admin's certificate: %w", err)
	}
	if err := ca.CheckSignatureFrom(ca); err != nil || !ca.IsCA {
		return errors.New("machine CA: it isn't a CA that signed itself")
	}
	if ca.CheckSignature(admin.SignatureAlgorithm, admin.RawTBSCertificate, admin.Signature) == nil {
		return errors.New("machine CA: it's the cluster's CA")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := nodeAdmin.Verify(x509.VerifyOptions{
		Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return fmt.Errorf("node admin's certificate: %w", err)
	}
	if nodeAdmin.IsCA || !slices.Contains(nodeAdmin.Subject.Organization, NodeAdmins) {
		return fmt.Errorf("node admin's certificate: it isn't for %s", NodeAdmins)
	}
	if !bytes.Equal(nodeAdmin.RawSubjectPublicKeyInfo, admin.RawSubjectPublicKeyInfo) {
		return errors.New("node admin's certificate: it's for another key than the admin's")
	}
	return nil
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
