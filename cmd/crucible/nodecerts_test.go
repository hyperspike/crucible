package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	nodeapi "hyperspike.io/crucible/internal/nodeapi/v1"
)

// revokingAgent issues and revokes as a control-plane node's agent does, or
// refuses to, as a worker's does.
type revokingAgent struct {
	nodeapi.UnimplementedAgentServer
	ca           testCA
	controlPlane bool
	issued       []*nodeapi.IssueCertificateRequest
	crl          []byte
	number       uint64
}

func (a *revokingAgent) IssueCertificate(
	_ context.Context, r *nodeapi.IssueCertificateRequest,
) (*nodeapi.IssueCertificateResponse, error) {
	if !a.controlPlane {
		return nil, status.Error(codes.FailedPrecondition, "w1 isn't a control-plane node")
	}
	a.issued = append(a.issued, r)
	public, err := x509.ParsePKIXPublicKey(r.GetPublicKey())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(0x4142), Subject: pkix.Name{CommonName: r.GetName(), Organization: []string{r.GetRole()}},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Duration(r.GetLifeSeconds()) * time.Second),
	}
	der, err := x509.CreateCertificate(nil, template, a.ca.cert, public, a.ca.key)
	if err != nil {
		return nil, err
	}
	return &nodeapi.IssueCertificateResponse{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der})), Ca: string(a.ca.pem()),
	}, nil
}

func (a *revokingAgent) RevokeCertificates(
	_ context.Context, r *nodeapi.RevokeCertificatesRequest,
) (*nodeapi.RevocationList, error) {
	if !a.controlPlane {
		return nil, status.Error(codes.FailedPrecondition, "w1 isn't a control-plane node")
	}
	var entries []x509.RevocationListEntry
	for _, s := range r.GetSerialNumbers() {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber: new(big.Int).SetBytes(s), RevocationTime: time.Now(),
		})
	}
	a.number++
	der, err := x509.CreateRevocationList(nil, &x509.RevocationList{
		Number: big.NewInt(int64(a.number)), RevokedCertificateEntries: entries,
		ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
	}, a.ca.cert, a.ca.key)
	if err != nil {
		return nil, err
	}
	a.crl = der
	return &nodeapi.RevocationList{Crl: der, Number: a.number}, nil
}

func (a *revokingAgent) PutRevocations(
	_ context.Context, r *nodeapi.PutRevocationsRequest,
) (*nodeapi.PutRevocationsResponse, error) {
	list, err := x509.ParseRevocationList(r.GetCrl())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, err.Error())
	}
	changed := list.Number.Uint64() > a.number
	if changed {
		a.crl, a.number = r.GetCrl(), list.Number.Uint64()
	}
	return &nodeapi.PutRevocationsResponse{Changed: changed, Number: a.number}, nil
}

func (a *revokingAgent) Revocations(context.Context, *nodeapi.RevocationsRequest) (*nodeapi.RevocationList, error) {
	return &nodeapi.RevocationList{Crl: a.crl, Number: a.number}, nil
}

// serveFake serves an agent with a certificate from ca, for mTLS, and
// returns its address.
func serveFake(t *testing.T, g Gomega, ca testCA, agent nodeapi.AgentServer) string {
	serverCert, serverKey := ca.issue(g, &x509.Certificate{
		Subject: pkix.Name{CommonName: "node"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	pair, err := tls.X509KeyPair(serverCert, serverKey)
	g.Expect(err).NotTo(HaveOccurred())
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	server := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{pair}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13,
	})))
	nodeapi.RegisterAgentServer(server, agent)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return listener.Addr().String()
}

func TestNodeIssuesAndRevokesCertificates(t *testing.T) {
	g := NewWithT(t)
	ca := newTestCA(g)
	ca.cert.KeyUsage |= x509.KeyUsageCRLSign
	worker := &revokingAgent{ca: ca}
	controlPlane := &revokingAgent{ca: ca, controlPlane: true}
	w1, cp1 := serveFake(t, g, ca, worker), serveFake(t, g, ca, controlPlane)

	dir := t.TempDir()
	adminCert, adminKey := ca.issue(g, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "crucible-node-admin", Organization: []string{"crucible:node-admins"}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	files := map[string][]byte{"ca.crt": ca.pem(), "admin.crt": adminCert, "admin.key": adminKey}
	for name, content := range files {
		g.Expect(os.WriteFile(filepath.Join(dir, name), content, 0o600)).To(Succeed())
	}
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runNode(t.Context(), append([]string{
			"--ca", filepath.Join(dir, "ca.crt"), "--cert", filepath.Join(dir, "admin.crt"),
			"--key", filepath.Join(dir, "admin.key"),
		}, args...), &out)
		return out.String(), err
	}

	key, cert := filepath.Join(dir, "alice.key"), filepath.Join(dir, "alice.crt")
	out, err := run("-n", cp1, "certificate", "--name", "alice", "--role", "viewer", "--life", "720h",
		"--key", key, "-o", cert)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(ContainSubstring("made a key in " + key))
	g.Expect(out).To(ContainSubstring("serial 4142"))
	g.Expect(controlPlane.issued).To(HaveLen(1))
	g.Expect(controlPlane.issued[0].GetRole()).To(Equal("viewer"))
	g.Expect(controlPlane.issued[0].GetLifeSeconds()).To(BeEquivalentTo(720 * 3600))
	info, err := os.Stat(key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))
	issued, err := os.ReadFile(cert) //nolint:gosec // the test's own
	g.Expect(err).NotTo(HaveOccurred())
	parsed, err := parseCertificate(issued)
	g.Expect(err).NotTo(HaveOccurred())
	// The certificate is for the key that was made, and the key is used again.
	made, _, err := loadOrMakeKey(key)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(parsed.PublicKey).To(Equal(made.Public()))
	out, err = run("-n", cp1, "certificate", "--name", "alice", "--key", key, "-o", cert)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).NotTo(ContainSubstring("made a key"))
	_, err = run("-n", cp1, "certificate", "--name", "alice")
	g.Expect(err).To(MatchError(ContainSubstring("usage")))

	// The worker comes first and can't revoke: the control-plane node does,
	// and the worker is given the list.
	out, err = run("-n", w1+","+cp1, "revoke", cert, "0a:0b")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`127\.0\.0\.1:\d+\s+1\s+true\n127\.0\.0\.1:\d+\s+1\s+true`))
	g.Expect(worker.number).To(BeEquivalentTo(1))
	list, err := x509.ParseRevocationList(worker.crl)
	g.Expect(err).NotTo(HaveOccurred())
	revoked := make([]string, 0, len(list.RevokedCertificateEntries))
	for _, e := range list.RevokedCertificateEntries {
		revoked = append(revoked, hex.EncodeToString(e.SerialNumber.Bytes()))
	}
	g.Expect(revoked).To(ConsistOf("4142", "0a0b"))

	out, err = run("-n", w1+","+cp1, "revocations")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`127\.0\.0\.1:\d+\s+1\s+2\n127\.0\.0\.1:\d+\s+1\s+2`))
	out, err = run("-n", w1, "revocations")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`\n4142\t`))

	_, err = run("-n", w1, "revoke", "4142")
	g.Expect(err).To(MatchError(ContainSubstring("none of the nodes is a control-plane node")))
	_, err = run("-n", cp1, "revoke", "not-hex")
	g.Expect(err).To(MatchError(ContainSubstring("neither a certificate's file nor a serial number")))
}
