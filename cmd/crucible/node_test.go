package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	nodeapi "hyperspike.io/crucible/internal/nodeapi/v1"
)

const fakeNode = "cp1"

// fakeAgent answers as a control-plane node's agent would.
type fakeAgent struct {
	nodeapi.UnimplementedAgentServer
	rebooted []string
	callers  []string
	snapshot []byte
	failLast bool
}

func (a *fakeAgent) caller(ctx context.Context) {
	p, _ := peer.FromContext(ctx)
	info := p.AuthInfo.(credentials.TLSInfo)
	a.callers = append(a.callers, info.State.PeerCertificates[0].Subject.String())
}

func (a *fakeAgent) Status(ctx context.Context, _ *nodeapi.StatusRequest) (*nodeapi.StatusResponse, error) {
	a.caller(ctx)
	return &nodeapi.StatusResponse{
		Hostname: fakeNode, ControlPlane: true, UptimeSeconds: 90,
		Release: &nodeapi.Release{Slot: "b", Slots: 2, Committed: false},
		Services: []*nodeapi.Service{
			{Name: "crio", State: "running", Pid: 300},
			{Name: "kubelet", State: "backoff", Restarts: 4},
		},
	}, nil
}

func (a *fakeAgent) Logs(r *nodeapi.LogsRequest, s grpc.ServerStreamingServer[nodeapi.LogChunk]) error {
	for _, line := range []string{"one\n", "two " + r.GetService() + "\n"} {
		if err := s.Send(&nodeapi.LogChunk{Data: []byte(line)}); err != nil {
			return err
		}
	}
	return nil
}

func (a *fakeAgent) Reboot(_ context.Context, r *nodeapi.RebootRequest) (*nodeapi.RebootResponse, error) {
	a.rebooted = append(a.rebooted, r.GetSlot())
	return &nodeapi.RebootResponse{}, nil
}

func (a *fakeAgent) EtcdMembers(context.Context, *nodeapi.EtcdMembersRequest) (*nodeapi.EtcdMembersResponse, error) {
	return &nodeapi.EtcdMembersResponse{Members: []*nodeapi.EtcdMember{
		{Id: "10276657743932975437", Name: fakeNode, PeerUrls: []string{"https://10.10.0.11:2380"}},
		{Id: "3", Learner: true},
	}}, nil
}

func (a *fakeAgent) EtcdSnapshot(
	_ *nodeapi.EtcdSnapshotRequest, s grpc.ServerStreamingServer[nodeapi.EtcdSnapshotChunk],
) error {
	for at := 0; at < len(a.snapshot); at += 3 {
		if err := s.Send(&nodeapi.EtcdSnapshotChunk{Data: a.snapshot[at:min(at+3, len(a.snapshot))]}); err != nil {
			return err
		}
	}
	if a.failLast {
		return status.Error(codes.Aborted, "etcd's snapshot doesn't match its hash")
	}
	return nil
}

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(g Gomega) testCA {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "crucible-machine-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	g.Expect(err).NotTo(HaveOccurred())
	cert, err := x509.ParseCertificate(der)
	g.Expect(err).NotTo(HaveOccurred())
	return testCA{cert, key}
}

// issue returns a certificate and its key, in PEM.
func (c testCA) issue(g Gomega, template *x509.Certificate) ([]byte, []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	template.SerialNumber = big.NewInt(time.Now().UnixNano())
	template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, c.cert, key.Public(), c.key)
	g.Expect(err).NotTo(HaveOccurred())
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	g.Expect(err).NotTo(HaveOccurred())
	return pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func (c testCA) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})
}

func TestNodeCallsTheAgentsWithTheNodeAdminsCertificate(t *testing.T) {
	g := NewWithT(t)
	ca := newTestCA(g)
	serverCert, serverKey := ca.issue(g, &x509.Certificate{
		Subject: pkix.Name{CommonName: fakeNode}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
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
	agent := &fakeAgent{snapshot: []byte("a snapshot of etcd")}
	nodeapi.RegisterAgentServer(server, agent)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	g.Expect(err).NotTo(HaveOccurred())
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	dir := t.TempDir()
	adminCert, adminKey := ca.issue(g, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "crucible-node-admin", Organization: []string{"crucible:node-admins"}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	files := map[string][]byte{"ca.crt": ca.pem(), "admin.crt": adminCert, "admin.key": adminKey}
	for name, content := range files {
		g.Expect(os.WriteFile(filepath.Join(dir, name), content, 0o600)).To(Succeed())
	}
	node := listener.Addr().String()
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runNode(t.Context(), append([]string{
			"--ca", filepath.Join(dir, "ca.crt"), "--cert", filepath.Join(dir, "admin.crt"),
			"--key", filepath.Join(dir, "admin.key"),
		}, args...), &out)
		return out.String(), err
	}

	out, err := run("-n", node, "status")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`cp1\s+control-plane\s+b \(not committed\)\s+1m30s\s+kubelet backoff`))
	g.Expect(agent.callers).To(ConsistOf("CN=crucible-node-admin,O=crucible:node-admins"))

	out, err = run("-n", node, "services")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`crio\s+running\s+300\s+0`))
	g.Expect(out).To(MatchRegexp(`kubelet\s+backoff\s+-\s+4`))

	out, err = run("-n", node, "logs", "kubelet")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(Equal("one\ntwo kubelet\n"))

	out, err = run("-n", node, "etcd", "members")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`10276657743932975437\s+cp1\s+https://10.10.0.11:2380`))
	g.Expect(out).To(MatchRegexp(`3\s+\(not started\)\s+true`))

	snapshot := filepath.Join(dir, "etcd.db")
	_, err = run("-n", node, "etcd", "snapshot", "-o", snapshot)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.ReadFile(snapshot)).To(BeEquivalentTo("a snapshot of etcd"))
	agent.failLast = true
	cut := filepath.Join(dir, "cut.db")
	_, err = run("-n", node, "etcd", "snapshot", "-o", cut)
	g.Expect(err).To(MatchError(ContainSubstring("doesn't match its hash")))
	g.Expect(cut).NotTo(BeAnExistingFile())
	g.Expect(cut + ".partial").NotTo(BeAnExistingFile())

	_, err = run("-n", node+","+node, "reboot")
	g.Expect(err).To(MatchError(ContainSubstring("one node at a time")))
	g.Expect(agent.rebooted).To(BeEmpty())
	out, err = run("-n", node, "reboot", "--slot", "a")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(ContainSubstring("is rebooting"))
	g.Expect(agent.rebooted).To(Equal([]string{"a"}))

	// A server from another CA isn't believed.
	other := newTestCA(g)
	g.Expect(os.WriteFile(filepath.Join(dir, "ca.crt"), other.pem(), 0o600)).To(Succeed())
	_, err = run("-n", node, "status")
	g.Expect(err).To(MatchError(ContainSubstring("certificate signed by unknown authority")))

	_, err = run("status")
	g.Expect(err).To(MatchError(ContainSubstring("needs --nodes")))
}
