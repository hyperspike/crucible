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
	reads    []*nodeapi.ReadFileRequest
	captures []*nodeapi.PacketCaptureRequest
	bundle   []byte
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

func (a *fakeAgent) ReadFile(r *nodeapi.ReadFileRequest, s grpc.ServerStreamingServer[nodeapi.FileChunk]) error {
	a.reads = append(a.reads, r)
	if r.GetPath() != "/proc/cmdline" {
		return status.Errorf(codes.NotFound, "%s: No such file or directory", r.GetPath())
	}
	for _, piece := range []string{"console=ttyS0 ", "crucible.verity=1:00\n"} {
		if err := s.Send(&nodeapi.FileChunk{Data: []byte(piece)}); err != nil {
			return err
		}
	}
	return nil
}

func (a *fakeAgent) ListDirectory(
	_ context.Context, r *nodeapi.ListDirectoryRequest,
) (*nodeapi.ListDirectoryResponse, error) {
	return &nodeapi.ListDirectoryResponse{Entries: []*nodeapi.DirectoryEntry{
		{Name: "etc", Type: nodeapi.FileType_FILE_TYPE_DIRECTORY, Size: 4096, Mode: 0o755, ModifiedSeconds: 86400},
		{Name: "hosts", Type: nodeapi.FileType_FILE_TYPE_FILE, Size: 12, Mode: 0o644},
		{Name: "resolv.conf", Type: nodeapi.FileType_FILE_TYPE_SYMLINK, Mode: 0o777, Target: "/run/resolv.conf"},
		{Name: "tmp", Type: nodeapi.FileType_FILE_TYPE_DIRECTORY, Mode: 0o1777},
		{Name: "kmsg", Type: nodeapi.FileType_FILE_TYPE_OTHER, Mode: 0o644},
	}, Truncated: r.GetPath() == "/proc"}, nil
}

func (a *fakeAgent) SupportBundle(
	_ *nodeapi.SupportBundleRequest, s grpc.ServerStreamingServer[nodeapi.SupportBundleChunk],
) error {
	if err := s.Send(&nodeapi.SupportBundleChunk{Data: a.bundle}); err != nil {
		return err
	}
	if a.failLast {
		return status.Error(codes.Unavailable, "the node went away")
	}
	return nil
}

func (a *fakeAgent) PacketCapture(
	r *nodeapi.PacketCaptureRequest, s grpc.ServerStreamingServer[nodeapi.PacketCaptureChunk],
) error {
	a.captures = append(a.captures, r)
	if r.GetInterface() != "eth0" {
		return status.Errorf(codes.InvalidArgument, "there's no interface %s", r.GetInterface())
	}
	for _, piece := range []string{"pcap header", " and a packet"} {
		if err := s.Send(&nodeapi.PacketCaptureChunk{Data: []byte(piece)}); err != nil {
			return err
		}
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

	out, err = run("-n", node, "cat", "/proc/cmdline")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(Equal("console=ttyS0 crucible.verity=1:00\n"))
	_, err = run("-n", node, "cat", "/var/lib/crucible/agent.key", "--offset", "5", "--limit", "10")
	g.Expect(err).To(MatchError(ContainSubstring("No such file")))
	g.Expect(agent.reads[1].GetOffset()).To(BeEquivalentTo(5))
	g.Expect(agent.reads[1].GetLimit()).To(BeEquivalentTo(10))
	_, err = run("-n", node+","+node, "cat", "/proc/cmdline")
	g.Expect(err).To(MatchError(ContainSubstring("one node at a time")))

	out, err = run("-n", node, "ls", "/")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(MatchRegexp(`MODE\s+SIZE\s+MODIFIED\s+NAME`))
	g.Expect(out).To(MatchRegexp(`drwxr-xr-x\s+4096\s+1970-01-02 00:00:00\s+etc\n`))
	g.Expect(out).To(MatchRegexp(`-rw-r--r--\s+12\s+\S+ \S+\s+hosts\n`))
	g.Expect(out).To(MatchRegexp(`Lrwxrwxrwx\s+0\s+\S+ \S+\s+resolv.conf -> /run/resolv.conf\n`))
	g.Expect(out).To(MatchRegexp(`dtrwxrwxrwx\s+0\s+\S+ \S+\s+tmp\n`))
	g.Expect(out).To(MatchRegexp(`\?rw-r--r--\s+0\s+\S+ \S+\s+kmsg\n`))
	g.Expect(out).NotTo(ContainSubstring("and more"))
	out, err = run("-n", node, "ls", "/proc")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(ContainSubstring("and more"))

	agent.bundle = []byte("a tar.gz")
	agent.failLast = false
	bundle := filepath.Join(dir, "cp1.tar.gz")
	out, err = run("-n", node, "support", "-o", bundle)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(ContainSubstring("8 bytes"))
	g.Expect(os.ReadFile(bundle)).To(BeEquivalentTo("a tar.gz"))
	g.Expect(bundle + ".partial").NotTo(BeAnExistingFile())
	agent.failLast = true
	cutBundle := filepath.Join(dir, "cut.tar.gz")
	_, err = run("-n", node, "support", "-o", cutBundle)
	g.Expect(err).To(MatchError(ContainSubstring("the node went away")))
	g.Expect(cutBundle).NotTo(BeAnExistingFile())
	g.Expect(cutBundle + ".partial").NotTo(BeAnExistingFile())
	_, err = run("-n", node, "support")
	g.Expect(err).To(MatchError(ContainSubstring("usage")))

	filter := filepath.Join(dir, "port443.bpf")
	g.Expect(os.WriteFile(filter, []byte("2\n40 0 0 12\n6 0 0 262144\n"), 0o600)).To(Succeed())
	pcap := filepath.Join(dir, "eth0.pcap")
	out, err = run("-n", node, "capture", "-i", "eth0", "--duration", "1500ms", "--count", "50",
		"--snaplen", "96", "--bpf", filter, "-o", pcap)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(ContainSubstring("wrote a capture of eth0"))
	g.Expect(os.ReadFile(pcap)).To(BeEquivalentTo("pcap header and a packet"))
	asked := agent.captures[0]
	g.Expect(asked.GetDurationSeconds()).To(BeEquivalentTo(2))
	g.Expect(asked.GetMaxPackets()).To(BeEquivalentTo(50))
	g.Expect(asked.GetSnaplen()).To(BeEquivalentTo(96))
	g.Expect(asked.GetBpf()).To(HaveLen(2))
	g.Expect(asked.GetBpf()[1].GetK()).To(BeEquivalentTo(262144))
	out, err = run("-n", node, "capture", "-i", "eth0", "-o", "-")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(out).To(Equal("pcap header and a packet"))
	g.Expect(agent.captures[1].GetDurationSeconds()).To(BeEquivalentTo(30))
	g.Expect(agent.captures[1].GetBpf()).To(BeEmpty())
	_, err = run("-n", node, "capture", "-i", "wg9", "-o", "-")
	g.Expect(err).To(MatchError(ContainSubstring("no interface wg9")))
	_, err = run("-n", node, "capture", "-i", "eth0", "--duration", "11m", "-o", "-")
	g.Expect(err).To(MatchError(ContainSubstring("1s to 10m0s")))
	g.Expect(agent.captures).To(HaveLen(3))

	// A server from another CA isn't believed.
	other := newTestCA(g)
	g.Expect(os.WriteFile(filepath.Join(dir, "ca.crt"), other.pem(), 0o600)).To(Succeed())
	_, err = run("-n", node, "status")
	g.Expect(err).To(MatchError(ContainSubstring("certificate signed by unknown authority")))

	_, err = run("status")
	g.Expect(err).To(MatchError(ContainSubstring("needs --nodes")))
}

func TestParseBPFReadsTcpdumpDDD(t *testing.T) {
	g := NewWithT(t)
	// tcpdump -ddd 'tcp port 443', cut short.
	program, err := parseBPF("4\n40 0 0 12\n21 0 1 34525\n6 0 0 262144\n6 0 0 0\n")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(program).To(HaveLen(4))
	g.Expect(program[1].GetCode()).To(BeEquivalentTo(21))
	g.Expect(program[1].GetJf()).To(BeEquivalentTo(1))
	g.Expect(program[1].GetK()).To(BeEquivalentTo(34525))
	// As iptables' --bytecode has it.
	same, err := parseBPF("4,40 0 0 12,21 0 1 34525,6 0 0 262144,6 0 0 0")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(same).To(HaveLen(4))
	for text, why := range map[string]string{
		"":                      "no BPF program",
		"(000) ldh [12]\n":      "isn't a count",
		"2\n40 0 0 12\n":        "says it has 2 instructions, and has 1",
		"1\n40 0 0\n":           "isn't code jt jf k",
		"1\n65536 0 0 0\n":      "\"65536\": value out of range",
		"1\n6 256 0 0\n":        "\"256\": value out of range",
		"1\n6 0 0 4294967296\n": "\"4294967296\": value out of range",
		"1\n6 0 0 -1\n":         "invalid syntax",
		"0\n":                   "isn't a count",
	} {
		_, err := parseBPF(text)
		g.Expect(err).To(MatchError(ContainSubstring(why)), text)
	}
}
