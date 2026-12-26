package siteseed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/testr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
	"hyperspike.io/crucible/pkg/seed"
)

// machineID is the first machine's, as the boot server names it.
var machineID = strings.Repeat("ab", 32)

// pemCert encodes a DER certificate.
func pemCert(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// newCluster is a CA, and an admin's certificate from it for key.
func newCluster(t *testing.T, key *ecdsa.PrivateKey) attest.NewCluster {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kubernetes"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	admin := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "admin"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	adminDER, err := x509.CreateCertificate(rand.Reader, admin, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return attest.NewCluster{CA: pemCert(caDER), Admin: pemCert(adminDER)}
}

func pemKey(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// made writes what the boot server keeps once a machine has made a cluster.
func made(t *testing.T, dir, id string, cluster attest.NewCluster) {
	t.Helper()
	for suffix, text := range map[string]string{".ca.crt": cluster.CA, ".admin.crt": cluster.Admin} {
		if err := os.WriteFile(filepath.Join(dir, id+suffix), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestKubeconfig(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cluster := newCluster(t, key)
	raw, err := Kubeconfig("hub", "https://10.10.0.11:6443", cluster, pemKey(t, key))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.Load(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Clusters["hub"]; got == nil || got.Server != "https://10.10.0.11:6443" || string(got.CertificateAuthorityData) != cluster.CA {
		t.Fatalf("cluster = %+v", got)
	}
	if cfg.CurrentContext != "hub" || string(cfg.AuthInfos["hub-admin"].ClientCertificateData) != cluster.Admin {
		t.Fatalf("config = %+v", cfg)
	}

	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := Kubeconfig("hub", "https://10.10.0.11:6443", cluster, pemKey(t, other)); err == nil ||
		!strings.Contains(err.Error(), "isn't for the admin's key") {
		t.Fatalf("another key: %v", err)
	}
}

func TestWaitMade(t *testing.T) {
	dir := t.TempDir()
	opts := Options{Dir: attest.Dir(dir), Wait: 50 * time.Millisecond, Poll: 10 * time.Millisecond}
	if _, _, err := waitMade(context.Background(), opts); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("no machine: %v", err)
	}

	// Its CA alone isn't enough: the admin's certificate is kept after it.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cluster := newCluster(t, key)
	if err := os.WriteFile(filepath.Join(dir, machineID+".ca.crt"), []byte(cluster.CA), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := waitMade(context.Background(), opts); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a CA alone: %v", err)
	}

	made(t, dir, machineID, cluster)
	id, got, err := waitMade(context.Background(), opts)
	if err != nil || id != machineID || got != cluster {
		t.Fatalf("waitMade = %s, %v", id, err)
	}

	made(t, dir, strings.Repeat("cd", 32), cluster)
	if _, _, err := waitMade(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "each made a cluster") {
		t.Fatalf("two machines: %v", err)
	}
}

func TestMachinesHandOver(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	machines := NewMachines(attest.Dir(dir))
	if err := os.WriteFile(filepath.Join(dir, machineID+".json"), []byte(`{"joinToken": "abcdef.0123456789abcdef"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	id := attest.Identity{ID: machineID}
	if err := machines.Accepted(ctx, id); err != nil {
		t.Fatalf("the directory's machine: %v", err)
	}
	mac, _ := net.ParseMAC("52:54:00:00:00:01")
	if r, err := machines.Release(ctx, mac); err != nil || r != "" {
		t.Fatalf("Release before = %q, %v", r, err)
	}

	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		t.Fatal(err)
	}
	other := strings.Repeat("cd", 32)
	m := &v1alpha1.Machine{Namespace: DefaultNamespace, Name: other}
	m.Spec.Accepted, m.Spec.AcceptWithoutCertificate, m.Spec.Release = true, true, "f00d"
	m.Status.MACs = []string{mac.String()}
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(m).WithStatusSubresource(m).Build()
	machines.HandOver(attest.Cluster{Client: c, Namespace: DefaultNamespace})
	if !machines.HandedOver() {
		t.Fatal("not handed over")
	}
	if err := machines.Accepted(ctx, id); !errors.Is(err, attest.ErrNotAccepted) {
		t.Fatalf("the directory's machine, once the cluster answers: %v", err)
	}
	if err := machines.Accepted(ctx, attest.Identity{ID: other}); err != nil {
		t.Fatalf("the cluster's machine: %v", err)
	}
	if r, err := machines.Release(ctx, mac); err != nil || r != "f00d" {
		t.Fatalf("Release after = %q, %v", r, err)
	}
	if err := machines.Made(ctx, attest.Identity{ID: other}, attest.NewCluster{}); err == nil {
		t.Fatal("a machine made a second cluster")
	}
}

// startCluster is an API server for the first machine to have made, and
// what it sent back: envtest's CA, and an admin's certificate from it.
func startCluster(t *testing.T) (*envtest.Environment, string, attest.NewCluster, []byte) {
	t.Helper()
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dirs, _ := filepath.Glob(filepath.Join("..", "..", "bin", "k8s", "*"))
		if len(dirs) == 0 {
			t.Skip("no envtest binaries: run make setup-envtest, or make test")
		}
		t.Setenv("KUBEBUILDER_ASSETS", dirs[0])
	}
	env := &envtest.Environment{}
	cfg, err := env.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := env.AddUser(envtest.User{Name: "admin", Groups: []string{"system:masters"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	userCfg := admin.Config()
	return env, cfg.Host, attest.NewCluster{CA: string(cfg.CAData), Admin: string(userCfg.CertData)}, userCfg.KeyData
}

// operatorManifests are crucible's CRDs, which the install brings, and the
// operator's namespace.
func operatorManifests(t *testing.T) []byte {
	t.Helper()
	crds, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "bases", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	docs := make([]string, 0, 1+len(crds))
	docs = append(docs, "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: crucible-system\n")
	for _, f := range crds {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs = append(docs, string(b))
	}
	return []byte(strings.Join(docs, "\n---\n"))
}

func TestRun(t *testing.T) {
	ctx := context.Background()
	_, server, cluster, key := startCluster(t)

	dir := t.TempDir()
	// The first machine: accepted, announced, and it has made the cluster.
	if err := os.WriteFile(filepath.Join(dir, machineID+".json"), []byte(`{"joinToken": "abcdef.0123456789abcdef"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	announced := v1alpha1.Machine{Name: machineID}
	announced.Status.Serial, announced.Status.MACs = "cp1", []string{"52:54:00:00:00:01"}
	raw, _ := json.Marshal(announced)
	if err := os.WriteFile(filepath.Join(dir, machineID+".announced.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	made(t, dir, machineID, cluster)

	data, err := os.ReadFile("../../examples/site-baremetal/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	// An add-on that says where it reaches the API server, as Cilium's does.
	addon, err := seed.ParseAddon("baremetal/10-api.yaml", []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n"+
		"  name: api\n  namespace: kube-system\ndata:\n  host: ${CRUCIBLE_API_HOST}\n  port: \"${CRUCIBLE_API_PORT}\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	machines := NewMachines(attest.Dir(dir))
	opts := Options{
		Dir: attest.Dir(dir), APIServer: server, AdminKey: key, Machines: machines,
		Wait: time.Minute, Poll: 10 * time.Millisecond,
		Seed: seed.Options{
			PollInterval: 10 * time.Millisecond, Timeout: time.Minute, Log: testr.New(t),
			Installer: &seed.KubeInstaller{
				Operator: operatorManifests(t),
				Addons:   map[v1alpha1.ProviderName][]seed.Addon{v1alpha1.ProviderBareMetal: {addon}},
			},
		},
	}
	res, err := Run(ctx, bundle, "hub", opts)
	if err != nil {
		t.Fatal(err)
	}
	if !machines.HandedOver() {
		t.Fatal("the boot server wasn't handed over")
	}

	c, err := newClient(res.Kubeconfig)
	if err != nil {
		t.Fatal(err)
	}
	api := &corev1.ConfigMap{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "kube-system", Name: "api"}, api); err != nil {
		t.Fatal(err)
	}
	if api.Data["host"] != "127.0.0.1" || api.Data["port"] != "7443" {
		t.Fatalf("the add-on reaches the API server at %v", api.Data)
	}
	hub := &v1alpha1.Cluster{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "crucible-system", Name: "hub"}, hub); err != nil {
		t.Fatalf("the hub's Cluster wasn't handed to it: %v", err)
	}
	kubeSystem := &corev1.Namespace{}
	if err := c.Get(ctx, client.ObjectKey{Name: "kube-system"}, kubeSystem); err != nil {
		t.Fatal(err)
	}
	if res.Plan.Cluster.Status.ExternalID != string(kubeSystem.UID) {
		t.Fatalf("externalID = %q, want kube-system's UID", res.Plan.Cluster.Status.ExternalID)
	}
	m := &v1alpha1.Machine{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: DefaultNamespace, Name: machineID}, m); err != nil {
		t.Fatalf("the first machine wasn't recorded: %v", err)
	}
	// Its TPM has no certificate, and the directory vouched for it anyway.
	if !m.Spec.Accepted || !m.Spec.AcceptWithoutCertificate || m.Status.Serial != "cp1" {
		t.Fatalf("the first machine is recorded as %+v", m)
	}

	// Again, as after an interruption: it finds it all there.
	if _, err := Run(ctx, bundle, "hub", opts); err != nil {
		t.Fatalf("a second run: %v", err)
	}
}

func TestRunRefusesACloudCluster(t *testing.T) {
	data, err := os.ReadFile("../../examples/hub-digitalocean/hub.yaml")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := seed.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), bundle, "hub", Options{APIServer: "https://x", AdminKey: []byte("k")})
	if err == nil || !strings.Contains(err.Error(), "BareMetal") {
		t.Fatalf("err = %v", err)
	}
}
