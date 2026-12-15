package seed

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider/fake"
)

// testIssuer is an AgentIssuer on a throwaway CA. (seedtest has one too,
// but it imports this package.)
func testIssuer(t *testing.T) *AgentIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	i, err := NewAgentIssuer(&corev1.Secret{Data: map[string][]byte{
		corev1.TLSCertKey:       pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

const agentDeploymentName = "argocd-agent-agent"

func agentDeployment() *appsv1.Deployment {
	labels := map[string]string{"app.kubernetes.io/name": "argocd-agent-agent"}
	return &appsv1.Deployment{
		Namespace: AgentNamespace, Name: agentDeploymentName, Labels: labels,
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels, Annotations: map[string]string{"from": "git"}},
				Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "agent", Image: "agent:git"}}},
			},
		},
	}
}

// TestRenewAgent: a renewal writes the new credentials and restarts the
// agent, touching nothing else in its Deployment.
func TestRenewAgent(t *testing.T) {
	ctx := context.Background()
	c := testClient(t)
	if err := c.Create(ctx, agentDeployment()); err != nil {
		t.Fatal(err)
	}
	creds, err := testIssuer(t).Issue("prod")
	if err != nil {
		t.Fatal(err)
	}
	plan := workloadPlan(t, "")
	plan.Agent = creds
	if err := (&KubeInstaller{}).renew(ctx, c, plan); err != nil {
		t.Fatal(err)
	}

	tls := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: AgentNamespace, Name: AgentClientSecret}, tls); err != nil {
		t.Fatal(err)
	}
	if string(tls.Data[corev1.TLSCertKey]) != string(creds.Cert) || string(tls.Data[corev1.TLSPrivateKeyKey]) != string(creds.Key) {
		t.Error("the client Secret doesn't hold the new certificate")
	}
	d := &appsv1.Deployment{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: AgentNamespace, Name: agentDeploymentName}, d); err != nil {
		t.Fatal(err)
	}
	notAfter, _ := creds.NotAfter()
	ann := d.Spec.Template.Annotations
	if ann[renewedAtAnnotation] != notAfter.UTC().Format(time.RFC3339) {
		t.Errorf("agent not restarted: annotations %v", ann)
	}
	if ann["from"] != "git" || d.Spec.Template.Spec.Containers[0].Image != "agent:git" {
		t.Errorf("the renewal changed what git owns: %+v", d.Spec.Template)
	}
}

// TestDeploymentAvailable: a Deployment counts as Available only once
// its latest rollout is, as after the agent is restarted.
func TestDeploymentAvailable(t *testing.T) {
	d := agentDeployment()
	d.Generation = 2
	markRolledOut(d)
	if !deploymentAvailable(d) {
		t.Fatal("a rolled-out Deployment isn't Available")
	}
	d.Generation = 3
	if deploymentAvailable(d) {
		t.Error("Available before the controller saw the restart")
	}
	d.Status.ObservedGeneration = 3
	d.Status.UpdatedReplicas = 0
	if deploymentAvailable(d) {
		t.Error("Available before the restarted pods were up")
	}
	d.Status.UpdatedReplicas, d.Status.Replicas = 1, 2
	if deploymentAvailable(d) {
		t.Error("Available while old pods remain")
	}
}

// TestRenewAgentRefuses: no agent to restart, or no credentials.
func TestRenewAgentRefuses(t *testing.T) {
	ctx := context.Background()
	creds, err := testIssuer(t).Issue("prod")
	if err != nil {
		t.Fatal(err)
	}
	plan := workloadPlan(t, "")
	plan.Agent = creds
	if err := (&KubeInstaller{}).renew(ctx, testClient(t), plan); err == nil || !strings.Contains(err.Error(), "no argocd-agent Deployment") {
		t.Errorf("renewed without an agent: %v", err)
	}
	plan.Agent = nil
	if err := (&KubeInstaller{}).renew(ctx, testClient(t), plan); err == nil {
		t.Error("renewed without credentials")
	}
}

// renewRecorder is an Installer that records which of its methods Run
// called.
type renewRecorder struct{ installed, renewed int }

func (r *renewRecorder) Install(context.Context, []byte, *Plan) error { r.installed++; return nil }

func (r *renewRecorder) RenewAgent(_ context.Context, _ []byte, plan *Plan) error {
	if plan.Agent == nil {
		return errNoAgent
	}
	r.renewed++
	return nil
}

var errNoAgent = errors.New("no agent")

// TestRunRenewAgent: in renewal mode, Run creates nothing, refuses a
// cluster that isn't there, and renews one that is without installing.
func TestRunRenewAgent(t *testing.T) {
	ctx := context.Background()
	cloud := fake.NewCloud()
	creds, err := testIssuer(t).Issue(hub)
	if err != nil {
		t.Fatal(err)
	}
	opts := fakeOpts(cloud)
	rec := &renewRecorder{}
	opts.Installer, opts.Agent, opts.RenewAgent = rec, creds, true

	b, _ := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if _, err := Run(ctx, b, hub, opts); err == nil || !strings.Contains(err.Error(), "doesn't create it") {
		t.Fatalf("renewed a cluster that isn't there: %v", err)
	}
	if cloud.Len() != 0 {
		t.Fatalf("a renewal created %d resources", cloud.Len())
	}

	// Bootstrap it, then renew.
	boot := fakeOpts(cloud)
	b, _ = Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if _, err := Run(ctx, b, hub, boot); err != nil {
		t.Fatal(err)
	}
	b, _ = Parse(readExample(t, "../../examples/fake/hub.yaml"))
	res, err := Run(ctx, b, hub, opts)
	if err != nil {
		t.Fatal(err)
	}
	if rec.renewed != 1 || rec.installed != 0 || len(res.Kubeconfig) == 0 {
		t.Errorf("renewed %d, installed %d", rec.renewed, rec.installed)
	}

	opts.Agent = nil
	b, _ = Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if _, err := Run(ctx, b, hub, opts); err == nil {
		t.Error("renewed without credentials")
	}
}

// TestLaunchKey: each renewal is a launch of its own.
func TestLaunchKey(t *testing.T) {
	s := &v1alpha1.Seed{}
	s.UID = "abc"
	if LaunchKey(s) != "abc" {
		t.Errorf("bootstrap key %s", LaunchKey(s))
	}
	s.Status.Phase = v1alpha1.SeedRenewing
	s.Status.AgentCertificate = &v1alpha1.SeedAgentCertificate{Renewals: 2}
	if LaunchKey(s) != "abc-renew-2" {
		t.Errorf("renewal key %s", LaunchKey(s))
	}
}

// TestPayloadRenewAgent: the payload's renewal flag reaches Run's options.
func TestPayloadRenewAgent(t *testing.T) {
	opts, err := Payload{Cluster: hub, RenewAgent: true}.RunOptions(Options{})
	if err != nil || !opts.RenewAgent {
		t.Errorf("RenewAgent not passed on: %v", err)
	}
}
