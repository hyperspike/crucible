package seed

import (
	"context"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"hyperspike.io/crucible/api/v1alpha1"
)

const clientIDAnnotation = "azure.workload.identity/client-id"

const operatorSA = `apiVersion: v1
kind: Namespace
metadata:
  name: crucible-system
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: crucible-controller-manager
  namespace: crucible-system
  annotations:
    keep: me
`

// TestInstallAnnotatesServiceAccounts: an Identity's ServiceAccount gets
// its annotations, in the manifests before they're applied when it's
// there, and afterwards when it already exists in the cluster. One that
// doesn't exist yet isn't created.
func TestInstallAnnotatesServiceAccounts(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	existing := &corev1.ServiceAccount{}
	existing.Namespace, existing.Name = "kube-system", "external-dns"
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()

	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(hub)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(ns, name, clientID string) *v1alpha1.Identity {
		id := &v1alpha1.Identity{}
		id.Namespace, id.Name = DefaultNamespace, name
		id.Spec.ServiceAccount = v1alpha1.ServiceAccountReference{Namespace: ns, Name: name}
		id.Status.ServiceAccountAnnotations = map[string]string{clientIDAnnotation: clientID}
		return id
	}
	none := identity("x", "y", "")
	none.Status.ServiceAccountAnnotations = nil
	plan.Identities = []*v1alpha1.Identity{
		identity("crucible-system", "crucible-controller-manager", "operator-id"),
		identity("kube-system", "external-dns", "dns-id"),
		identity("karpenter", "karpenter", "karpenter-id"),
		none,
	}

	if err := (&KubeInstaller{Operator: []byte(operatorSA)}).apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[client.ObjectKey]map[string]string{
		{Namespace: "crucible-system", Name: "crucible-controller-manager"}: {"keep": "me", clientIDAnnotation: "operator-id"},
		{Namespace: "kube-system", Name: "external-dns"}:                    {clientIDAnnotation: "dns-id"},
	} {
		sa := &corev1.ServiceAccount{}
		if err := c.Get(ctx, key, sa); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		for k, v := range want {
			if sa.Annotations[k] != v {
				t.Errorf("%s: annotations %v, want %s=%s", key, sa.Annotations, k, v)
			}
		}
	}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "karpenter", Name: "karpenter"}, &corev1.ServiceAccount{}); err == nil {
		t.Error("a ServiceAccount that didn't exist was created")
	}
}

// TestInstallWritesClusterCredentials: the cluster's token lands in the
// Secret its ProviderConfig names.
func TestInstallWritesClusterCredentials(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(hub)
	if err != nil {
		t.Fatal(err)
	}
	pc := plan.ProviderConfig
	pc.Spec.Credentials = v1alpha1.Credentials{
		Source:    v1alpha1.CredentialsSecret,
		SecretRef: &v1alpha1.SecretKeyReference{Namespace: DefaultNamespace, Name: testSecret, Key: "token"},
	}
	if plan.Credentials, err = clusterCredentials(pc, testToken); err != nil {
		t.Fatal(err)
	}
	if err := (&KubeInstaller{Operator: []byte(operatorSA)}).apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}
	s := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: DefaultNamespace, Name: testSecret}, s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data["token"]) != testToken {
		t.Fatalf("Secret data %v", s.Data)
	}
}

func testClient(t *testing.T) client.Client {
	t.Helper()
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	return fake.NewClientBuilder().WithScheme(scheme).Build()
}

// workloadPlan is the fake example as a Workload cluster, with the agent
// credentials a hub would hand it.
func workloadPlan(t *testing.T, mode v1alpha1.AgentMode) *Plan {
	t.Helper()
	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(hub)
	if err != nil {
		t.Fatal(err)
	}
	plan.Cluster.Spec.Role = v1alpha1.RoleWorkload
	plan.Cluster.Spec.Hub = &v1alpha1.HubReference{Principal: "agent.hub.example.com:8443", Mode: mode}
	plan.Agent = &AgentCredentials{CA: []byte("ca"), Cert: []byte("cert"), Key: []byte("key")}
	return plan
}

const agentManifests = `apiVersion: v1
kind: Namespace
metadata:
  name: argocd
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-agent-params
  namespace: argocd
data:
  agent.creds: userpass:/app/config/creds/userpass.creds
  agent.mode: autonomous
  agent.server.address: argocd-agent-principal.example.com
  agent.log.level: info
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: argocd-agent-agent
  namespace: argocd
  labels: {mode: MODE}
spec:
  selector: {matchLabels: {app: agent}}
  template:
    metadata: {labels: {app: agent}}
    spec: {containers: [{name: agent, image: agent}]}
`

func agents() map[v1alpha1.AgentMode][]byte {
	return map[v1alpha1.AgentMode][]byte{
		v1alpha1.AgentAutonomous: []byte(strings.Replace(agentManifests, "MODE", "autonomous", 1)),
		v1alpha1.AgentManaged:    []byte(strings.Replace(agentManifests, "MODE", "managed", 1)),
	}
}

// TestInstallAgent: the agent for the cluster's mode is installed, pointed
// at the hub's principal with mTLS, and its credentials are where it
// reads them.
func TestInstallAgent(t *testing.T) {
	ctx := context.Background()
	c := testClient(t)
	plan := workloadPlan(t, v1alpha1.AgentManaged)
	if err := (&KubeInstaller{Operator: []byte(operatorSA), Agents: agents()}).apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}
	d := &appsv1.Deployment{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: AgentNamespace, Name: agentDeploymentName}, d); err != nil {
		t.Fatal(err)
	}
	if d.Labels["mode"] != "managed" {
		t.Errorf("installed the %s agent", d.Labels["mode"])
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: AgentNamespace, Name: AgentParamsConfig}, cm); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"agent.server.address": "agent.hub.example.com",
		"agent.server.port":    "8443",
		"agent.mode":           "managed",
		"agent.creds":          "mtls:any",
		"agent.log.level":      "info",
	} {
		if cm.Data[k] != want {
			t.Errorf("%s = %q, want %q", k, cm.Data[k], want)
		}
	}
	tlsSecret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: AgentNamespace, Name: AgentClientSecret}, tlsSecret); err != nil {
		t.Fatal(err)
	}
	if tlsSecret.Type != corev1.SecretTypeTLS || string(tlsSecret.Data["tls.crt"]) != "cert" || string(tlsSecret.Data["tls.key"]) != "key" {
		t.Errorf("client Secret %+v", tlsSecret)
	}
	caSecret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: AgentNamespace, Name: AgentCASecret}, caSecret); err != nil {
		t.Fatal(err)
	}
	if string(caSecret.Data["ca.crt"]) != "ca" || len(caSecret.Data) != 1 {
		t.Errorf("CA Secret data %v", caSecret.Data)
	}
}

func TestInstallAgentRefuses(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		k    *KubeInstaller
		plan func(*Plan)
		want string
	}{
		"no manifests for the mode": {
			k:    &KubeInstaller{Agents: map[v1alpha1.AgentMode][]byte{v1alpha1.AgentManaged: []byte(agentManifests)}},
			want: "mode Autonomous",
		},
		"no credentials": {
			k:    &KubeInstaller{Agents: agents()},
			plan: func(p *Plan) { p.Agent = nil },
			want: "no credentials",
		},
		"nothing to point at the hub": {
			k:    &KubeInstaller{Agents: map[v1alpha1.AgentMode][]byte{v1alpha1.AgentAutonomous: []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: argocd\n")}},
			want: "argocd-agent-params",
		},
	} {
		t.Run(name, func(t *testing.T) {
			plan := workloadPlan(t, "")
			if tc.plan != nil {
				tc.plan(plan)
			}
			tc.k.Operator = []byte(operatorSA)
			err := tc.k.apply(ctx, testClient(t), plan)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestInstallAddons: add-ons go first, filled in from the cluster, and
// only those whose condition holds.
func TestInstallAddons(t *testing.T) {
	ctx := context.Background()
	c := testClient(t)
	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(hub)
	if err != nil {
		t.Fatal(err)
	}
	plan.Cluster.Status.Endpoint = "https://api.fake.invalid:6443"
	plan.Cluster.Status.ServiceCIDR = "10.96.0.0/12"
	dns, _ := ParseAddon("fake/10-dns.yaml", []byte(`apiVersion: v1
kind: ConfigMap
metadata:
  name: addon
  namespace: crucible-system
data:
  api: ${CRUCIBLE_API_HOST}:${CRUCIBLE_API_PORT}
  dns: ${CRUCIBLE_DNS_SERVICE_IP}
`))
	karpenter, _ := ParseAddon("fake/20-karpenter.yaml", []byte(`# crucible.hyperspike.io/when: karpenter
apiVersion: v1
kind: ConfigMap
metadata:
  name: karpenter-settings
  namespace: crucible-system
data:
  queue: ${CRUCIBLE_KARPENTER_INTERRUPTION_QUEUE}
`))
	k := &KubeInstaller{
		Operator: []byte(operatorSA),
		Addons:   map[v1alpha1.ProviderName][]Addon{v1alpha1.ProviderFake: {dns, karpenter}},
	}
	if err := k.apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: DefaultNamespace, Name: "addon"}, cm); err != nil {
		t.Fatal(err)
	}
	if cm.Data["api"] != "api.fake.invalid:6443" || cm.Data["dns"] != "10.96.0.10" {
		t.Errorf("add-on rendered %v", cm.Data)
	}
	if err := c.Get(ctx, client.ObjectKey{Namespace: DefaultNamespace, Name: "karpenter-settings"}, &corev1.ConfigMap{}); err == nil {
		t.Error("the Karpenter add-on was applied to a cluster without Karpenter")
	}
}

// markRolledOut sets d's status as the deployment controller would once
// its latest rollout is Available.
func markRolledOut(d *appsv1.Deployment) {
	n := int32(1)
	if d.Spec.Replicas != nil {
		n = *d.Spec.Replicas
	}
	d.Status.ObservedGeneration = d.Generation
	d.Status.Replicas, d.Status.UpdatedReplicas, d.Status.ReadyReplicas, d.Status.AvailableReplicas = n, n, n, n
	d.Status.Conditions = []appsv1.DeploymentCondition{{Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue}}
}

// TestInstallWaits: with Wait, Install returns once every Deployment it
// applied is Available, and fails if one never is.
func TestInstallWaits(t *testing.T) {
	ctx := context.Background()
	plan := workloadPlan(t, "")
	k := &KubeInstaller{Operator: []byte(operatorSA), Agents: agents(), Wait: 5 * time.Second, WaitInterval: 10 * time.Millisecond}

	c := testClient(t)
	go func() {
		key := client.ObjectKey{Namespace: AgentNamespace, Name: agentDeploymentName}
		for {
			d := &appsv1.Deployment{}
			if c.Get(ctx, key, d) == nil {
				markRolledOut(d)
				if c.Status().Update(ctx, d) == nil {
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	if err := k.apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}

	k.Wait = 100 * time.Millisecond
	err := k.apply(ctx, testClient(t), workloadPlan(t, ""))
	if err == nil || !strings.Contains(err.Error(), "argocd-agent-agent did not become Available") {
		t.Fatalf("err = %v", err)
	}
}

func TestAddonConditions(t *testing.T) {
	selfManaged := func(rook *v1alpha1.Rook) *Plan {
		return &Plan{Cluster: &v1alpha1.Cluster{Spec: v1alpha1.ClusterSpec{
			SelfManaged: &v1alpha1.SelfManagedCluster{Rook: rook}}}}
	}
	aws := &Plan{Cluster: &v1alpha1.Cluster{Spec: v1alpha1.ClusterSpec{
		AWS: &v1alpha1.AWSCluster{Karpenter: &v1alpha1.AWSKarpenter{}}}}}
	for _, c := range []struct {
		when string
		plan *Plan
		want bool
	}{
		{"", selfManaged(nil), true},
		{WhenRook, selfManaged(&v1alpha1.Rook{}), true},
		{WhenRook, selfManaged(nil), false},
		{WhenRook, aws, false},
		{WhenKarpenter, aws, true},
		{WhenKarpenter, selfManaged(&v1alpha1.Rook{}), false},
	} {
		if got := (Addon{When: c.when}).applies(c.plan); got != c.want {
			t.Errorf("%q applies to %+v: %v", c.when, c.plan.Cluster.Spec, got)
		}
	}
	if a, err := ParseAddon("r.yaml", []byte("# crucible.hyperspike.io/when: rook\nkind: X\n")); err != nil || a.When != WhenRook {
		t.Errorf("addon %+v, err %v", a, err)
	}
}
