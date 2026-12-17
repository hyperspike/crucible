// Package integration runs a workload cluster's whole bootstrap against
// two real API servers (envtest): a hub, where crucible-operator's Seed
// controller launches the seed, and the workload, where the seed installs
// add-ons, crucible-operator and argocd-agent and hands the cluster its
// own resources. The cloud is the Fake provider; the seed runs
// in-process, as the Fake provider's launcher runs it.
package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/controller"
	_ "hyperspike.io/crucible/pkg/provider/fake"
	"hyperspike.io/crucible/pkg/seed"
	"hyperspike.io/crucible/pkg/seed/seedtest"
)

const (
	kubeSystem = "kube-system"
	clusterA   = "prod-a"
	timeout    = 60 * time.Second
	principal  = "agent.hub.example.com:8443"
)

var (
	scheme   = runtime.NewScheme()
	hub      client.Client
	workload client.Client
	// hubCA is the hub's argocd-agent CA Secret.
	hubCA *corev1.Secret
	// seedKey is the seed's key; Seeds name its public key.
	seedKey *seed.SeedKey
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	logf.SetLogger(zap.New(zap.WriteTo(os.Stderr), zap.UseDevMode(true)))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			panic(err)
		}
	}
	assets := envtestAssets()

	hubEnv := &envtest.Environment{
		CRDDirectoryPaths:     []string{filepath.Join("..", "..", "config", "crd", "bases")},
		ErrorIfCRDPathMissing: true,
		BinaryAssetsDirectory: assets,
	}
	// The workload starts empty: the seed's crucible-operator manifests
	// bring the CRDs.
	workloadEnv := &envtest.Environment{BinaryAssetsDirectory: assets}
	hubCfg, err := hubEnv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "hub API server:", err)
		return 1
	}
	defer func() { _ = hubEnv.Stop() }()
	workloadCfg, err := workloadEnv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "workload API server:", err)
		return 1
	}
	defer func() { _ = workloadEnv.Stop() }()

	if hub, err = client.New(hubCfg, client.Options{Scheme: scheme}); err != nil {
		panic(err)
	}
	if workload, err = client.New(workloadCfg, client.Options{Scheme: scheme}); err != nil {
		panic(err)
	}
	// What the seed reaches the workload with: an admin, as the
	// cluster's creator is on EKS.
	admin, err := workloadEnv.AddUser(envtest.User{Name: "seed", Groups: []string{"system:masters"}}, nil)
	if err != nil {
		panic(err)
	}
	kubeconfig, err := admin.KubeConfig()
	if err != nil {
		panic(err)
	}

	if seedKey, err = seed.GenerateSeedKey(); err != nil {
		panic(err)
	}
	installer, err := newInstaller()
	if err != nil {
		panic(err)
	}
	seed.DefaultLocal.Options = seed.Options{
		PollInterval: 10 * time.Millisecond,
		Timeout:      timeout,
		SeedKey:      seedKey,
		// The Fake provider's kubeconfig reaches nothing; the seed
		// installs into the workload API server instead.
		Installer: installTo{kubeconfig: kubeconfig, k: installer},
		Log:       logf.Log.WithName("seed"),
	}

	// The hub: its argocd-agent CA, and crucible-operator.
	if err := hub.Create(ctx, &corev1.Namespace{Name: controller.DefaultAgentCA.Namespace}); err != nil {
		panic(err)
	}
	hubCA = seedtest.CA(panicT{}, controller.DefaultAgentCA.Namespace, controller.DefaultAgentCA.Name)
	if err := hub.Create(ctx, hubCA.DeepCopy()); err != nil {
		panic(err)
	}
	mgr, err := ctrl.NewManager(hubCfg, ctrl.Options{Scheme: scheme, Metrics: metricsserver.Options{BindAddress: "0"}})
	if err != nil {
		panic(err)
	}
	if err := controller.Setup(mgr, controller.Options{Poll: 100 * time.Millisecond}); err != nil {
		panic(err)
	}
	go func() {
		if err := mgr.Start(ctx); err != nil {
			fmt.Fprintln(os.Stderr, "hub manager:", err)
		}
	}()
	// The workload has no kubelet: this stands in for one, reporting
	// every Deployment Available once it exists.
	go kubelet(ctx, workload)

	return m.Run()
}

// newInstaller is the seed's KubeInstaller, with the test's manifests:
// crucible's real CRDs and a stand-in operator, argocd-agent per mode,
// and the Fake provider's add-ons.
func newInstaller() (*seed.KubeInstaller, error) {
	crds, err := filepath.Glob(filepath.Join("..", "..", "config", "crd", "bases", "*.yaml"))
	if err != nil {
		return nil, err
	}
	var operator []string
	for _, f := range append(crds, filepath.Join("testdata", "operator.yaml")) {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		operator = append(operator, string(b))
	}
	agent, err := os.ReadFile(filepath.Join("testdata", "agent.yaml"))
	if err != nil {
		return nil, err
	}
	addons, err := seed.LoadAddons(filepath.Join("testdata", "addons"))
	if err != nil {
		return nil, err
	}
	return &seed.KubeInstaller{
		Operator: []byte(strings.Join(operator, "\n---\n")),
		Agents: map[v1alpha1.AgentMode][]byte{
			v1alpha1.AgentAutonomous: []byte(strings.Replace(string(agent), "MODE", "autonomous", 1)),
			v1alpha1.AgentManaged:    []byte(strings.Replace(string(agent), "MODE", "managed", 1)),
		},
		Addons:       addons,
		Timeout:      timeout,
		Wait:         timeout,
		WaitInterval: 50 * time.Millisecond,
	}, nil
}

// installTo installs into a fixed cluster, whatever kubeconfig the
// provider handed over.
type installTo struct {
	kubeconfig []byte
	k          *seed.KubeInstaller
}

func (i installTo) Install(ctx context.Context, _ []byte, plan *seed.Plan) error {
	return i.k.Install(ctx, i.kubeconfig, plan)
}

func (i installTo) RenewAgent(ctx context.Context, _ []byte, plan *seed.Plan) error {
	return i.k.RenewAgent(ctx, i.kubeconfig, plan)
}

func kubelet(ctx context.Context, c client.Client) {
	for ctx.Err() == nil {
		list := &appsv1.DeploymentList{}
		if c.List(ctx, list) == nil {
			for i := range list.Items {
				d := &list.Items[i]
				n := int32(1)
				if d.Spec.Replicas != nil {
					n = *d.Spec.Replicas
				}
				if d.Status.ObservedGeneration == d.Generation && len(d.Status.Conditions) > 0 {
					continue
				}
				d.Status.ObservedGeneration = d.Generation
				d.Status.Replicas, d.Status.UpdatedReplicas, d.Status.ReadyReplicas, d.Status.AvailableReplicas = n, n, n, n
				d.Status.Conditions = []appsv1.DeploymentCondition{{
					Type: appsv1.DeploymentAvailable, Status: corev1.ConditionTrue,
					Reason: "MinimumReplicasAvailable", LastUpdateTime: metaNow(), LastTransitionTime: metaNow(),
				}}
				_ = c.Status().Update(ctx, d)
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// launchSeed puts a workload cluster called name on the hub, as Argo CD
// would from git: its seed ProviderConfig, the manifests ConfigMap and the
// Seed.
//
// opts change the Seed before it's created, in a namespace that exists.
func launchSeed(
	t *testing.T, name string, mode v1alpha1.AgentMode, karpenter bool, opts ...func(*v1alpha1.Seed),
) *v1alpha1.Seed {
	t.Helper()
	ctx := t.Context()
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "fake", "hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	clusterSpec := fmt.Sprintf("role: Workload\n  hub:\n    principal: %s\n    mode: %s", principal, mode)
	if karpenter {
		clusterSpec += "\n  aws:\n    karpenter: {}"
	}
	manifests := strings.NewReplacer(
		"name: hub", "name: "+name,
		"role: Hub", clusterSpec,
		"name: system", "name: "+name+"-system",
		"name: fake\n", "name: "+name+"\n",
	).Replace(string(b))

	ns := &corev1.Namespace{GenerateName: "infra-"}
	if err := hub.Create(ctx, ns); err != nil {
		t.Fatal(err)
	}
	pc := &v1alpha1.ProviderConfig{
		Name: name + "-seed",
		Spec: v1alpha1.ProviderConfigSpec{Provider: v1alpha1.ProviderFake, Region: "local"},
	}
	if err := hub.Create(ctx, pc); err != nil {
		t.Fatal(err)
	}
	if err := hub.Create(ctx, &corev1.ConfigMap{
		Namespace: ns.Name, Name: name + "-manifests",
		Data: map[string]string{"cluster.yaml": manifests},
	}); err != nil {
		t.Fatal(err)
	}
	s := &v1alpha1.Seed{
		Namespace: ns.Name, Name: name,
		Spec: v1alpha1.SeedSpec{
			ProviderConfigRef: v1alpha1.LocalReference{Name: pc.Name},
			Method:            v1alpha1.SeedFunction,
			Function:          "local",
			PublicKey:         seedKey.PublicKey(),
			Manifests:         v1alpha1.LocalReference{Name: name + "-manifests"},
			Cluster:           name,
		},
	}
	for _, opt := range opts {
		opt(s)
	}
	if err := hub.Create(ctx, s); err != nil {
		t.Fatal(err)
	}
	return s
}

func waitComplete(t *testing.T, s *v1alpha1.Seed) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if err := hub.Get(t.Context(), client.ObjectKeyFromObject(s), s); err != nil {
			t.Fatal(err)
		}
		if s.Status.Phase == v1alpha1.SeedComplete {
			return
		}
		if s.Status.Phase == v1alpha1.SeedFailed || time.Now().After(deadline) {
			t.Fatalf("seed %s is %s: %+v", s.Name, s.Status.Phase, s.Status.Conditions)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestHandover: a Seed on the hub ends with a workload cluster that has
// its add-ons, crucible-operator with its own resources, and an agent
// that can authenticate to the hub's principal.
func TestHandover(t *testing.T) {
	ctx := t.Context()
	s := launchSeed(t, clusterA, v1alpha1.AgentAutonomous, false)
	waitComplete(t, s)
	if !meta.IsStatusConditionTrue(s.Status.Conditions, v1alpha1.ConditionReady) {
		t.Errorf("Complete, but not Ready: %+v", s.Status.Conditions)
	}

	t.Run("add-ons", func(t *testing.T) {
		cm := &corev1.ConfigMap{}
		if err := workload.Get(ctx, client.ObjectKey{Namespace: kubeSystem, Name: "network"}, cm); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(cm.Data["apiServer"], ".fake.invalid:443") || cm.Data["clusterDNS"] != "10.96.0.10" ||
			cm.Data["cluster"] != clusterA {
			t.Errorf("add-on rendered %v", cm.Data)
		}
		w := &unstructured.Unstructured{}
		w.SetGroupVersionKind(schema.GroupVersionKind{Group: "example.com", Version: "v1", Kind: "Widget"})
		if err := workload.Get(ctx, client.ObjectKey{Namespace: kubeSystem, Name: "default"}, w); err != nil {
			t.Fatalf("an object of a CRD from the same add-on: %v", err)
		}
		karpenter := client.ObjectKey{Namespace: kubeSystem, Name: "karpenter"}
		if err := workload.Get(ctx, karpenter, &corev1.ConfigMap{}); err == nil {
			t.Error("the Karpenter add-on was applied to a cluster without Karpenter")
		}
	})

	t.Run("own resources", func(t *testing.T) {
		cl := &v1alpha1.Cluster{}
		if err := workload.Get(ctx, client.ObjectKey{Namespace: seed.DefaultNamespace, Name: clusterA}, cl); err != nil {
			t.Fatal(err)
		}
		if cl.Spec.Role != v1alpha1.RoleWorkload || cl.Spec.Hub == nil || cl.Spec.Hub.Principal != principal {
			t.Errorf("Cluster spec %+v", cl.Spec)
		}
		if err := workload.Get(ctx, client.ObjectKey{Name: clusterA}, &v1alpha1.ProviderConfig{}); err != nil {
			t.Error(err)
		}
		pool := client.ObjectKey{Namespace: seed.DefaultNamespace, Name: clusterA + "-system"}
		if err := workload.Get(ctx, pool, &v1alpha1.NodePool{}); err != nil {
			t.Error(err)
		}
	})

	t.Run("agent", func(t *testing.T) {
		checkAgent(t, clusterA, "autonomous")
		// The hub made the namespace its principal maps the agent to.
		if err := hub.Get(ctx, client.ObjectKey{Name: clusterA}, &corev1.Namespace{}); err != nil {
			t.Error(err)
		}
	})
}

// TestHandoverManagedWithKarpenter: the cluster's agent mode picks the
// agent's manifests, and Karpenter's add-ons go only where it's wanted.
// TestRenewAgent: asked to, the hub renews a Complete workload's agent
// certificate through the seed, which writes it and restarts the agent;
// the cluster's own resources are left alone.
func TestRenewAgent(t *testing.T) {
	ctx := t.Context()
	s := launchSeed(t, "prod-c", v1alpha1.AgentAutonomous, false)
	waitComplete(t, s)
	agentSecret := client.ObjectKey{Namespace: seed.AgentNamespace, Name: seed.AgentClientSecret}
	before := &corev1.Secret{}
	if err := workload.Get(ctx, agentSecret, before); err != nil {
		t.Fatal(err)
	}
	// Someone changes the Cluster through git; a renewal mustn't undo it.
	cl := &v1alpha1.Cluster{}
	clusterKey := client.ObjectKey{Namespace: seed.DefaultNamespace, Name: "prod-c"}
	if err := workload.Get(ctx, clusterKey, cl); err != nil {
		t.Fatal(err)
	}
	cl.Labels = map[string]string{"changed": "by-git"}
	if err := workload.Update(ctx, cl); err != nil {
		t.Fatal(err)
	}
	firstNotAfter := s.Status.AgentCertificate.NotAfter.Time

	patch := client.MergeFrom(s.DeepCopy())
	s.Annotations = map[string]string{v1alpha1.AnnotationRenewAgent: "rotate-1"}
	if err := hub.Patch(ctx, s, patch); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(timeout)
	for {
		if err := hub.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
			t.Fatal(err)
		}
		c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionAgentCertificateReady)
		renewed := c != nil && c.Reason == "Renewed" && s.Status.AgentCertificate.Renewals == 1
		if s.Status.Phase == v1alpha1.SeedComplete && renewed {
			break
		}
		if c != nil && c.Status == metav1.ConditionFalse {
			t.Fatalf("renewal failed: %s", c.Message)
		}
		if time.Now().After(deadline) {
			t.Fatalf("seed %s is %s: %+v", s.Name, s.Status.Phase, s.Status.Conditions)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !meta.IsStatusConditionTrue(s.Status.Conditions, v1alpha1.ConditionReady) {
		t.Errorf("not Ready after a renewal: %+v", s.Status.Conditions)
	}
	// Status keeps whole seconds, and a renewal can take less than one.
	if s.Status.AgentCertificate.NotAfter.Time.Before(firstNotAfter) {
		t.Errorf("notAfter %v went back from %v", s.Status.AgentCertificate.NotAfter, firstNotAfter)
	}

	after := &corev1.Secret{}
	if err := workload.Get(ctx, agentSecret, after); err != nil {
		t.Fatal(err)
	}
	if string(after.Data[corev1.TLSCertKey]) == string(before.Data[corev1.TLSCertKey]) {
		t.Error("the agent's certificate wasn't replaced")
	}
	checkAgent(t, "prod-c", "autonomous")
	d := &appsv1.Deployment{}
	agent := client.ObjectKey{Namespace: seed.AgentNamespace, Name: "argocd-agent-agent"}
	if err := workload.Get(ctx, agent, d); err != nil {
		t.Fatal(err)
	}
	if d.Spec.Template.Annotations["crucible.hyperspike.io/agent-certificate-not-after"] == "" {
		t.Error("the agent wasn't restarted")
	}
	if err := workload.Get(ctx, clusterKey, cl); err != nil {
		t.Fatal(err)
	}
	if cl.Labels["changed"] != "by-git" {
		t.Error("the renewal re-applied the Cluster")
	}
}

func TestHandoverManagedWithKarpenter(t *testing.T) {
	s := launchSeed(t, "prod-b", v1alpha1.AgentManaged, true)
	waitComplete(t, s)
	checkAgent(t, "prod-b", "managed")
	cm := &corev1.ConfigMap{}
	if err := workload.Get(t.Context(), client.ObjectKey{Namespace: kubeSystem, Name: "karpenter"}, cm); err != nil {
		t.Fatalf("Karpenter's add-on: %v", err)
	}
	if cm.Data["cluster"] != "prod-b" {
		t.Errorf("Karpenter add-on %v", cm.Data)
	}
}

// checkAgent checks the workload's argocd-agent: installed for mode,
// pointed at the hub with mTLS, holding a client certificate for cluster
// that the hub's CA verifies, and the CA without its key.
func checkAgent(t *testing.T, cluster, mode string) {
	t.Helper()
	ctx := t.Context()
	d := &appsv1.Deployment{}
	agentKey := func(name string) client.ObjectKey {
		return client.ObjectKey{Namespace: seed.AgentNamespace, Name: name}
	}
	if err := workload.Get(ctx, agentKey("argocd-agent-agent"), d); err != nil {
		t.Fatal(err)
	}
	if d.Labels["crucible.test/mode"] != mode {
		t.Errorf("installed the %s agent, want %s", d.Labels["crucible.test/mode"], mode)
	}
	cm := &corev1.ConfigMap{}
	if err := workload.Get(ctx, agentKey(seed.AgentParamsConfig), cm); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"agent.server.address":          "agent.hub.example.com",
		"agent.server.port":             "8443",
		"agent.mode":                    mode,
		"agent.creds":                   "mtls:any",
		"agent.tls.root-ca-secret-name": "argocd-agent-ca",
	} {
		if cm.Data[k] != want {
			t.Errorf("%s = %q, want %q", k, cm.Data[k], want)
		}
	}

	clientTLS := &corev1.Secret{}
	if err := workload.Get(ctx, agentKey(seed.AgentClientSecret), clientTLS); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(clientTLS.Data[corev1.TLSCertKey], clientTLS.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		t.Fatalf("the agent's certificate and key don't match: %v", err)
	}
	if pair.Leaf.Subject.CommonName != cluster {
		t.Errorf("agent certificate CN %q, want %q", pair.Leaf.Subject.CommonName, cluster)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(hubCA.Data[corev1.TLSCertKey])
	verify := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if _, err := pair.Leaf.Verify(verify); err != nil {
		t.Errorf("the hub's CA doesn't verify the agent's client certificate: %v", err)
	}

	ca := &corev1.Secret{}
	if err := workload.Get(ctx, agentKey(seed.AgentCASecret), ca); err != nil {
		t.Fatal(err)
	}
	if string(ca.Data["ca.crt"]) != string(hubCA.Data[corev1.TLSCertKey]) {
		t.Error("the agent's CA isn't the hub's")
	}
	for k, v := range ca.Data {
		if strings.Contains(string(v), "PRIVATE KEY") {
			t.Errorf("the agent's CA Secret holds a private key in %s", k)
		}
	}
}

// TestGitAccess: the workload's Argo CD gets the repo the Seed names, and
// its new token when it changes on the hub.
func TestGitAccess(t *testing.T) {
	ctx := t.Context()
	const url = "https://workloads.example.com/workloads/prod-d.git"
	var token *corev1.Secret
	s := launchSeed(t, "prod-d", v1alpha1.AgentAutonomous, false, func(s *v1alpha1.Seed) {
		token = &corev1.Secret{
			Namespace: s.Namespace, Name: "prod-d-git",
			Data: map[string][]byte{"username": []byte("workload-prod-d"), "token": []byte("first")},
		}
		ca := &corev1.ConfigMap{Namespace: s.Namespace, Name: "git-ca", Data: map[string]string{"ca.crt": "CA"}}
		for _, o := range []client.Object{token, ca} {
			if err := hub.Create(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
		s.Spec.Git = &v1alpha1.SeedGit{
			URL:         url,
			Credentials: v1alpha1.LocalReference{Name: token.Name},
			CA:          &v1alpha1.LocalReference{Name: ca.Name},
		}
	})
	waitComplete(t, s)

	password := func() string {
		t.Helper()
		repo := &corev1.Secret{}
		key := client.ObjectKey{Namespace: seed.AgentNamespace, Name: seed.GitRepoSecret}
		if err := workload.Get(ctx, key, repo); err != nil {
			t.Fatal(err)
		}
		if string(repo.Data["url"]) != url || string(repo.Data["username"]) != "workload-prod-d" ||
			repo.Labels["argocd.argoproj.io/secret-type"] != "repository" {
			t.Errorf("repository Secret: labels %v, url %s", repo.Labels, repo.Data["url"])
		}
		return string(repo.Data["password"])
	}
	checkCA := func() {
		t.Helper()
		cm := &corev1.ConfigMap{}
		key := client.ObjectKey{Namespace: seed.AgentNamespace, Name: "argocd-tls-certs-cm"}
		if err := workload.Get(ctx, key, cm); err != nil {
			t.Fatal(err)
		}
		if cm.Data["workloads.example.com"] != "CA" || cm.Labels["app.kubernetes.io/part-of"] != "argocd" {
			t.Errorf("argocd-tls-certs-cm: labels %v, data %v", cm.Labels, cm.Data)
		}
	}
	if got := password(); got != "first" {
		t.Errorf("token %q", got)
	}
	checkCA()
	if s.Status.Git == nil || s.Status.Git.Source == "" || strings.Contains(s.Status.Git.Source, "first") {
		t.Errorf("status.git = %+v", s.Status.Git)
	}
	source := s.Status.Git.Source

	// forge-operator replaces the token.
	token.Data["token"] = []byte("second")
	if err := hub.Update(ctx, token); err != nil {
		t.Fatal(err)
	}
	// Stands in for the hub's next look, which is minutes away.
	patch := client.MergeFrom(s.DeepCopy())
	s.Labels = map[string]string{"poked": "true"}
	if err := hub.Patch(ctx, s, patch); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(timeout)
	for s.Status.Phase != v1alpha1.SeedComplete || s.Status.Git.Source == source {
		if time.Now().After(deadline) {
			t.Fatalf("the new token wasn't delivered: %s, %+v", s.Status.Phase, s.Status.Conditions)
		}
		time.Sleep(100 * time.Millisecond)
		if err := hub.Get(ctx, client.ObjectKeyFromObject(s), s); err != nil {
			t.Fatal(err)
		}
	}
	if got := password(); got != "second" {
		t.Errorf("token %q after it was replaced", got)
	}
	checkCA()
	if n := s.Status.AgentCertificate.Renewals; n != 1 {
		t.Errorf("%d renewals, want 1", n)
	}
}

// TestGitAccessMissing: a Seed waits for its git credentials rather than
// bootstrapping a cluster that can't reach git.
func TestGitAccessMissing(t *testing.T) {
	s := launchSeed(t, "prod-e", v1alpha1.AgentAutonomous, false, func(s *v1alpha1.Seed) {
		s.Spec.Git = &v1alpha1.SeedGit{
			URL: "https://workloads.example.com/workloads/prod-e.git", Credentials: v1alpha1.LocalReference{Name: "not-yet"}}
	})
	deadline := time.Now().Add(timeout)
	for {
		if err := hub.Get(t.Context(), client.ObjectKeyFromObject(s), s); err != nil {
			t.Fatal(err)
		}
		if c := meta.FindStatusCondition(s.Status.Conditions, v1alpha1.ConditionReady); c != nil {
			if c.Reason != "GitCredentials" || s.Status.Phase != v1alpha1.SeedPending {
				t.Errorf("%s, %s: %s", s.Status.Phase, c.Reason, c.Message)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no Ready condition")
		}
		time.Sleep(100 * time.Millisecond)
	}
}
