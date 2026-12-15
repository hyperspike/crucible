package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=seeds,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=seeds/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;create

// SeedReconciler runs on a hub. It launches each Seed in the workload's
// cloud account and follows it to Complete. It never touches the
// workload cluster itself: once the seed has handed the cluster its own
// resources, the hub's part is over.
type SeedReconciler struct {
	client.Client
	Providers *Providers
	// PollInterval is how often a launched seed is polled; 0 means
	// DefaultPollInterval.
	PollInterval time.Duration
	// AgentCA is the hub's argocd-agent CA, a kubernetes.io/tls Secret.
	// The hub issues each workload's agent a client certificate from it.
	AgentCA types.NamespacedName
}

// Reconcile moves a Seed through Pending, Launched, Joined and Complete.
func (r *SeedReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	s := &v1alpha1.Seed{}
	if err := r.Get(ctx, req.NamespacedName, s); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	switch s.Status.Phase {
	case v1alpha1.SeedComplete, v1alpha1.SeedFailed:
		// Terminal. To retry a failed seed, delete it and create it again.
		return ctrl.Result{}, nil
	}

	cfg := &v1alpha1.ProviderConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: s.Spec.ProviderConfigRef.Name}, cfg); err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, ReasonProviderError, err.Error())
	}
	creds, err := r.Providers.Credentials(ctx, cfg)
	if err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, ReasonProviderError, err.Error())
	}
	launcher, err := seed.NewLauncher(ctx, cfg, creds)
	if err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, ReasonProviderError, err.Error())
	}

	switch s.Status.Phase {
	case "", v1alpha1.SeedPending:
		return r.launch(ctx, s, launcher, "seed is running in the workload account")

	case v1alpha1.SeedLaunched:
		state, msg, err := launcher.Poll(ctx, s)
		if err != nil {
			return r.finish(ctx, s, metav1.ConditionFalse, "PollFailed", err.Error())
		}
		switch state {
		case seed.LaunchLost:
			// The launcher forgot the seed, as after this operator
			// restarted. Launching again is safe: the seed adopts what
			// the first launch made.
			return r.launch(ctx, s, launcher, "seed relaunched: the hub lost track of the earlier launch")
		case seed.LaunchFailed:
			s.Status.Phase = v1alpha1.SeedFailed
			return r.finish(ctx, s, metav1.ConditionFalse, "SeedFailed", msg)
		case seed.LaunchSucceeded:
			// The seed returns only after the agent has registered with the
			// principal, so success means the workload has joined.
			s.Status.Phase = v1alpha1.SeedJoined
			return r.finish(ctx, s, metav1.ConditionFalse, "Joined", "the workload cluster manages itself; cleaning up the seed")
		}
		return r.finish(ctx, s, metav1.ConditionFalse, "Launched", "seed is running in the workload account")

	case v1alpha1.SeedJoined:
		if err := launcher.Cleanup(ctx, s); err != nil {
			return r.finish(ctx, s, metav1.ConditionFalse, "CleanupFailed", err.Error())
		}
		s.Status.Phase = v1alpha1.SeedComplete
		return r.finish(ctx, s, metav1.ConditionTrue, ReasonAvailable, "")
	}
	return ctrl.Result{}, fmt.Errorf("unknown phase %q", s.Status.Phase)
}

// launch builds the payload and launches the seed. A Seed that fails to
// launch stays Pending, or Launched if it was relaunching, and is retried.
func (r *SeedReconciler) launch(ctx context.Context, s *v1alpha1.Seed, launcher seed.Launcher, msg string) (ctrl.Result, error) {
	if s.Status.Phase == "" {
		s.Status.Phase = v1alpha1.SeedPending
	}
	payload, err := r.payload(ctx, s)
	if err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, "InvalidManifests", err.Error())
	}
	if payload.Agent, err = r.agent(ctx, s); err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, "AgentCredentials", err.Error())
	}
	launchID, err := launcher.Launch(ctx, s, payload)
	if err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, "LaunchFailed", err.Error())
	}
	s.Status.Phase, s.Status.LaunchID = v1alpha1.SeedLaunched, launchID
	return r.finish(ctx, s, metav1.ConditionFalse, "Launched", msg)
}

// payload builds the seed's payload from the manifests ConfigMap: every
// key's value, in key order, as one YAML stream.
func (r *SeedReconciler) payload(ctx context.Context, s *v1alpha1.Seed) (seed.Payload, error) {
	cm := &corev1.ConfigMap{}
	key := types.NamespacedName{Namespace: s.Namespace, Name: s.Spec.Manifests.Name}
	if err := r.Get(ctx, key, cm); err != nil {
		return seed.Payload{}, fmt.Errorf("manifests ConfigMap %s: %w", key.Name, err)
	}
	keys := make([]string, 0, len(cm.Data))
	for k := range cm.Data {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	docs := make([]string, 0, len(keys))
	for _, k := range keys {
		docs = append(docs, cm.Data[k])
	}
	p := seed.Payload{Cluster: s.Spec.Cluster, Manifests: strings.Join(docs, "\n---\n")}
	b, err := seed.Parse([]byte(p.Manifests))
	if err != nil {
		return p, err
	}
	plan, err := b.Plan(p.Cluster)
	if err != nil {
		return p, err
	}
	if plan.Cluster.Spec.Role != v1alpha1.RoleWorkload {
		return p, fmt.Errorf("cluster %s has role %s: a Seed bootstraps Workload clusters; bootstrap a hub with the crucible CLI", plan.Cluster.Name, plan.Cluster.Spec.Role)
	}
	// Checked here, before anything is launched, as the seed would check
	// it before creating anything.
	takesToken := plan.ProviderConfig.Spec.Credentials.Source == v1alpha1.CredentialsSecret
	switch ref := s.Spec.ClusterToken; {
	case takesToken && ref == nil:
		return p, fmt.Errorf("providerConfig %s takes its credentials from a Secret, so spec.clusterToken must name the new cluster's own API token",
			plan.ProviderConfig.Name)
	case !takesToken && ref != nil:
		return p, fmt.Errorf("spec.clusterToken is set, but providerConfig %s doesn't take its credentials from a Secret", plan.ProviderConfig.Name)
	case ref != nil:
		if p.ClusterToken, err = r.Providers.SecretKey(ctx, s.Namespace, ref.Name, ref.Key); err != nil {
			return p, fmt.Errorf("spec.clusterToken: %w", err)
		}
	}
	return p, nil
}

// agent issues the workload's argocd-agent a client certificate from the
// hub's CA, sealed to the seed, and makes the namespace the principal
// keeps the agent's Applications in. A new launch gets a new certificate;
// the seed overwrites the one an earlier launch wrote.
func (r *SeedReconciler) agent(ctx context.Context, s *v1alpha1.Seed) (*seed.AgentPayload, error) {
	ca := &corev1.Secret{}
	if err := r.Providers.Reader.Get(ctx, r.AgentCA, ca); err != nil {
		return nil, fmt.Errorf("the hub's argocd-agent CA, Secret %s: %w", r.AgentCA, err)
	}
	issuer, err := seed.NewAgentIssuer(ca)
	if err != nil {
		return nil, err
	}
	creds, err := issuer.Issue(s.Spec.Cluster)
	if err != nil {
		return nil, err
	}
	sealed, err := creds.Seal(s.Spec.Cluster, s.Spec.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("spec.publicKey: %w", err)
	}
	// The principal maps an agent to the namespace named after it.
	ns := &corev1.Namespace{}
	ns.Name = s.Spec.Cluster
	ns.Labels = map[string]string{v1alpha1.TagManagedBy: "crucible"}
	if err := r.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		return nil, fmt.Errorf("namespace %s for the agent: %w", ns.Name, err)
	}
	return sealed, nil
}

func (r *SeedReconciler) finish(ctx context.Context, s *v1alpha1.Seed, ready metav1.ConditionStatus, reason, msg string) (ctrl.Result, error) {
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{
		Type: v1alpha1.ConditionReady, Status: ready, Reason: reason, Message: msg,
		ObservedGeneration: s.Generation,
	})
	s.Status.ObservedGeneration = s.Generation
	if err := r.Status().Update(ctx, s); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	switch s.Status.Phase {
	case v1alpha1.SeedComplete, v1alpha1.SeedFailed:
		return ctrl.Result{}, nil
	case v1alpha1.SeedJoined:
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return ctrl.Result{RequeueAfter: orDefault(r.PollInterval, DefaultPollInterval)}, nil
}

// SetupWithManager registers the reconciler.
func (r *SeedReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.Seed{}).
		Named("seed").
		Complete(r)
}
