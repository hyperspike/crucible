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
	logf "sigs.k8s.io/controller-runtime/pkg/log"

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
	// RenewBefore is how long before the agent's certificate expires the
	// hub launches the seed to renew it; 0 means DefaultRenewBefore.
	RenewBefore time.Duration
	// RenewRetry is how long after a renewal was launched the hub tries
	// again if it failed; 0 means DefaultRenewRetry.
	RenewRetry time.Duration
	// now is the clock; tests set it.
	now func() time.Time
}

// Renewal timing defaults. Agent certificates last a year.
const (
	DefaultRenewBefore = 30 * 24 * time.Hour
	DefaultRenewRetry  = time.Hour
	// maxRequeue bounds how long a Complete Seed sleeps, so a changed
	// RenewBefore takes effect within a day.
	maxRequeue = 24 * time.Hour
	// gitPoll is how often a Complete Seed with spec.git checks whether
	// its credentials changed. The hub doesn't watch Secrets, so that it
	// never caches them.
	gitPoll = 10 * time.Minute
)

func (r *SeedReconciler) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

// Reconcile moves a Seed through Pending, Launched, Joined and Complete,
// and from Complete through Renewing and back each time the agent's
// certificate is due.
func (r *SeedReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	s := &v1alpha1.Seed{}
	if err := r.Get(ctx, req.NamespacedName, s); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	switch s.Status.Phase {
	case v1alpha1.SeedFailed:
		// Terminal. To retry a failed seed, delete it and create it again.
		return ctrl.Result{}, nil
	case v1alpha1.SeedComplete:
		wait := r.untilRenewal(s)
		if wait > 0 && !r.gitChanged(ctx, s) {
			return ctrl.Result{RequeueAfter: wait}, nil
		}
		// Recorded before anything is launched, so a launch is never made
		// for a renewal the status doesn't know about.
		cert := s.Status.AgentCertificate
		cert.Renewals++
		cert.LastAttempt = new(metav1.NewTime(r.clock()))
		cert.RenewRequest = s.Annotations[v1alpha1.AnnotationRenewAgent]
		s.Status.Phase, s.Status.LaunchID = v1alpha1.SeedRenewing, ""
		return r.finishRenewal(ctx, s, metav1.ConditionTrue, "Renewing", "renewing the agent's certificate")
	}
	renewing := s.Status.Phase == v1alpha1.SeedRenewing
	fail := func(reason, msg string) (ctrl.Result, error) {
		if renewing {
			return r.renewalFailed(ctx, s, nil, reason, msg)
		}
		return r.finish(ctx, s, metav1.ConditionFalse, reason, msg)
	}

	cfg := &v1alpha1.ProviderConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: s.Spec.ProviderConfigRef.Name}, cfg); err != nil {
		return fail(ReasonProviderError, err.Error())
	}
	creds, err := r.Providers.Credentials(ctx, cfg)
	if err != nil {
		return fail(ReasonProviderError, err.Error())
	}
	launcher, err := seed.NewLauncher(ctx, cfg, creds)
	if err != nil {
		return fail(ReasonProviderError, err.Error())
	}
	if renewing {
		return r.renew(ctx, s, launcher)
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
			// The seed returns once what it installed, the agent included,
			// is running, so success means the workload has joined.
			s.Status.Phase = v1alpha1.SeedJoined
			promote(s)
			return r.finish(ctx, s, metav1.ConditionFalse, "Joined", "the workload cluster manages itself; cleaning up the seed")
		}
		return r.finish(ctx, s, metav1.ConditionFalse, "Launched", "seed is running in the workload account")

	case v1alpha1.SeedJoined:
		if err := launcher.Cleanup(ctx, s); err != nil {
			return r.finish(ctx, s, metav1.ConditionFalse, "CleanupFailed", err.Error())
		}
		s.Status.Phase = v1alpha1.SeedComplete
		if s.Status.AgentCertificate != nil {
			setCertCondition(s, metav1.ConditionTrue, "Issued", "")
		}
		return r.finish(ctx, s, metav1.ConditionTrue, ReasonAvailable, "")
	}
	return ctrl.Result{}, fmt.Errorf("unknown phase %q", s.Status.Phase)
}

// untilRenewal is how long until a Complete Seed's agent certificate is
// due for renewal, or 0 if it is due now. A Seed whose seed delivered no
// certificate has nothing to renew and sleeps.
func (r *SeedReconciler) untilRenewal(s *v1alpha1.Seed) time.Duration {
	cert := s.Status.AgentCertificate
	if cert == nil || cert.NotAfter == nil {
		return maxRequeue
	}
	longest := maxRequeue
	if s.Spec.Git != nil {
		longest = gitPoll
	}
	if req := s.Annotations[v1alpha1.AnnotationRenewAgent]; req != "" && req != cert.RenewRequest {
		return 0
	}
	at := cert.NotAfter.Add(-orDefault(r.RenewBefore, DefaultRenewBefore))
	if cert.LastAttempt != nil {
		if retry := cert.LastAttempt.Add(orDefault(r.RenewRetry, DefaultRenewRetry)); retry.After(at) {
			at = retry
		}
	}
	wait := at.Sub(r.clock())
	if wait <= 0 {
		return 0
	}
	return min(wait, longest)
}

// gitChanged reports whether a Complete Seed's spec.git, or what it names,
// isn't what a seed last delivered, so the seed has to deliver it again.
// After a launch that failed it waits for RenewRetry. Credentials that
// can't be read aren't a change: the workload keeps the ones it has.
func (r *SeedReconciler) gitChanged(ctx context.Context, s *v1alpha1.Seed) bool {
	cert := s.Status.AgentCertificate
	if s.Spec.Git == nil || cert == nil || cert.NotAfter == nil {
		return false
	}
	if cert.LastAttempt != nil && meta.IsStatusConditionFalse(s.Status.Conditions, v1alpha1.ConditionAgentCertificateReady) &&
		cert.LastAttempt.Add(orDefault(r.RenewRetry, DefaultRenewRetry)).After(r.clock()) {
		return false
	}
	_, source, err := r.gitAccess(ctx, s)
	if err != nil {
		logf.FromContext(ctx).Error(err, "can't read spec.git's credentials; the workload keeps the ones it has")
		return false
	}
	return s.Status.Git == nil || s.Status.Git.Source != source
}

// gitAccess reads what the Seed's spec.git names, and returns it with what
// identifies it: see SeedGitStatus.Source.
func (r *SeedReconciler) gitAccess(ctx context.Context, s *v1alpha1.Seed) (*seed.GitAccess, string, error) {
	g := s.Spec.Git
	secret := &corev1.Secret{}
	key := types.NamespacedName{Namespace: s.Namespace, Name: g.Credentials.Name}
	if err := r.Providers.Reader.Get(ctx, key, secret); err != nil {
		return nil, "", fmt.Errorf("spec.git.credentials: secret %s: %w", key, err)
	}
	access := &seed.GitAccess{URL: g.URL, Username: string(secret.Data["username"]), Token: secret.Data["token"]}
	if access.Username == "" || len(access.Token) == 0 {
		return nil, "", fmt.Errorf("spec.git.credentials: secret %s needs the keys username and token", key)
	}
	source := fmt.Sprintf("%s secret/%s@%s", g.URL, secret.UID, secret.ResourceVersion)
	if g.CA != nil {
		cm := &corev1.ConfigMap{}
		key := types.NamespacedName{Namespace: s.Namespace, Name: g.CA.Name}
		if err := r.Providers.Reader.Get(ctx, key, cm); err != nil {
			return nil, "", fmt.Errorf("spec.git.ca: configMap %s: %w", key, err)
		}
		if access.CA = []byte(cm.Data["ca.crt"]); len(access.CA) == 0 {
			return nil, "", fmt.Errorf("spec.git.ca: configMap %s has no key ca.crt", key)
		}
		source += fmt.Sprintf(" configmap/%s@%s", cm.UID, cm.ResourceVersion)
	}
	return access, source, nil
}

// git seals the Seed's git access to the seed, and records it as pending.
// It returns nil for a Seed without spec.git.
func (r *SeedReconciler) git(ctx context.Context, s *v1alpha1.Seed) (*seed.GitPayload, error) {
	if s.Spec.Git == nil {
		return nil, nil
	}
	access, source, err := r.gitAccess(ctx, s)
	if err != nil {
		return nil, err
	}
	sealed, err := access.Seal(s.Spec.Cluster, s.Spec.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("spec.git: %w", err)
	}
	if s.Status.Git == nil {
		s.Status.Git = &v1alpha1.SeedGitStatus{}
	}
	s.Status.Git.PendingSource = source
	return sealed, nil
}

// renew launches the seed in renewal mode, and follows it back to
// Complete. Whatever happens, the workload itself is unaffected, so Ready
// stays True; AgentCertificateReady says how the renewal went.
func (r *SeedReconciler) renew(ctx context.Context, s *v1alpha1.Seed, launcher seed.Launcher) (ctrl.Result, error) {
	if s.Status.LaunchID != "" {
		state, msg, err := launcher.Poll(ctx, s)
		if err != nil {
			return r.renewalFailed(ctx, s, launcher, "PollFailed", err.Error())
		}
		switch state {
		case seed.LaunchRunning:
			return r.finishRenewal(ctx, s, metav1.ConditionTrue, "Renewing", "renewing the agent's certificate")
		case seed.LaunchFailed:
			return r.renewalFailed(ctx, s, launcher, "RenewalFailed", msg)
		case seed.LaunchSucceeded:
			if err := launcher.Cleanup(ctx, s); err != nil {
				return r.finishRenewal(ctx, s, metav1.ConditionTrue, "CleanupFailed", err.Error())
			}
			promote(s)
			s.Status.Phase = v1alpha1.SeedComplete
			return r.finishRenewal(ctx, s, metav1.ConditionTrue, "Renewed", "")
		}
		// LaunchLost: launch again, with a new certificate.
	}
	payload, err := r.payload(ctx, s)
	if err != nil {
		return r.renewalFailed(ctx, s, launcher, "InvalidManifests", err.Error())
	}
	payload.RenewAgent = true
	if payload.Agent, err = r.agent(ctx, s); err != nil {
		return r.renewalFailed(ctx, s, launcher, "AgentCredentials", err.Error())
	}
	if payload.Git, err = r.git(ctx, s); err != nil {
		return r.renewalFailed(ctx, s, launcher, "GitCredentials", err.Error())
	}
	id, err := launcher.Launch(ctx, s, payload)
	if err != nil {
		return r.renewalFailed(ctx, s, launcher, "LaunchFailed", err.Error())
	}
	s.Status.LaunchID = id
	return r.finishRenewal(ctx, s, metav1.ConditionTrue, "Renewing", "renewing the agent's certificate")
}

// renewalFailed returns a renewing Seed to Complete, cleaning up the
// launch if there is one. untilRenewal tries again after RenewRetry.
func (r *SeedReconciler) renewalFailed(ctx context.Context, s *v1alpha1.Seed, launcher seed.Launcher, reason, msg string) (ctrl.Result, error) {
	if launcher != nil && s.Status.LaunchID != "" {
		if err := launcher.Cleanup(ctx, s); err != nil {
			msg += "; cleaning up the launch failed too: " + err.Error()
		}
	}
	s.Status.Phase, s.Status.LaunchID = v1alpha1.SeedComplete, ""
	if cert := s.Status.AgentCertificate; cert != nil {
		cert.PendingNotAfter = nil
	}
	if s.Status.Git != nil {
		s.Status.Git.PendingSource = ""
	}
	return r.finishRenewal(ctx, s, metav1.ConditionFalse, reason, msg)
}

// promote records the certificate and git access the launch that just
// succeeded delivered.
func promote(s *v1alpha1.Seed) {
	if cert := s.Status.AgentCertificate; cert != nil && cert.PendingNotAfter != nil {
		cert.NotAfter, cert.PendingNotAfter = cert.PendingNotAfter, nil
	}
	if git := s.Status.Git; git != nil && git.PendingSource != "" {
		git.Source, git.PendingSource = git.PendingSource, ""
	}
}

func setCertCondition(s *v1alpha1.Seed, status metav1.ConditionStatus, reason, msg string) {
	meta.SetStatusCondition(&s.Status.Conditions, metav1.Condition{
		Type: v1alpha1.ConditionAgentCertificateReady, Status: status, Reason: reason, Message: msg,
		ObservedGeneration: s.Generation,
	})
}

// finishRenewal writes a renewing Seed's status: Ready stays as it is.
func (r *SeedReconciler) finishRenewal(ctx context.Context, s *v1alpha1.Seed, status metav1.ConditionStatus, reason, msg string) (ctrl.Result, error) {
	setCertCondition(s, status, reason, msg)
	return r.writeStatus(ctx, s)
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
	if payload.Git, err = r.git(ctx, s); err != nil {
		return r.finish(ctx, s, metav1.ConditionFalse, "GitCredentials", err.Error())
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
// hub's CA, sealed to the seed, records when it expires as the Seed's
// pending certificate, and makes the namespace the principal keeps the
// agent's Applications in. A new launch gets a new certificate; the seed
// overwrites the one an earlier launch wrote.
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
	notAfter, err := creds.NotAfter()
	if err != nil {
		return nil, err
	}
	if s.Status.AgentCertificate == nil {
		s.Status.AgentCertificate = &v1alpha1.SeedAgentCertificate{}
	}
	s.Status.AgentCertificate.PendingNotAfter = new(metav1.NewTime(notAfter))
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
	return r.writeStatus(ctx, s)
}

// writeStatus writes the Seed's status once, and says when to look again.
func (r *SeedReconciler) writeStatus(ctx context.Context, s *v1alpha1.Seed) (ctrl.Result, error) {
	s.Status.ObservedGeneration = s.Generation
	if err := r.Status().Update(ctx, s); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	switch s.Status.Phase {
	case v1alpha1.SeedFailed:
		return ctrl.Result{}, nil
	case v1alpha1.SeedComplete:
		return ctrl.Result{RequeueAfter: max(r.untilRenewal(s), time.Second)}, nil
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
