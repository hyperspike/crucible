package seed

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Options tune Run.
type Options struct {
	// Provider builds the provider for the plan's ProviderConfig. nil uses
	// provider.New with the Environment credential source: a seed runs
	// with whatever identity its function or instance was given, and the
	// ProviderConfig's own credentials (usually WorkloadIdentity) are for
	// the cluster's operator later.
	Provider func(ctx context.Context, cfg *v1alpha1.ProviderConfig) (provider.Provider, error)
	// Installer puts crucible-operator on the new cluster and hands it the
	// plan's objects. nil skips that step, leaving only the cloud
	// resources (useful for tests and dry runs).
	Installer Installer
	// PollInterval is how often a resource that isn't Ready is observed.
	PollInterval time.Duration
	// Timeout bounds the wait for each resource to become Ready. Managed
	// control planes take 10-20 minutes on some clouds.
	Timeout time.Duration
	// ClusterToken is the API token the new cluster's crucible-operator
	// will authenticate with, for a ProviderConfig whose
	// credentials.source is Secret: clouds without workload identity
	// (DigitalOcean). The installer writes it to the new cluster
	// as the Secret credentials.secretRef names. It should be a token for
	// this cluster alone, never the one the seed runs with, so it can be
	// revoked without breaking anything else.
	ClusterToken string
	// SeedKey opens what the hub sealed to the seed: the agent's private
	// key. It comes from $CRUCIBLE_SEED_KEY.
	SeedKey *SeedKey
	// Agent is the payload's argocd-agent credentials, for a Workload
	// cluster. Payload.RunOptions opens them.
	Agent *AgentCredentials
	// Git is the payload's git access, for a Workload cluster.
	// Payload.RunOptions opens it.
	Git *GitAccess
	// RenewAgent runs the seed in renewal mode: see Payload.RenewAgent.
	RenewAgent bool
	// ReleaseAccess has the seed give up its access to the cluster's API
	// server once it has installed (or renewed) what it came to, on a
	// provider that supports it (ClusterAccess), and take it back the
	// next time it needs it. The seed entrypoints set it; the bootstrap
	// of a hub doesn't, so whoever ran it keeps their access.
	ReleaseAccess bool
	Log           logr.Logger
}

// Result is what Run made.
type Result struct {
	Plan *Plan
	// Kubeconfig reaches the new cluster's API server.
	Kubeconfig []byte
}

// Run bootstraps the cluster called name from bundle: Network, Cluster,
// Identities, NodePools, each Ready before the next, then the install.
//
// Run is idempotent. Every step goes through provider.Ensure, which
// adopts what an earlier, interrupted run made, so running a seed twice
// is safe.
func Run(ctx context.Context, bundle *Bundle, name string, opts Options) (*Result, error) {
	plan, err := bundle.Plan(name)
	if err != nil {
		return nil, err
	}
	if opts.RenewAgent {
		return renewAgent(ctx, plan, opts)
	}
	// Checked before anything is created: without the token, the cluster
	// would come up unable to reconcile itself.
	if plan.Credentials, err = clusterCredentials(plan.ProviderConfig, opts.ClusterToken); err != nil {
		return nil, err
	}
	// Checked before anything is created too: a Workload cluster whose
	// agent can't reach the hub never gets its resources from git.
	if plan.Cluster.Spec.Role == v1alpha1.RoleWorkload && opts.Installer != nil && opts.Agent == nil {
		return nil, fmt.Errorf("cluster %s is a Workload cluster, but the seed has no credentials for its argocd-agent", name)
	}
	plan.Agent, plan.Git = opts.Agent, opts.Git
	if opts.PollInterval == 0 {
		opts.PollInterval = 15 * time.Second
	}
	if opts.Timeout == 0 {
		opts.Timeout = 30 * time.Minute
	}
	prov, err := newProvider(ctx, plan, opts)
	if err != nil {
		return nil, err
	}

	if plan.Network != nil {
		if err := ensureReady(ctx, prov.Networks(), plan.Network, opts); err != nil {
			return nil, err
		}
	}
	if err := ensureReady(ctx, prov.Clusters(), plan.Cluster, opts); err != nil {
		return nil, err
	}
	for _, id := range plan.Identities {
		if err := ensureReady(ctx, prov.Identities(), id, opts); err != nil {
			return nil, err
		}
	}
	for _, np := range plan.NodePools {
		if err := ensureReady(ctx, prov.NodePools(), np, opts); err != nil {
			return nil, err
		}
	}

	if opts.Installer == nil {
		kubeconfig, err := prov.Kubeconfig(ctx, plan.Cluster)
		if err != nil {
			return nil, fmt.Errorf("kubeconfig for Cluster %s: %w", name, err)
		}
		opts.Log.Info("skipping install: no installer")
		return &Result{Plan: plan, Kubeconfig: kubeconfig}, nil
	}
	kubeconfig, err := withAccess(ctx, prov, plan.Cluster, opts, func(kubeconfig []byte) error {
		opts.Log.Info("installing crucible-operator and handing over", "cluster", name)
		if err := opts.Installer.Install(ctx, kubeconfig, plan); err != nil {
			return fmt.Errorf("install on Cluster %s: %w", name, err)
		}
		return nil
	})
	if kubeconfig == nil {
		return nil, err
	}
	return &Result{Plan: plan, Kubeconfig: kubeconfig}, err
}

// AgentRenewer is an Installer that can also renew a workload's
// argocd-agent credentials in place.
type AgentRenewer interface {
	RenewAgent(ctx context.Context, kubeconfig []byte, plan *Plan) error
}

// renewAgent writes new agent credentials into a cluster the seed made
// earlier and restarts the agent. It only observes the cluster: a renewal
// must not create one, nor change one git now owns.
func renewAgent(ctx context.Context, plan *Plan, opts Options) (*Result, error) {
	name := plan.Cluster.Name
	if opts.Agent == nil {
		return nil, fmt.Errorf("cluster %s: a renewal without new agent credentials", name)
	}
	renewer, ok := opts.Installer.(AgentRenewer)
	if !ok {
		return nil, errors.New("this seed's installer can't renew agent credentials")
	}
	plan.Agent, plan.Git = opts.Agent, opts.Git
	prov, err := newProvider(ctx, plan, opts)
	if err != nil {
		return nil, err
	}
	obs, err := prov.Clusters().Observe(ctx, plan.Cluster)
	if err != nil {
		return nil, fmt.Errorf("observe Cluster %s: %w", name, err)
	}
	if !obs.Exists || !obs.Ready {
		return nil, fmt.Errorf("cluster %s isn't there and Ready (%s); a renewal doesn't create it", name, obs.Message)
	}
	if obs.ExternalID != "" {
		plan.Cluster.Status.ExternalID = obs.ExternalID
	}
	kubeconfig, err := withAccess(ctx, prov, plan.Cluster, opts, func(kubeconfig []byte) error {
		opts.Log.Info("renewing argocd-agent's credentials", "cluster", name)
		if err := renewer.RenewAgent(ctx, kubeconfig, plan); err != nil {
			return fmt.Errorf("renew agent on Cluster %s: %w", name, err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &Result{Plan: plan, Kubeconfig: kubeconfig}, nil
}

// newProvider builds the plan's provider with opts.Provider, or with the
// seed's own (Environment) credentials.
func newProvider(ctx context.Context, plan *Plan, opts Options) (provider.Provider, error) {
	f := opts.Provider
	if f == nil {
		f = func(ctx context.Context, cfg *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return provider.New(ctx, cfg, provider.Credentials{Source: v1alpha1.CredentialsEnvironment})
		}
	}
	prov, err := f(ctx, plan.ProviderConfig)
	if err != nil {
		return nil, fmt.Errorf("provider: %w", err)
	}
	return prov, nil
}

// clusterCredentials is the Secret a cluster's operator reads its token
// from, or nil for a ProviderConfig that doesn't take one.
func clusterCredentials(pc *v1alpha1.ProviderConfig, token string) (*corev1.Secret, error) {
	creds := pc.Spec.Credentials
	if creds.Source != v1alpha1.CredentialsSecret {
		if token != "" {
			return nil, fmt.Errorf("a cluster token was given, but providerConfig %s doesn't take its credentials from a Secret", pc.Name)
		}
		return nil, nil
	}
	ref := creds.SecretRef
	if ref == nil {
		return nil, fmt.Errorf("providerConfig %s: credentials.secretRef is required for source Secret", pc.Name)
	}
	if token == "" {
		return nil, fmt.Errorf("providerConfig %s takes its credentials from Secret %s/%s, so the seed needs the cluster's own API token to put there",
			pc.Name, ref.Namespace, ref.Name)
	}
	return &corev1.Secret{
		APIVersion: "v1", Kind: kindSecret,
		Namespace: ref.Namespace, Name: ref.Name,
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{ref.Key: []byte(token)},
	}, nil
}

// ensureReady calls Ensure until the resource is Ready.
func ensureReady[T v1alpha1.Managed](ctx context.Context, ext provider.ExternalClient[T], obj T, opts Options) error {
	kind := kindOf(obj)
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	tick := time.NewTicker(opts.PollInterval)
	defer tick.Stop()
	for {
		obs, err := provider.Ensure(ctx, ext, obj)
		if err != nil {
			return fmt.Errorf("%s %s: %w", kind, obj.GetName(), err)
		}
		if obs.Ready {
			opts.Log.Info("ready", "kind", kind, "name", obj.GetName(), "externalID", obs.ExternalID)
			return nil
		}
		opts.Log.Info("waiting", "kind", kind, "name", obj.GetName(), "state", obs.Message)
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s %s did not become Ready: %w", kind, obj.GetName(), ctx.Err())
		case <-tick.C:
		}
	}
}
