package seed

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/provider"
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
	Log     logr.Logger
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
	if opts.PollInterval == 0 {
		opts.PollInterval = 15 * time.Second
	}
	if opts.Timeout == 0 {
		opts.Timeout = 30 * time.Minute
	}
	newProvider := opts.Provider
	if newProvider == nil {
		newProvider = func(ctx context.Context, cfg *v1alpha1.ProviderConfig) (provider.Provider, error) {
			return provider.New(ctx, cfg, provider.Credentials{Source: v1alpha1.CredentialsEnvironment})
		}
	}
	prov, err := newProvider(ctx, plan.ProviderConfig)
	if err != nil {
		return nil, fmt.Errorf("provider: %w", err)
	}

	if err := ensureReady(ctx, prov.Networks(), plan.Network, opts); err != nil {
		return nil, err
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

	kubeconfig, err := prov.Kubeconfig(ctx, plan.Cluster)
	if err != nil {
		return nil, fmt.Errorf("kubeconfig for Cluster %s: %w", name, err)
	}
	res := &Result{Plan: plan, Kubeconfig: kubeconfig}
	if opts.Installer == nil {
		opts.Log.Info("skipping install: no installer")
		return res, nil
	}
	opts.Log.Info("installing crucible-operator and handing over", "cluster", name)
	if err := opts.Installer.Install(ctx, kubeconfig, plan); err != nil {
		return res, fmt.Errorf("install on Cluster %s: %w", name, err)
	}
	return res, nil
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
