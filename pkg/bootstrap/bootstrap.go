// Package bootstrap creates a hub cluster in one call. It is the API the
// crucible CLI and pivot share:
//
//	res, err := bootstrap.Hub(ctx, manifests, "hub", bootstrap.Options{})
//	// res.Kubeconfig reaches the new cluster; res.Manifests goes in git.
//
// Hub creates the cluster's cloud resources and, if given an Installer,
// installs crucible-operator and hands the cluster its own resources.
// Without one it stops after the cloud resources, for a caller (pivot)
// that installs crucible-operator itself.
package bootstrap

import (
	"context"
	"fmt"
	"time"

	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"

	// Every built-in provider, so callers don't have to know which exist.
	_ "hyperspike.io/crucible/pkg/provider/all"
	"hyperspike.io/crucible/pkg/seed"
)

// Options tune Hub. The zero value is usable.
type Options struct {
	// Installer installs crucible-operator on the new cluster and applies
	// its own resources there. nil stops after the cloud resources.
	Installer seed.Installer
	// PollInterval is how often a resource that isn't Ready is checked.
	// Default 15s.
	PollInterval time.Duration
	// Timeout bounds the wait for each resource. Default 30m.
	Timeout time.Duration
	// ClusterToken is the hub's own API token, for a ProviderConfig whose
	// credentials.source is Secret (DigitalOcean, Linode). It is written
	// to the hub as that Secret. Use a token made for the hub alone, not
	// the one Hub itself runs with.
	ClusterToken string
	// Log receives progress. Default: discarded.
	Log logr.Logger
	// Provider overrides how the provider is built, for tests. nil builds
	// the ProviderConfig's provider with the SDK's default credentials
	// (environment, CLI profile).
	Provider func(ctx context.Context, cfg *v1alpha1.ProviderConfig) (provider.Provider, error)
}

// Result is what Hub made.
type Result struct {
	// Cluster is the hub's Cluster, its status filled in (endpoint,
	// version, external ID).
	Cluster *v1alpha1.Cluster
	// Kubeconfig reaches the new cluster's API server. Its credentials are
	// short-lived where the provider supports it.
	Kubeconfig []byte
	// Manifests are the hub's own crucible resources as YAML, without
	// status: commit them to the infra repo so Argo CD owns them, and the
	// hub's crucible-operator adopts what Hub created.
	Manifests []byte
}

// Hub bootstraps the Cluster called cluster, which must have role Hub,
// from manifests: a YAML stream of its ProviderConfig, Network, Cluster,
// NodePools and Identities. Other clusters' resources in the stream are
// ignored.
//
// Hub is idempotent: run it again after an interruption and it adopts
// what the earlier run made. On an install error the Result still carries
// the kubeconfig, so the caller can look at the cluster.
func Hub(ctx context.Context, manifests []byte, cluster string, opts Options) (*Result, error) {
	bundle, err := seed.Parse(manifests)
	if err != nil {
		return nil, err
	}
	plan, err := bundle.Plan(cluster)
	if err != nil {
		return nil, err
	}
	if role := plan.Cluster.Spec.Role; role != v1alpha1.RoleHub {
		return nil, fmt.Errorf("cluster %s has role %s: only a hub is bootstrapped from outside; "+
			"a hub creates workload clusters with a Seed", cluster, role)
	}
	if opts.Log.GetSink() == nil {
		opts.Log = logr.Discard()
	}
	run, err := seed.Run(ctx, bundle, cluster, seed.Options{
		Provider:     opts.Provider,
		Installer:    opts.Installer,
		PollInterval: opts.PollInterval,
		Timeout:      opts.Timeout,
		ClusterToken: opts.ClusterToken,
		Log:          opts.Log,
	})
	if run == nil {
		return nil, err
	}
	res := &Result{Cluster: plan.Cluster, Kubeconfig: run.Kubeconfig}
	rendered, rerr := seed.Render(plan.Objects())
	if rerr != nil && err == nil {
		err = fmt.Errorf("render manifests: %w", rerr)
	}
	res.Manifests = rendered
	return res, err
}
