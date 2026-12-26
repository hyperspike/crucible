// Package provider is the seam between crucible's kinds and each cloud's
// Go SDK.
//
// A cloud implements Provider: one ExternalClient per managed kind. The
// same clients run in two places. The seed (and the bootstrap CLI) calls
// Ensure on each resource once, before the cluster exists; the
// crucible-operator in the new cluster calls it on every reconcile from
// then on. Because Observe finds what the seed made by its tags, the
// operator adopts the seed's resources instead of creating them again.
package provider

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

// Observation is what Observe found in the cloud.
type Observation struct {
	// Exists is true when the resource was found.
	Exists bool
	// UpToDate is true when the resource matches the spec, so Update has
	// nothing to do.
	UpToDate bool
	// Ready is true when the resource is usable, not just created: a
	// control plane that answers, a node pool with its nodes.
	Ready bool
	// ExternalID is the cloud's identifier, recorded in status.externalID.
	ExternalID string
	// Message says why the resource isn't ready, for the Ready condition.
	Message string
}

// ExternalClient manages one kind's cloud resource.
//
// Observe must find a resource only by status.externalID or by the
// crucible tags (v1alpha1.TagManagedBy and friends), never by name alone,
// so it can't adopt something crucible didn't make. Observe may fill the
// kind's own status fields, such as a Cluster's endpoint. Create and
// Update return once the cloud has accepted the request; readiness is
// Observe's to report on a later call.
type ExternalClient[T v1alpha1.Managed] interface {
	Observe(ctx context.Context, obj T) (Observation, error)
	Create(ctx context.Context, obj T) error
	Update(ctx context.Context, obj T) error
	Delete(ctx context.Context, obj T) error
}

// Provider is one cloud account, authenticated.
type Provider interface {
	Networks() ExternalClient[*v1alpha1.Network]
	Clusters() ExternalClient[*v1alpha1.Cluster]
	NodePools() ExternalClient[*v1alpha1.NodePool]
	Identities() ExternalClient[*v1alpha1.Identity]
	// Kubeconfig returns credentials for a Ready cluster's API server, for
	// the seed to install crucible-operator with. It uses the provider's
	// own token mechanism, so nothing long-lived is written down.
	Kubeconfig(ctx context.Context, c *v1alpha1.Cluster) ([]byte, error)
}

// Credentials are what the caller resolved from a ProviderConfig's
// spec.credentials. Token is set for source Secret; for WorkloadIdentity
// and Environment the provider's SDK finds its own credentials.
type Credentials struct {
	Source v1alpha1.CredentialSource
	Token  string
	// Kube is the API server of the cluster the caller runs in, when the
	// caller is that cluster's operator. Only BareMetal uses it: its
	// "cloud" is that cluster's Machines and nodes.
	Kube client.Client
}

// Factory builds a Provider for a ProviderConfig.
type Factory func(ctx context.Context, cfg *v1alpha1.ProviderConfig, creds Credentials) (Provider, error)

// ErrUnsupported is returned by a client for something its cloud can't
// do, such as an Identity on DigitalOcean.
var ErrUnsupported = errors.New("not supported by this provider")

var (
	mu        sync.RWMutex
	factories = map[v1alpha1.ProviderName]Factory{}
)

// Register makes a provider available by name. Providers call it from
// init, and cmd/ imports the ones it ships.
func Register(name v1alpha1.ProviderName, f Factory) {
	mu.Lock()
	defer mu.Unlock()
	if _, dup := factories[name]; dup {
		panic(fmt.Sprintf("provider %s registered twice", name))
	}
	factories[name] = f
}

// New builds the Provider a ProviderConfig names.
func New(ctx context.Context, cfg *v1alpha1.ProviderConfig, creds Credentials) (Provider, error) {
	mu.RLock()
	f, ok := factories[cfg.Spec.Provider]
	mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("provider %q is not built into this binary (have %v)", cfg.Spec.Provider, Registered())
	}
	return f(ctx, cfg, creds)
}

// Registered lists the providers built into this binary.
func Registered() []v1alpha1.ProviderName {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]v1alpha1.ProviderName, 0, len(factories))
	for name := range factories {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// Ensure brings one resource in line with its spec: Observe, then Create
// or Update if needed. It records the external ID in the object's status
// and returns what Observe saw. It does not wait for readiness.
func Ensure[T v1alpha1.Managed](ctx context.Context, c ExternalClient[T], obj T) (Observation, error) {
	obs, err := c.Observe(ctx, obj)
	if err != nil {
		return obs, fmt.Errorf("observe: %w", err)
	}
	switch {
	case !obs.Exists:
		if err := c.Create(ctx, obj); err != nil {
			return obs, fmt.Errorf("create: %w", err)
		}
		obs.Message = "creating"
	case !obs.UpToDate:
		if err := c.Update(ctx, obj); err != nil {
			return obs, fmt.Errorf("update: %w", err)
		}
		obs.Ready = false
		obs.Message = "updating"
	}
	if obs.ExternalID != "" {
		obj.ManagedStatus().ExternalID = obs.ExternalID
	}
	return obs, nil
}
