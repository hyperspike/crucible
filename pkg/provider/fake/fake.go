// Package fake is an in-memory provider. It stands in for a cloud in
// tests and in `crucible bootstrap --provider-override=Fake` dry runs.
//
// A Cloud holds the resources. Every Provider built on the same Cloud
// sees the same resources, so a test can run a seed against it and then
// check that the operator adopts what the seed made.
package fake

import (
	"context"
	"fmt"
	"sync"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Resource is one fake cloud resource.
type Resource struct {
	ID   string
	Tags map[string]string
	// Spec is the object's spec as last created or updated, compared
	// against the object to decide UpToDate.
	Spec any
	// Observed counts Observe calls since the last Create or Update. A
	// resource becomes Ready once it has been observed ReadyAfter times.
	Observed int
}

// Cloud is a fake cloud account.
type Cloud struct {
	mu        sync.Mutex
	resources map[string]*Resource
	nextID    int
	// ReadyAfter is how many Observe calls a resource needs after a
	// change before it reports Ready. 0 means ready at once.
	ReadyAfter int
}

// NewCloud returns an empty fake cloud.
func NewCloud() *Cloud { return &Cloud{resources: map[string]*Resource{}} }

// Default is the Cloud the registered "Fake" provider uses.
var Default = NewCloud()

func init() {
	provider.Register(v1alpha1.ProviderFake,
		func(context.Context, *v1alpha1.ProviderConfig, provider.Credentials) (provider.Provider, error) {
			return New(Default), nil
		})
}

// New returns a Provider backed by c.
func New(c *Cloud) provider.Provider { return &fakeProvider{cloud: c} }

// Get returns the resource for obj, or nil.
func (c *Cloud) Get(obj v1alpha1.Managed) *Resource {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.resources[key(obj)]
}

// Len is how many resources exist.
func (c *Cloud) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.resources)
}

func key(obj v1alpha1.Managed) string {
	return fmt.Sprintf("%T/%s/%s", obj, obj.GetNamespace(), obj.GetName())
}

type fakeProvider struct{ cloud *Cloud }

func (p *fakeProvider) Networks() provider.ExternalClient[*v1alpha1.Network] {
	return &client[*v1alpha1.Network]{p.cloud, func(n *v1alpha1.Network) any { return n.Spec }, nil}
}

func (p *fakeProvider) Clusters() provider.ExternalClient[*v1alpha1.Cluster] {
	return &client[*v1alpha1.Cluster]{p.cloud, func(c *v1alpha1.Cluster) any { return c.Spec },
		func(c *v1alpha1.Cluster, r *Resource) {
			c.Status.Endpoint = "https://" + r.ID + ".fake.invalid"
			c.Status.Version = c.Spec.Version + ".0"
			c.Status.ServiceCIDR = "10.96.0.0/16"
		}}
}

func (p *fakeProvider) NodePools() provider.ExternalClient[*v1alpha1.NodePool] {
	return &client[*v1alpha1.NodePool]{p.cloud, func(np *v1alpha1.NodePool) any { return np.Spec },
		func(np *v1alpha1.NodePool, _ *Resource) { np.Status.Nodes = np.Spec.MinSize }}
}

func (p *fakeProvider) Identities() provider.ExternalClient[*v1alpha1.Identity] {
	return &client[*v1alpha1.Identity]{p.cloud, func(i *v1alpha1.Identity) any { return i.Spec },
		func(i *v1alpha1.Identity, r *Resource) { i.Status.Principal = "fake:" + r.ID }}
}

func (p *fakeProvider) Kubeconfig(_ context.Context, c *v1alpha1.Cluster) ([]byte, error) {
	if p.cloud.Get(c) == nil {
		return nil, fmt.Errorf("cluster %s does not exist", c.Name)
	}
	return []byte("# fake kubeconfig for " + c.Name + "\n"), nil
}

// client is one kind's ExternalClient. spec extracts what UpToDate
// compares; status, if set, fills the kind's own status fields.
type client[T v1alpha1.Managed] struct {
	cloud  *Cloud
	spec   func(T) any
	status func(T, *Resource)
}

func (c *client[T]) Observe(_ context.Context, obj T) (provider.Observation, error) {
	c.cloud.mu.Lock()
	defer c.cloud.mu.Unlock()
	r := c.cloud.resources[key(obj)]
	if r == nil || r.Tags[v1alpha1.TagManagedBy] != "crucible" {
		return provider.Observation{}, nil
	}
	r.Observed++
	ready := r.Observed > c.cloud.ReadyAfter
	if c.status != nil {
		c.status(obj, r)
	}
	obs := provider.Observation{
		Exists:     true,
		UpToDate:   fmt.Sprintf("%+v", r.Spec) == fmt.Sprintf("%+v", c.spec(obj)),
		Ready:      ready,
		ExternalID: r.ID,
	}
	if !ready {
		obs.Message = "provisioning"
	}
	return obs, nil
}

func (c *client[T]) Create(_ context.Context, obj T) error {
	c.cloud.mu.Lock()
	defer c.cloud.mu.Unlock()
	if _, ok := c.cloud.resources[key(obj)]; ok {
		return fmt.Errorf("%s already exists", key(obj))
	}
	c.cloud.nextID++
	c.cloud.resources[key(obj)] = &Resource{
		ID: fmt.Sprintf("fake-%d", c.cloud.nextID),
		Tags: map[string]string{
			v1alpha1.TagManagedBy: "crucible",
			v1alpha1.TagResource:  fmt.Sprintf("%T/%s", obj, obj.GetName()),
		},
		Spec: c.spec(obj),
	}
	return nil
}

func (c *client[T]) Update(_ context.Context, obj T) error {
	c.cloud.mu.Lock()
	defer c.cloud.mu.Unlock()
	r := c.cloud.resources[key(obj)]
	if r == nil {
		return fmt.Errorf("%s does not exist", key(obj))
	}
	r.Spec, r.Observed = c.spec(obj), 0
	return nil
}

func (c *client[T]) Delete(_ context.Context, obj T) error {
	c.cloud.mu.Lock()
	defer c.cloud.mu.Unlock()
	delete(c.cloud.resources, key(obj))
	return nil
}
