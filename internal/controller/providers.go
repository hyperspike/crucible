package controller

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Providers builds a provider.Provider from a ProviderConfig name,
// resolving its credentials.
type Providers struct {
	// Client reads ProviderConfigs, and writes for the BareMetal provider.
	Client client.Client
	// Reader reads credential Secrets. It should be an uncached reader
	// (the manager's APIReader), so the manager never caches Secrets.
	Reader client.Reader
}

// Resolve returns the ProviderConfig called name and a Provider for it.
func (p *Providers) Resolve(ctx context.Context, name string) (*v1alpha1.ProviderConfig, provider.Provider, error) {
	cfg := &v1alpha1.ProviderConfig{}
	if err := p.Client.Get(ctx, types.NamespacedName{Name: name}, cfg); err != nil {
		return nil, nil, fmt.Errorf("providerConfig %s: %w", name, err)
	}
	creds, err := p.Credentials(ctx, cfg)
	if err != nil {
		return cfg, nil, err
	}
	prov, err := provider.New(ctx, cfg, creds)
	if err != nil {
		return cfg, nil, err
	}
	return cfg, prov, nil
}

// Credentials resolves a ProviderConfig's spec.credentials.
func (p *Providers) Credentials(ctx context.Context, cfg *v1alpha1.ProviderConfig) (provider.Credentials, error) {
	src := cfg.Spec.Credentials.Source
	if src == "" {
		src = v1alpha1.CredentialsWorkloadIdentity
	}
	creds := provider.Credentials{Source: src, Kube: uncached{Client: p.Client, reader: p.Reader}}
	if src != v1alpha1.CredentialsSecret {
		return creds, nil
	}
	ref := cfg.Spec.Credentials.SecretRef
	if ref == nil {
		return creds, fmt.Errorf("providerConfig %s: credentials.secretRef is required for source Secret", cfg.Name)
	}
	tok, err := p.SecretKey(ctx, ref.Namespace, ref.Name, ref.Key)
	if err != nil {
		return creds, fmt.Errorf("providerConfig %s: credentials %w", cfg.Name, err)
	}
	creds.Token = tok
	return creds, nil
}

// SecretKey reads one key of a Secret, which must not be empty.
func (p *Providers) SecretKey(ctx context.Context, namespace, name, key string) (string, error) {
	s := &corev1.Secret{}
	if err := p.Reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, s); err != nil {
		return "", fmt.Errorf("secret %s/%s: %w", namespace, name, err)
	}
	v, ok := s.Data[key]
	if !ok || len(v) == 0 {
		return "", fmt.Errorf("secret %s/%s has no key %q", namespace, name, key)
	}
	return string(v), nil
}

// uncached reads with reader and writes with Client. The BareMetal
// provider reads a few ConfigMaps and Namespaces on every poll; through the
// manager's cache that would watch every one in the cluster.
type uncached struct {
	client.Client
	reader client.Reader
}

func (u uncached) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	return u.reader.Get(ctx, key, obj, opts...)
}

func (u uncached) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	return u.reader.List(ctx, list, opts...)
}
