package controller

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/provider"
)

// Providers builds a provider.Provider from a ProviderConfig name,
// resolving its credentials.
type Providers struct {
	// Client reads ProviderConfigs.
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
	creds := provider.Credentials{Source: src}
	if src != v1alpha1.CredentialsSecret {
		return creds, nil
	}
	ref := cfg.Spec.Credentials.SecretRef
	if ref == nil {
		return creds, fmt.Errorf("providerConfig %s: credentials.secretRef is required for source Secret", cfg.Name)
	}
	s := &corev1.Secret{}
	if err := p.Reader.Get(ctx, types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}, s); err != nil {
		return creds, fmt.Errorf("providerConfig %s: credentials Secret: %w", cfg.Name, err)
	}
	tok, ok := s.Data[ref.Key]
	if !ok || len(tok) == 0 {
		return creds, fmt.Errorf("providerConfig %s: Secret %s/%s has no key %q", cfg.Name, ref.Namespace, ref.Name, ref.Key)
	}
	creds.Token = string(tok)
	return creds, nil
}
