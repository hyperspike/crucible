package seed

import (
	"context"
	"crypto/hpke"
	"errors"
	"fmt"
	"net/url"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// The workload's Argo CD pulls the cluster's resources from git itself:
// argocd-agent doesn't carry it. The hub hands the seed the repo's URL,
// the token to read it with and the CA of its server, and the seed
// registers them with the new cluster's Argo CD. The token is sealed to
// the seed like the agent's key.

// Names on the workload cluster that Argo CD reads.
const (
	// GitRepoSecret is the repository Secret the seed writes.
	GitRepoSecret = "crucible-workload-repo" //nolint:gosec // a name
	// gitCAConfig holds the CAs Argo CD trusts for git servers, by host.
	gitCAConfig      = "argocd-tls-certs-cm"
	repoSecretLabel  = "argocd.argoproj.io/secret-type" //nolint:gosec // a name
	gitKeyInfoPrefix = "crucible seed git token v1 "
)

// GitFieldOwner is the field manager the seed applies git access as. It
// isn't FieldOwner: that one also applied Argo CD's own manifests, and an
// apply drops the fields its manager applied before and now leaves out, so
// adding a CA as FieldOwner would strip argocd-tls-certs-cm's labels.
const GitFieldOwner = "crucible-seed-git"

// GitAccess is what the workload's Argo CD reads its repo with.
type GitAccess struct {
	// URL of the repo, https.
	URL      string
	Username string
	Token    []byte
	// CA is the PEM CA of the repo's server; empty if it's publicly
	// trusted.
	CA []byte
}

// GitPayload carries GitAccess in a seed's payload: the token sealed to
// the seed's public key, or, for a seed without one, as it is.
type GitPayload struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	CA       string `json:"ca,omitempty"`
	// SealedToken is the token, sealed with HPKE to the Seed's
	// spec.publicKey.
	SealedToken []byte `json:"sealedToken,omitempty"`
	// Token is the token in the clear, for a Seed without a public key.
	Token string `json:"token,omitempty"`
}

// gitInfo binds a sealed token to its cluster, and tells it from the
// agent's key.
func gitInfo(cluster string) []byte { return []byte(gitKeyInfoPrefix + cluster) }

// Seal packs g for the seed of cluster. With publicKey empty, the token
// goes in the clear.
func (g *GitAccess) Seal(cluster, publicKey string) (*GitPayload, error) {
	if _, err := g.host(); err != nil {
		return nil, err
	}
	p := &GitPayload{URL: g.URL, Username: g.Username, CA: string(g.CA)}
	if publicKey == "" {
		p.Token = string(g.Token)
		return p, nil
	}
	pk, err := parsePublicKey(publicKey)
	if err != nil {
		return nil, err
	}
	if p.SealedToken, err = hpke.Seal(pk, sealKDF, sealAEAD, gitInfo(cluster), g.Token); err != nil {
		return nil, fmt.Errorf("seal the git token: %w", err)
	}
	return p, nil
}

// Open unpacks the access for cluster. A sealed token needs the seed's
// key.
func (p *GitPayload) Open(cluster string, key *SeedKey) (*GitAccess, error) {
	g := &GitAccess{URL: p.URL, Username: p.Username, Token: []byte(p.Token), CA: []byte(p.CA)}
	if len(p.SealedToken) > 0 {
		if key == nil {
			return nil, fmt.Errorf("the git token is sealed, but this seed has no key ($%s)", SeedKeyEnv)
		}
		var err error
		if g.Token, err = hpke.Open(key.k, sealKDF, sealAEAD, gitInfo(cluster), p.SealedToken); err != nil {
			return nil, fmt.Errorf("open the git token: it was sealed to another seed's key, or for another cluster: %w", err)
		}
	}
	if len(g.Token) == 0 || g.Username == "" {
		return nil, errors.New("git access needs a username and a token")
	}
	if _, err := g.host(); err != nil {
		return nil, err
	}
	return g, nil
}

// host is the name of the repo's server, without a port, as Argo CD looks
// up its CA.
func (g *GitAccess) host() (string, error) {
	u, err := url.Parse(g.URL)
	if err != nil {
		// Not err itself, which quotes a URL that may hold a password.
		return "", errors.New("the git URL doesn't parse")
	}
	if u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return "", errors.New("the git URL must be https, with a host and without credentials")
	}
	return u.Hostname(), nil
}

// objects are what registers the repo with the workload's Argo CD.
func (g *GitAccess) objects() ([]client.Object, error) {
	host, err := g.host()
	if err != nil {
		return nil, err
	}
	repo := &corev1.Secret{
		APIVersion: "v1", Kind: kindSecret,
		Namespace: AgentNamespace, Name: GitRepoSecret,
		Labels: map[string]string{repoSecretLabel: "repository"},
		Type:   corev1.SecretTypeOpaque,
		Data: map[string][]byte{
			"type":     []byte("git"),
			"url":      []byte(g.URL),
			"username": []byte(g.Username),
			"password": g.Token,
		},
	}
	if len(g.CA) == 0 {
		return []client.Object{repo}, nil
	}
	// The CA first, so Argo CD can connect once it sees the repo.
	return []client.Object{&corev1.ConfigMap{
		APIVersion: "v1", Kind: "ConfigMap",
		Namespace: AgentNamespace, Name: gitCAConfig,
		Data: map[string]string{host: string(g.CA)},
	}, repo}, nil
}

// applyGit registers the plan's repo with the workload's Argo CD, if the
// hub gave the seed one.
func applyGit(ctx context.Context, c client.Client, plan *Plan) error {
	if plan.Git == nil {
		return nil
	}
	objs, err := plan.Git.objects()
	if err != nil {
		return err
	}
	for _, obj := range objs {
		if err := applyObjectAs(ctx, c, obj, GitFieldOwner); err != nil {
			return fmt.Errorf("git access: %w", err)
		}
	}
	return nil
}
