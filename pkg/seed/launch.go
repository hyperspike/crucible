package seed

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"k8s.io/apimachinery/pkg/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Payload is what the hub hands a seed: which cluster to bootstrap, and
// the workload cluster's own crucible resources. It is the seed
// function's event, or the seed instance's user data.
type Payload struct {
	Cluster   string `json:"cluster"`
	Manifests string `json:"manifests"`
	// ClusterToken is the new cluster's own API token, from the Seed's
	// spec.clusterToken, for a ProviderConfig that takes its credentials
	// from a Secret (DigitalOcean). See Options.ClusterToken.
	ClusterToken string `json:"clusterToken,omitempty"`
	// Agent is the workload's argocd-agent credentials, issued by the hub
	// from its argocd-agent CA, with the key sealed to the Seed's
	// spec.publicKey.
	Agent *AgentPayload `json:"agent,omitempty"`
	// Git is what the workload's Argo CD reads its repo with, from the
	// Seed's spec.git, with the token sealed to the Seed's spec.publicKey.
	Git *GitPayload `json:"git,omitempty"`
	// RenewAgent asks the seed only to renew the agent's credentials in a
	// cluster it bootstrapped earlier: find the cluster, write Agent and
	// Git to it, and restart the agent. It creates and changes nothing else; by
	// then git owns the rest.
	RenewAgent bool `json:"renewAgent,omitempty"`
}

// LaunchKey tells one launch of a Seed from another: the Seed's UID for
// its bootstrap, and the UID with the renewal's number for each renewal
// of the agent's certificate. Launchers mark what they start with it, so
// a renewal isn't mistaken for the bootstrap that ran before it.
func LaunchKey(s *v1alpha1.Seed) types.UID {
	if s.Status.Phase == v1alpha1.SeedRenewing && s.Status.AgentCertificate != nil {
		return types.UID(fmt.Sprintf("%s-renew-%d", s.UID, s.Status.AgentCertificate.Renewals))
	}
	return s.UID
}

// RunOptions is opts with the payload's cluster token, agent credentials
// and git access, the last two opened with opts.SeedKey. A token given both
// ways must be the same token.
func (p Payload) RunOptions(opts Options) (Options, error) {
	switch {
	case p.ClusterToken == "":
	case opts.ClusterToken == "":
		opts.ClusterToken = p.ClusterToken
	case opts.ClusterToken != p.ClusterToken:
		return opts, fmt.Errorf("the payload and the seed's options carry different cluster tokens")
	}
	opts.RenewAgent = p.RenewAgent
	if p.Agent != nil {
		creds, err := p.Agent.Open(p.Cluster, opts.SeedKey)
		if err != nil {
			return opts, err
		}
		opts.Agent = creds
	}
	if p.Git != nil {
		git, err := p.Git.Open(p.Cluster, opts.SeedKey)
		if err != nil {
			return opts, err
		}
		opts.Git = git
	}
	return opts, nil
}

// PayloadEnv is the environment variable a seed job reads its payload
// from, when the cloud runs jobs with environment overrides rather than
// invoking a function with an event (a Cloud Run job on GCP, a Container
// Apps job on Azure).
const PayloadEnv = "CRUCIBLE_SEED_PAYLOAD"

// Marshal encodes the payload.
func (p Payload) Marshal() ([]byte, error) { return json.Marshal(p) }

// UnmarshalPayload decodes a payload and checks it parses into a plan.
func UnmarshalPayload(data []byte) (Payload, *Bundle, error) {
	var p Payload
	if err := json.Unmarshal(data, &p); err != nil {
		return p, nil, fmt.Errorf("payload: %w", err)
	}
	b, err := Parse([]byte(p.Manifests))
	if err != nil {
		return p, nil, fmt.Errorf("payload manifests: %w", err)
	}
	if _, err := b.Plan(p.Cluster); err != nil {
		return p, nil, err
	}
	return p, b, nil
}

// LaunchState is how a launched seed is doing.
type LaunchState string

const (
	LaunchRunning   LaunchState = "Running"
	LaunchSucceeded LaunchState = "Succeeded"
	LaunchFailed    LaunchState = "Failed"
	// LaunchLost means the launcher has no record of the seed, usually
	// because the hub's operator restarted while it ran. The hub launches
	// it again, which is safe because Run is idempotent.
	LaunchLost LaunchState = "Lost"
)

// FunctionResult is what a seed function returns to the hub when it
// doesn't fail. A function's run is bounded (15 minutes on Lambda), which
// can be shorter than a managed control plane takes to create, so a run
// that runs out of time stops early with Done false. The hub then invokes
// the function again, and the next run adopts what this one made.
type FunctionResult struct {
	Done bool `json:"done"`
}

// Launcher starts seeds in one cloud account, from the hub. Its
// credentials only need to invoke the seed function (or launch the seed
// image); the seed itself runs with the workload account's role.
type Launcher interface {
	// Launch starts the seed and returns an ID to poll it by. Launching
	// twice is safe, because Run is idempotent.
	Launch(ctx context.Context, s *v1alpha1.Seed, p Payload) (string, error)
	// Poll reports the seed's state, and a message when it failed. A
	// launcher that keeps its state in memory returns LaunchLost for a
	// seed it doesn't know, rather than an error.
	Poll(ctx context.Context, s *v1alpha1.Seed) (LaunchState, string, error)
	// Cleanup removes whatever the launch left behind, such as the seed
	// instance.
	Cleanup(ctx context.Context, s *v1alpha1.Seed) error
}

// LauncherFactory builds a Launcher for a ProviderConfig.
type LauncherFactory func(ctx context.Context, cfg *v1alpha1.ProviderConfig, creds provider.Credentials) (Launcher, error)

var (
	launchersMu sync.RWMutex
	launchers   = map[v1alpha1.ProviderName]LauncherFactory{}
)

// RegisterLauncher makes a provider's launcher available.
func RegisterLauncher(name v1alpha1.ProviderName, f LauncherFactory) {
	launchersMu.Lock()
	defer launchersMu.Unlock()
	launchers[name] = f
}

// NewLauncher builds the Launcher for a ProviderConfig's provider.
func NewLauncher(ctx context.Context, cfg *v1alpha1.ProviderConfig, creds provider.Credentials) (Launcher, error) {
	launchersMu.RLock()
	f, ok := launchers[cfg.Spec.Provider]
	launchersMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("provider %s has no seed launcher in this binary", cfg.Spec.Provider)
	}
	return f(ctx, cfg, creds)
}
