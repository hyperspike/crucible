package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"cloud.google.com/go/compute/metadata"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/option"
	"google.golang.org/api/secretmanager/v1"

	"hyperspike.io/crucible/pkg/seed"
)

// instanceMetadata is what the seed instance reads about itself from the
// metadata server.
type instanceMetadata interface {
	ProjectID(ctx context.Context) (string, error)
	Zone(ctx context.Context) (string, error)
	InstanceName(ctx context.Context) (string, error)
	// Attribute is one of the instance's metadata attributes.
	Attribute(ctx context.Context, key string) (string, error)
}

// SeedInstance runs a seed on the seed instance: it reads the newest
// version of its payload secret, runs the seed it holds, and labels its
// own instance with the outcome for the hub. The systemd unit that runs
// it powers the instance off afterwards.
//
// Its credentials are the instance's service account, the seed's, from
// the metadata server.
type SeedInstance struct {
	// Timeout bounds the seed; 0 is DefaultSeedTimeout. The hub gives up
	// on it after as long.
	Timeout time.Duration

	// Tests replace these; nil is the metadata server and Google's APIs.
	metadata  instanceMetadata
	instances instancesAPI
	secrets   secretsAPI
}

// Run runs the seed. An instance whose payload secret has no version yet,
// as when account init boots it the first time, has nothing to do, nor
// has one that already took up the newest payload, as when it is started
// by hand: a launch runs once, and the hub reads its outcome.
func (si *SeedInstance) Run(ctx context.Context, opts seed.Options) error {
	if err := si.clients(ctx); err != nil {
		return err
	}
	project, err := si.metadata.ProjectID(ctx)
	if err != nil {
		return fmt.Errorf("metadata: project: %w", err)
	}
	zone, err := si.metadata.Zone(ctx)
	if err != nil {
		return fmt.Errorf("metadata: zone: %w", err)
	}
	name, err := si.metadata.InstanceName(ctx)
	if err != nil {
		return fmt.Errorf("metadata: instance name: %w", err)
	}
	payloadSecret, err := si.metadata.Attribute(ctx, metadataPayloadSecret)
	if err != nil {
		return fmt.Errorf("metadata: %s: %w", metadataPayloadSecret, err)
	}
	keySecret, err := si.metadata.Attribute(ctx, metadataKeySecret)
	if err != nil {
		return fmt.Errorf("metadata: %s: %w", metadataKeySecret, err)
	}

	raw, err := si.secrets.AccessLatest(ctx, payloadSecret)
	if isNotFound(err) {
		opts.Log.Info("no seed in the payload secret; nothing to do", "secret", payloadSecret)
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the payload from %s: %w", payloadSecret, err)
	}
	var ip instancePayload
	if err := json.Unmarshal(raw, &ip); err != nil || ip.Launch == "" {
		return fmt.Errorf("payload secret %s: not a seed instance's payload: %v", payloadSecret, err)
	}

	inst, err := si.instances.GetInstance(ctx, project, zone, name)
	if err != nil {
		return fmt.Errorf("seed instance %s: %w", name, err)
	}
	if inst.Labels[labelSeedLaunch] == ip.Launch {
		opts.Log.Info("this instance already took up the newest launch; nothing to do",
			"launch", ip.Launch, "outcome", inst.Labels[labelSeedOutcome])
		return nil
	}
	// Taking the launch up first tells the hub this payload, not an
	// earlier one, is the one running.
	if err := si.label(ctx, project, zone, name, ip.Launch, outcomeRunning); err != nil {
		return err
	}

	runErr := si.run(ctx, opts, ip.Payload, keySecret)

	// Report even when ctx was cancelled, as by the instance shutting
	// down: a seed that stops early has failed.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	outcome := outcomeSucceeded
	if runErr != nil {
		outcome = outcomeFailed
	}
	if err := si.label(rctx, project, zone, name, ip.Launch, outcome); err != nil {
		return errors.Join(runErr, fmt.Errorf("report the seed's outcome: %w", err))
	}
	return runErr
}

func (si *SeedInstance) run(ctx context.Context, opts seed.Options, raw []byte, keySecret string) error {
	if opts.SeedKey == nil {
		k, err := si.secrets.AccessLatest(ctx, keySecret)
		if err != nil {
			return fmt.Errorf("read the seed's key from %s: %w", keySecret, err)
		}
		if opts.SeedKey, err = seed.ParseSeedKey(strings.TrimSpace(string(k))); err != nil {
			return fmt.Errorf("seed key in %s: %w", keySecret, err)
		}
	}
	p, bundle, err := seed.UnmarshalPayload(raw)
	if err != nil {
		return err
	}
	if opts, err = p.RunOptions(opts); err != nil {
		return err
	}
	timeout := si.Timeout
	if timeout == 0 {
		timeout = DefaultSeedTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err = seed.Run(ctx, bundle, p.Cluster, opts)
	return err
}

// label sets the instance's launch and outcome labels, keeping the rest,
// and tries again if another write to its labels got in first.
func (si *SeedInstance) label(ctx context.Context, project, zone, name, launch, outcome string) error {
	const attempts = 5
	for i := 0; ; i++ {
		inst, err := si.instances.GetInstance(ctx, project, zone, name)
		if err != nil {
			return fmt.Errorf("seed instance %s: %w", name, err)
		}
		l := maps.Clone(inst.Labels)
		if l == nil {
			l = map[string]string{}
		}
		l[labelSeedLaunch], l[labelSeedOutcome] = launch, outcome
		err = si.instances.SetInstanceLabels(ctx, project, zone, name, l, inst.LabelFingerprint)
		if err == nil {
			return nil
		}
		if errorCode(err) != 412 || i == attempts-1 {
			return fmt.Errorf("label seed instance %s: %w", name, err)
		}
	}
}

func (si *SeedInstance) clients(ctx context.Context) error {
	if si.metadata == nil {
		si.metadata = gceMetadata{metadata.NewClient(nil)}
	}
	if si.instances != nil && si.secrets != nil {
		return nil
	}
	ts, err := google.DefaultTokenSource(ctx, cloudPlatformScope)
	if err != nil {
		return fmt.Errorf("gcp credentials: %w", err)
	}
	o := option.WithTokenSource(ts)
	if si.instances == nil {
		cs, err := compute.NewService(ctx, o)
		if err != nil {
			return fmt.Errorf("compute client: %w", err)
		}
		si.instances = &sdkInstances{&sdkCompute{cs}}
	}
	if si.secrets == nil {
		ss, err := secretmanager.NewService(ctx, o)
		if err != nil {
			return fmt.Errorf("secret manager client: %w", err)
		}
		si.secrets = &sdkSecrets{ss.Projects.Secrets}
	}
	return nil
}

type gceMetadata struct{ c *metadata.Client }

func (m gceMetadata) ProjectID(ctx context.Context) (string, error) {
	return m.c.ProjectIDWithContext(ctx)
}

func (m gceMetadata) Zone(ctx context.Context) (string, error) { return m.c.ZoneWithContext(ctx) }

func (m gceMetadata) InstanceName(ctx context.Context) (string, error) {
	return m.c.InstanceNameWithContext(ctx)
}

func (m gceMetadata) Attribute(ctx context.Context, key string) (string, error) {
	return m.c.InstanceAttributeValueWithContext(ctx, key)
}
