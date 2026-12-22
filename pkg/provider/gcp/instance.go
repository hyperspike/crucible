package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
)

// The seed instance: a Compute Engine VM, made once per workload project
// by `crucible account init gcp --instance-zone`, that runs a seed each
// time the hub starts it (method Instance).
//
// GCP lets whoever creates a VM, or sets its metadata, act as the service
// account it runs as. So the hub never does either: account init makes
// the VM, stopped between seeds, with its image, service account and
// metadata fixed. The hub may only read it, start it (a custom role on
// that instance alone) and add a version to one Secret Manager secret, the
// payload secret, which only the seed's service account can read. The VM
// boots, reads the newest payload, runs the seed, records the outcome in
// its own labels and powers off.

// Labels the seed instance carries, besides crucible's ownership labels.
const (
	// labelSeedLaunch is the launch (seed.LaunchKey) the instance last
	// took up.
	labelSeedLaunch = "crucible-seed-launch"
	// labelSeedOutcome is how that launch went: outcomeRunning until the
	// seed returns.
	labelSeedOutcome = "crucible-seed-outcome"

	outcomeRunning   = "running"
	outcomeSucceeded = "succeeded"
	outcomeFailed    = "failed"
)

// Metadata attributes account init gives the seed instance: the full
// names of the secrets it reads.
const (
	metadataPayloadSecret = "crucible-seed-payload"
	metadataKeySecret     = "crucible-seed-key" //nolint:gosec // a metadata key naming a secret, not one
)

// statusTerminated is a stopped Compute Engine instance's status.
const statusTerminated = "TERMINATED"

// instanceStopped reports whether an instance's status means it isn't
// running and won't be until it is started.
func instanceStopped(status string) bool {
	switch status {
	case statusTerminated, "STOPPED", "SUSPENDED":
		return true
	}
	return false
}

// instancePayload is what one version of the payload secret holds: the
// launch it is for, and the seed's payload.
type instancePayload struct {
	Launch  string          `json:"launch"`
	Payload json.RawMessage `json:"payload"`
}

// instancesAPI is the part of Compute Engine's instances API the seed
// instance is made, started and reported with.
type instancesAPI interface {
	GetInstance(ctx context.Context, project, zone, name string) (*compute.Instance, error)
	// InsertInstance and DeleteInstance wait for their operation.
	InsertInstance(ctx context.Context, project, zone string, i *compute.Instance) error
	DeleteInstance(ctx context.Context, project, zone, name string) error
	// StartInstance waits until the instance is running.
	StartInstance(ctx context.Context, project, zone, name string) error
	// SetInstanceLabels fails with 412 if fingerprint is stale.
	SetInstanceLabels(ctx context.Context, project, zone, name string, labels map[string]string, fingerprint string) error
	GetInstancePolicy(ctx context.Context, project, zone, name string) (*crm.Policy, error)
	SetInstancePolicy(ctx context.Context, project, zone, name string, p *crm.Policy) error
}

// instanceRef is a seed instance's project, zone and name.
type instanceRef struct{ project, zone, name string }

func (r instanceRef) String() string {
	return "projects/" + r.project + "/zones/" + r.zone + "/instances/" + r.name
}

// parseInstance reads a seed instance's name: projects/<p>/zones/<z>/instances/<n>,
// or zones/<z>/instances/<n> in project.
func parseInstance(s, project string) (instanceRef, error) {
	if s == "" {
		return instanceRef{}, fmt.Errorf("spec.image is required for method Instance: the seed instance, zones/<zone>/instances/<name>")
	}
	if !strings.HasPrefix(s, "projects/") {
		s = "projects/" + project + "/" + s
	}
	parts := strings.Split(s, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "zones" || parts[4] != "instances" ||
		parts[1] == "" || parts[3] == "" || parts[5] == "" {
		return instanceRef{}, fmt.Errorf("seed instance %q is neither zones/<zone>/instances/<name> nor projects/<project>/zones/<zone>/instances/<name>", s)
	}
	if parts[1] != project {
		return instanceRef{}, fmt.Errorf("seed instance %s is in project %s, but the ProviderConfig is for project %s", s, parts[1], project)
	}
	return instanceRef{project: parts[1], zone: parts[3], name: parts[5]}, nil
}

// metadataValue is one of an instance's metadata attributes, or "".
func metadataValue(i *compute.Instance, key string) string {
	if i.Metadata == nil {
		return ""
	}
	for _, it := range i.Metadata.Items {
		if it.Key == key && it.Value != nil {
			return *it.Value
		}
	}
	return ""
}

// --- Compute Engine instances ---

type sdkInstances struct{ c *sdkCompute }

func (s *sdkInstances) GetInstance(ctx context.Context, project, zone, name string) (*compute.Instance, error) {
	return s.c.s.Instances.Get(project, zone, name).Context(ctx).Do()
}

func (s *sdkInstances) InsertInstance(ctx context.Context, project, zone string, i *compute.Instance) error {
	op, err := s.c.s.Instances.Insert(project, zone, i).Context(ctx).Do()
	if err != nil {
		return err
	}
	return s.c.wait(ctx, project, op)
}

func (s *sdkInstances) DeleteInstance(ctx context.Context, project, zone, name string) error {
	op, err := s.c.s.Instances.Delete(project, zone, name).Context(ctx).Do()
	if err != nil {
		return err
	}
	return s.c.wait(ctx, project, op)
}

func (s *sdkInstances) StartInstance(ctx context.Context, project, zone, name string) error {
	op, err := s.c.s.Instances.Start(project, zone, name).Context(ctx).Do()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	return s.c.wait(ctx, project, op)
}

func (s *sdkInstances) SetInstanceLabels(ctx context.Context, project, zone, name string, labels map[string]string, fingerprint string) error {
	op, err := s.c.s.Instances.SetLabels(project, zone, name, &compute.InstancesSetLabelsRequest{
		Labels: labels, LabelFingerprint: fingerprint,
	}).Context(ctx).Do()
	if err != nil {
		return err
	}
	return s.c.wait(ctx, project, op)
}

func (s *sdkInstances) GetInstancePolicy(ctx context.Context, project, zone, name string) (*crm.Policy, error) {
	p, err := s.c.s.Instances.GetIamPolicy(project, zone, name).OptionsRequestedPolicyVersion(3).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	return convertPolicy[crm.Policy](p)
}

func (s *sdkInstances) SetInstancePolicy(ctx context.Context, project, zone, name string, p *crm.Policy) error {
	pol, err := convertPolicy[compute.Policy](p)
	if err != nil {
		return err
	}
	_, err = s.c.s.Instances.SetIamPolicy(project, zone, name, &compute.ZoneSetPolicyRequest{Policy: pol}).Context(ctx).Do()
	return err
}
