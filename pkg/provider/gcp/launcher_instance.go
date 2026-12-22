package gcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"google.golang.org/api/compute/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/seed"
)

// maxInstancePayload is the most a Secret Manager secret version holds.
const maxInstancePayload = 64 * 1024

// launchInstance runs a seed on the seed instance spec.image names: it
// adds the payload, marked with the launch's key, as the newest version of
// the instance's payload secret, and starts the instance, which reads it.
//
// There is one seed instance per project, so it runs one seed at a time.
// While it runs another launch, or is still booting into this one, Launch
// fails and the hub tries again later. If two hubs' launches race for a
// stopped instance, it runs the newest payload; the other launch finds it
// stopped under another launch's label and is lost, so the hub launches it
// again.
func (l *Launcher) launchInstance(ctx context.Context, s *v1alpha1.Seed, p seed.Payload) (string, error) {
	ref, err := parseInstance(s.Spec.Image, l.project)
	if err != nil {
		return "", err
	}
	if s.Spec.PublicKey == "" {
		// The seed instance reads its key from Secret Manager, as the job
		// does; without spec.publicKey the agent's key would sit in the
		// payload secret's versions in the clear.
		return "", fmt.Errorf("spec.publicKey is required for method Instance on GCP: the public key `crucible account init gcp` printed")
	}
	key := string(seed.LaunchKey(s))
	raw, err := p.Marshal()
	if err != nil {
		return "", err
	}
	version, err := json.Marshal(instancePayload{Launch: key, Payload: raw})
	if err != nil {
		return "", err
	}
	if len(version) > maxInstancePayload {
		return "", fmt.Errorf("payload is %d bytes, but a Secret Manager secret version holds at most %d", len(version), maxInstancePayload)
	}

	inst, err := l.instances.GetInstance(ctx, ref.project, ref.zone, ref.name)
	if err != nil {
		return "", fmt.Errorf("seed instance %s: %w", ref, err)
	}
	if err := checkSeedInstance(inst); err != nil {
		return "", fmt.Errorf("seed instance %s: %w", ref, err)
	}
	if inst.Labels[labelSeedLaunch] == key {
		// Started for this launch already, as when a status write after
		// the last Launch conflicted.
		return ref.String(), nil
	}
	if !instanceStopped(inst.Status) {
		return "", fmt.Errorf("seed instance %s is %s, for launch %q; this seed starts once it stops",
			ref, inst.Status, inst.Labels[labelSeedLaunch])
	}
	secret := metadataValue(inst, metadataPayloadSecret)
	if !strings.HasPrefix(secret, "projects/"+ref.project+"/secrets/") {
		return "", fmt.Errorf("seed instance %s names payload secret %q, which isn't a secret in project %s", ref, secret, ref.project)
	}
	if err := l.secrets.AddVersion(ctx, secret, version); err != nil {
		return "", fmt.Errorf("write the payload to %s: %w", secret, err)
	}
	if err := l.instances.StartInstance(ctx, ref.project, ref.zone, ref.name); err != nil {
		return "", fmt.Errorf("start seed instance %s: %w", ref, err)
	}
	return ref.String(), nil
}

// checkSeedInstance refuses an instance account init didn't make.
func checkSeedInstance(inst *compute.Instance) error {
	if inst.Labels[labelManagedBy] != managedBy || !strings.HasPrefix(inst.Labels[labelResource], "seedjob-") {
		return fmt.Errorf("not marked %s=%s by crucible account init", labelManagedBy, managedBy)
	}
	return nil
}

// pollInstance reads the outcome the seed instance labelled itself with.
// An instance that stopped under another launch's label never ran this
// one, and the launch is lost.
func (l *Launcher) pollInstance(ctx context.Context, s *v1alpha1.Seed) (seed.LaunchState, string, error) {
	ref, err := parseInstance(s.Status.LaunchID, l.project)
	if err != nil {
		return seed.LaunchLost, "", nil
	}
	inst, err := l.instances.GetInstance(ctx, ref.project, ref.zone, ref.name)
	if isNotFound(err) {
		return seed.LaunchLost, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("seed instance %s: %w", ref, err)
	}
	failed := func(why string) (seed.LaunchState, string, error) {
		return seed.LaunchFailed, fmt.Sprintf("seed instance %s %s; its serial console (gcloud compute instances get-serial-port-output %s --zone %s) has the seed's log",
			ref, why, ref.name, ref.zone), nil
	}
	stopped := instanceStopped(inst.Status)
	if inst.Labels[labelSeedLaunch] != string(seed.LaunchKey(s)) {
		if stopped {
			return seed.LaunchLost, "", nil
		}
		return seed.LaunchRunning, "", nil
	}
	switch inst.Labels[labelSeedOutcome] {
	case outcomeSucceeded:
		return seed.LaunchSucceeded, "", nil
	case outcomeFailed:
		return failed("failed")
	}
	if stopped {
		return failed("stopped before the seed finished")
	}
	if started, err := time.Parse(time.RFC3339, inst.LastStartTimestamp); err == nil && l.now().Sub(started) > l.timeout {
		return failed(fmt.Sprintf("didn't finish within %s", l.timeout))
	}
	return seed.LaunchRunning, "", nil
}
