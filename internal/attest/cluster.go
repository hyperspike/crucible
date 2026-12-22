package attest

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

const (
	// A node tries to join for half an hour with the token it got.
	tokenLife = time.Hour
	// Anyone on the network can announce machines that don't exist, so there's
	// an end to how many wait to be accepted.
	maxWaiting = 1000
)

// Cluster has the site's machines as Machines in a cluster, and makes each node
// a token of its own to join that cluster with.
type Cluster struct {
	// Client mustn't cache: whether a machine is accepted has to be true now.
	Client    client.Client
	Namespace string
}

// Announce implements Machines.
func (c Cluster) Announce(ctx context.Context, id Identity, facts Facts) error {
	m, err := c.get(ctx, id.ID)
	if apierrors.IsNotFound(err) {
		if err := c.room(ctx); err != nil {
			return err
		}
		m = &v1alpha1.Machine{Namespace: c.Namespace, Name: id.ID}
		err = c.Client.Create(ctx, m)
	}
	if err != nil {
		return err
	}
	before := m.DeepCopy()
	m.Status = facts.status(id, m.Status)
	return c.Client.Status().Patch(ctx, m, client.MergeFrom(before))
}

func (c Cluster) room(ctx context.Context) error {
	var all v1alpha1.MachineList
	if err := c.Client.List(ctx, &all, client.InNamespace(c.Namespace)); err != nil {
		return err
	}
	waiting := 0
	for _, m := range all.Items {
		if !m.Spec.Accepted {
			waiting++
		}
	}
	if waiting >= maxWaiting {
		return fmt.Errorf("%d machines already wait to be accepted; delete the ones that aren't yours", waiting)
	}
	return nil
}

// Accepted implements Machines.
func (c Cluster) Accepted(ctx context.Context, id Identity) error {
	_, err := c.accepted(ctx, id)
	return err
}

// Orders implements Machines.
func (c Cluster) Orders(ctx context.Context, id Identity) (Orders, error) {
	m, err := c.accepted(ctx, id)
	if err != nil {
		return Orders{}, err
	}
	orders := Orders{Reinstall: m.Spec.Reinstall}
	if r := m.Status.Repair; r != nil {
		since := r.Since.UTC().Format(time.RFC3339)
		switch r.Step {
		case v1alpha1.RepairReinstall:
			orders.Reset = since
		case v1alpha1.RepairWipe:
			orders.Wipe = since
		}
	}
	return orders, nil
}

func (c Cluster) accepted(ctx context.Context, id Identity) (*v1alpha1.Machine, error) {
	m, err := c.get(ctx, id.ID)
	if apierrors.IsNotFound(err) {
		return nil, ErrNotAccepted
	}
	if err != nil {
		return nil, err
	}
	if !m.Spec.Accepted || m.Spec.Retired || !m.DeletionTimestamp.IsZero() {
		return nil, ErrNotAccepted
	}
	// By the certificate it sent now, not the one in the status.
	if id.Certificate != v1alpha1.TPMVerified && !m.Spec.AcceptWithoutCertificate {
		return nil, fmt.Errorf("%w: its TPM's certificate is %s, and acceptWithoutCertificate isn't set",
			ErrNotAccepted, id.Certificate)
	}
	return m, nil
}

// Secrets implements Machines.
func (c Cluster) Secrets(ctx context.Context, id Identity, want []Secret) (*Secrets, error) {
	m, err := c.accepted(ctx, id)
	if err != nil {
		return nil, err
	}
	out := &Secrets{}
	if slices.Contains(want, WantVarKey) {
		if len(m.Spec.VarKey) == 0 {
			return nil, errors.New("it wants the key of another machine's /var, and the Machine has no varKey")
		}
		out.VarKey = m.Spec.VarKey
	}
	now := time.Now()
	var token *corev1.Secret
	// Only if it's wanted: each one is good for a new node.
	if slices.Contains(want, WantJoinToken) {
		token = bootstrapToken(id.ID, now)
		if err := c.Client.Create(ctx, token); err != nil {
			return nil, fmt.Errorf("make a join token: %w", err)
		}
		out.JoinToken = string(token.Data["token-id"]) + "." + string(token.Data["token-secret"])
	}
	before := m.DeepCopy()
	m.Status.LastAttested = &metav1.Time{Time: now}
	m.Status.Certificate, m.Status.CertificateIssuer = id.Certificate, id.Issuer
	if err := c.Client.Status().Patch(ctx, m, client.MergeFrom(before)); err != nil {
		if token != nil {
			err = errors.Join(err, c.Client.Delete(ctx, token))
		}
		return nil, err
	}
	return out, nil
}

func bootstrapToken(machine string, now time.Time) *corev1.Secret {
	id := random(6)
	return &corev1.Secret{
		Namespace: metav1.NamespaceSystem, Name: "bootstrap-token-" + id,
		Type: corev1.SecretTypeBootstrapToken,
		Data: map[string][]byte{
			"description":                    []byte("crucible made this for machine " + machine),
			"token-id":                       []byte(id),
			"token-secret":                   []byte(random(16)),
			"expiration":                     []byte(now.Add(tokenLife).UTC().Format(time.RFC3339)),
			"usage-bootstrap-authentication": []byte("true"),
			// The node checks the cluster's CA with it.
			"usage-bootstrap-signing": []byte("true"),
			"auth-extra-groups":       []byte("system:bootstrappers:kubeadm:default-node-token"),
		},
	}
}

// Made implements Machines. The cluster with the Machines is there already.
func (Cluster) Made(context.Context, Identity, NewCluster) error {
	return errors.New("this boot server belongs to a cluster, and its machines can't make another")
}

// Release is the kernel digest of the release the Machine with a network
// card's address is to be installed with, or "" if it names none or there's
// no such Machine. The boot server gives that machine that release's
// installer.
func (c Cluster) Release(ctx context.Context, mac net.HardwareAddr) (string, error) {
	var machines v1alpha1.MachineList
	if err := c.Client.List(ctx, &machines, client.InNamespace(c.Namespace)); err != nil {
		return "", err
	}
	for _, m := range machines.Items {
		for _, a := range m.Status.MACs {
			if strings.EqualFold(a, mac.String()) {
				return m.Spec.Release, nil
			}
		}
	}
	return "", nil
}

func (c Cluster) get(ctx context.Context, id string) (*v1alpha1.Machine, error) {
	m := &v1alpha1.Machine{}
	return m, c.Client.Get(ctx, client.ObjectKey{Namespace: c.Namespace, Name: id}, m)
}

// random returns n characters that a bootstrap token may have, of five random
// bits each.
func random(n int) string {
	return strings.ToLower(rand.Text()[:n])
}
