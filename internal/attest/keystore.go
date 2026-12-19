package attest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
)

// maxBootKeys is how many one machine can have. It needs two only while it
// changes from one to the next.
const maxBootKeys = 4

// KeyStore is what a key server works from. It runs where no cluster does, so
// all of it is in files. They're read each time, so a change counts at once.
type KeyStore struct {
	// Clusters is a directory with a ClusterFile for each cluster at the site,
	// <name>.json.
	Clusters string
	// Keys is the directory the boot keys are kept in. Nobody else may read it.
	Keys string
	Log  *slog.Logger

	mu sync.Mutex
}

// ClusterFile is what a key server knows of a cluster. Nothing in it is secret,
// but whoever can change it decides which machines get their keys.
type ClusterFile struct {
	// SiteKey signs the cluster's machine configs, and KernelCertificate its
	// kernels. Both are in DER.
	SiteKey           []byte `json:"siteKey"`
	KernelCertificate []byte `json:"kernelCertificate"`
	// Kernels are the digests of the kernels its nodes may run, in hex. A new
	// release has to be here before the first node restarts with it.
	Kernels []string `json:"kernels"`
	// Machines are the IDs of the machines it has accepted.
	Machines []string `json:"machines"`
	// ControlPlane are those of Machines that are its control-plane nodes.
	// A backup server takes snapshots of etcd only from them.
	ControlPlane []string `json:"controlPlane,omitempty"`
	// WithdrawKey is the public half of the key that the cluster's operator
	// signs withdrawals with, in DER. It can only take machines away. Without
	// it, the cluster can't withdraw any.
	WithdrawKey []byte `json:"withdrawKey,omitempty"`
}

// Policy is what the cluster's nodes must have booted.
func (c ClusterFile) Policy() (Policy, error) {
	if _, err := x509.ParsePKIXPublicKey(c.SiteKey); err != nil {
		return Policy{}, fmt.Errorf("siteKey: %w", err)
	}
	certificate, err := x509.ParseCertificate(c.KernelCertificate)
	if err != nil {
		return Policy{}, fmt.Errorf("kernelCertificate: %w", err)
	}
	if len(c.WithdrawKey) > 0 {
		if _, err := parseP256(c.WithdrawKey); err != nil {
			return Policy{}, fmt.Errorf("withdrawKey: %w", err)
		}
	}
	for _, id := range c.ControlPlane {
		if !slices.Contains(c.Machines, id) {
			return Policy{}, fmt.Errorf("controlPlane: %s isn't one of machines", id)
		}
	}
	p := Policy{Certificate: certificate, Site: c.SiteKey}
	for _, k := range c.Kernels {
		digest, err := hex.DecodeString(k)
		if err != nil || len(digest) != sha256.Size {
			return Policy{}, fmt.Errorf("kernels: %q isn't a SHA-256 in hex", k)
		}
		p.Kernels = append(p.Kernels, [sha256.Size]byte(digest))
	}
	return p, p.validate()
}

// Check makes sure that the directories can be used, and the keys read by
// nobody else.
func (k *KeyStore) Check() error {
	if _, err := os.ReadDir(k.Clusters); err != nil {
		return err
	}
	info, err := os.Stat(k.Keys)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has to be a directory that only this user can read (chmod 700)", k.Keys)
	}
	return nil
}

// For implements Policies.
func (k *KeyStore) For(_ context.Context, machine Identity) (Policy, error) {
	_, policy, err := findCluster(k.Clusters, k.Keys, k.Log, machine, func(c *ClusterFile) []string { return c.Machines })
	return policy, err
}

// findCluster finds the one cluster in the directory whose list, of those
// that list picks, has the machine, unless the machine was withdrawn, as
// the files in withdrawn say. It returns the cluster's name and policy.
func findCluster(
	clusters, withdrawn string, log *slog.Logger, machine Identity, list func(*ClusterFile) []string,
) (string, Policy, error) {
	if withdrawn != "" {
		switch gone, err := (&KeyStore{Keys: withdrawn}).Withdrawn(machine.ID); {
		case err != nil:
			return "", Policy{}, err
		case gone:
			log.Warn("a withdrawn machine asked", "machine", machine.ID)
			return "", Policy{}, ErrNotAccepted
		}
	}
	files, err := filepath.Glob(filepath.Join(clusters, "*.json"))
	if err != nil {
		return "", Policy{}, err
	}
	var found []string
	var policy Policy
	for _, path := range files {
		cluster, p, err := readCluster(path)
		if err != nil {
			// The other clusters' nodes have to start all the same.
			log.Error("can't use a cluster's file", "file", path, "error", err)
			continue
		}
		if slices.Contains(list(cluster), machine.ID) {
			found = append(found, strings.TrimSuffix(filepath.Base(path), ".json"))
			policy = p
		}
	}
	switch len(found) {
	case 0:
		return "", Policy{}, ErrNotAccepted
	case 1:
		return found[0], policy, nil
	}
	return "", Policy{}, fmt.Errorf("more than one cluster says the machine is its own: %s", strings.Join(found, ", "))
}

func readCluster(path string) (*ClusterFile, Policy, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // a file in the clusters directory
	if err != nil {
		return nil, Policy{}, err
	}
	c := &ClusterFile{}
	if err := decode(raw, c); err != nil {
		return nil, Policy{}, err
	}
	p, err := c.Policy()
	return c, p, err
}

// Accepted implements Machines.
func (k *KeyStore) Accepted(ctx context.Context, machine Identity) error {
	_, err := k.For(ctx, machine)
	return err
}

// Announce implements Machines.
func (*KeyStore) Announce(context.Context, Identity, Facts) error {
	return errors.New("a key server takes no new machines")
}

// Orders implements Machines.
func (*KeyStore) Orders(context.Context, Identity) (Orders, error) {
	return Orders{}, errors.New("a key server has no orders")
}

// Made implements Machines.
func (*KeyStore) Made(context.Context, Identity, NewCluster) error {
	return errors.New("a key server takes no new clusters")
}

// Secrets implements Machines.
func (*KeyStore) Secrets(context.Context, Identity, []Secret) (*Secrets, error) {
	return nil, errors.New("a key server has only boot keys")
}

// GiveBootKey implements BootKeys.
func (k *KeyStore) GiveBootKey(_ context.Context, machine Identity, id string, key []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	path, err := k.path(machine, id)
	if err != nil {
		return err
	}
	known, err := readKey(path)
	if err == nil {
		if !bytes.Equal(known, key) {
			return errors.New("it has another key with that ID")
		}
		return nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	others, err := filepath.Glob(filepath.Join(k.Keys, machine.ID+".*.json"))
	if err != nil {
		return err
	}
	if len(others) >= maxBootKeys {
		return fmt.Errorf("the machine has %d already; delete the ones it doesn't use from %s", len(others), k.Keys)
	}
	raw, err := json.Marshal(bootKeyFile{Key: key})
	if err != nil {
		return err
	}
	k.Log.Info("keeping a new boot key", "machine", machine.ID, "id", id)
	return replace(path, string(raw)+"\n")
}

// BootKey implements BootKeys.
func (k *KeyStore) BootKey(_ context.Context, machine Identity, id string) ([]byte, error) {
	path, err := k.path(machine, id)
	if err != nil {
		return nil, err
	}
	key, err := readKey(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("it wants boot key %s, which this server never got", id)
	}
	return key, err
}

type bootKeyFile struct {
	Key []byte `json:"key"`
}

func (k *KeyStore) path(machine Identity, id string) (string, error) {
	if !machineID.MatchString(machine.ID) || !bootKeyID.MatchString(id) {
		return "", errors.New("the ID of the machine or the key is malformed")
	}
	return filepath.Join(k.Keys, machine.ID+"."+id+".json"), nil
}

func readKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // path checked the IDs in it
	if err != nil {
		return nil, err
	}
	var f bootKeyFile
	if err := json.Unmarshal(raw, &f); err != nil || len(f.Key) != bootKeySize {
		// Without the error, which could quote the key.
		return nil, fmt.Errorf("%s is damaged; restore it from the other server or a backup", path)
	}
	return f.Key, nil
}
