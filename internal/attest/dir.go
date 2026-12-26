package attest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"hyperspike.io/crucible/api/v1alpha1"
)

var (
	machineID = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// What a Machine's spec.reinstall may be, and the other orders too.
	order = regexp.MustCompile(`^[A-Za-z0-9.:_-]{0,64}$`)
)

// Dir is a directory with the secrets of each accepted machine, in
// <machine ID>.json. They're read each time, so a token can be replaced while
// the server runs. It's for a site's first cluster, which has nowhere to keep
// Machines yet. Whoever adds a file vouches for the machine, whatever its
// TPM's certificate says.
type Dir string

// dirFile is what's in a machine's file.
type dirFile struct {
	Secrets
	// Reinstall is a Machine's spec.reinstall.
	Reinstall string `json:"reinstall,omitempty"`
	// Reset is like it, and keeps only what's on /var's keep list.
	Reset string `json:"reset,omitempty"`
	// Wipe is like it, and keeps nothing, if the machine's config allows that.
	Wipe string `json:"wipe,omitempty"`
}

// What Made adds to the machine's ID.
const (
	caSuffix        = ".ca.crt"
	adminSuffix     = ".admin.crt"
	machineCASuffix = ".machine-ca.crt"
	nodeAdminSuffix = ".node-admin.crt"
	// What Announce does.
	announcedSuffix = ".announced.json"
)

// Announce implements Machines. It writes <machine ID>.announced.json, the
// Machine that a cluster would have made.
func (d Dir) Announce(_ context.Context, id Identity, facts Facts) error {
	if !machineID.MatchString(id.ID) {
		return errors.New("the machine's ID is malformed")
	}
	path := filepath.Join(string(d), id.ID+announcedSuffix)
	m := v1alpha1.Machine{}
	raw, err := os.ReadFile(path) //nolint:gosec // the ID is only hex digits
	switch {
	case errors.Is(err, fs.ErrNotExist):
		known, err := filepath.Glob(filepath.Join(string(d), "*"+announcedSuffix))
		if err != nil {
			return err
		}
		if len(known) >= maxWaiting {
			return fmt.Errorf("%d machines already announced themselves; delete the files that aren't yours", len(known))
		}
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(raw, &m); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	m.APIVersion, m.Kind, m.Name = v1alpha1.SchemeGroupVersion.String(), "Machine", id.ID
	m.Status = facts.status(id, m.Status)
	if raw, err = json.MarshalIndent(m, "", "  "); err != nil {
		return err
	}
	return replace(path, string(raw)+"\n")
}

// Accepted implements Machines.
func (d Dir) Accepted(_ context.Context, machine Identity) error {
	_, err := d.read(machine.ID)
	return err
}

// Orders implements Machines.
func (d Dir) Orders(_ context.Context, machine Identity) (Orders, error) {
	has, err := d.read(machine.ID)
	if err != nil {
		return Orders{}, err
	}
	return Orders{Reinstall: has.Reinstall, Reset: has.Reset, Wipe: has.Wipe}, nil
}

// Secrets implements Machines.
func (d Dir) Secrets(_ context.Context, machine Identity, want []Secret) (*Secrets, error) {
	has, err := d.read(machine.ID)
	if err != nil {
		return nil, err
	}
	out := &Secrets{}
	for _, w := range want {
		switch {
		case w == WantJoinToken && has.JoinToken != "":
			out.JoinToken = has.JoinToken
		case w == WantVarKey && len(has.VarKey) > 0:
			out.VarKey = has.VarKey
		default:
			return nil, fmt.Errorf("it wants %s, and %s.json has none", w, machine.ID)
		}
	}
	return out, nil
}

// Made implements Machines. It writes <machine ID>.ca.crt and
// <machine ID>.admin.crt, and with a machine CA <machine ID>.machine-ca.crt
// and <machine ID>.node-admin.crt. A machine that already made a cluster can't
// replace it with another: if it was meant to start over, the files have to
// go first.
func (d Dir) Made(_ context.Context, machine Identity, cluster NewCluster) error {
	if _, err := d.read(machine.ID); err != nil {
		return err
	}
	if err := d.keep(machine.ID+caSuffix, cluster.CA); err != nil {
		return err
	}
	if cluster.MachineCA != "" {
		if err := d.keep(machine.ID+machineCASuffix, cluster.MachineCA); err != nil {
			return err
		}
		// Before the admin's, which Clusters goes by.
		if err := replace(filepath.Join(string(d), machine.ID+nodeAdminSuffix), cluster.NodeAdmin); err != nil {
			return err
		}
	}
	return replace(filepath.Join(string(d), machine.ID+adminSuffix), cluster.Admin)
}

// keep writes a CA's certificate the first time, and refuses another after.
func (d Dir) keep(name, certificate string) error {
	path := filepath.Join(string(d), name)
	known, err := os.ReadFile(path) //nolint:gosec // the caller checked the ID
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return replace(path, certificate)
	case err != nil:
		return err
	case string(known) != certificate:
		return fmt.Errorf("the machine already made a cluster with another CA; delete %s if it's to start over", path)
	}
	return nil
}

// Clusters are the clusters that the directory's machines have made, by
// machine ID: the CAs and the admin's certificates that each sent back. A
// machine whose admin's certificate isn't kept yet isn't in it.
func (d Dir) Clusters() (map[string]NewCluster, error) {
	cas, err := filepath.Glob(filepath.Join(string(d), "*"+caSuffix))
	if err != nil {
		return nil, err
	}
	out := map[string]NewCluster{}
	for _, path := range cas {
		id := strings.TrimSuffix(filepath.Base(path), caSuffix)
		if !machineID.MatchString(id) {
			continue
		}
		ca, err := os.ReadFile(path) //nolint:gosec // the ID is only hex digits
		if err != nil {
			return nil, err
		}
		admin, err := os.ReadFile(filepath.Join(string(d), id+adminSuffix)) //nolint:gosec // as above
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		cluster := NewCluster{CA: string(ca), Admin: string(admin)}
		for suffix, into := range map[string]*string{
			machineCASuffix: &cluster.MachineCA, nodeAdminSuffix: &cluster.NodeAdmin,
		} {
			content, err := os.ReadFile(filepath.Join(string(d), id+suffix)) //nolint:gosec // as above
			switch {
			case err == nil:
				*into = string(content)
			case !errors.Is(err, fs.ErrNotExist):
				return nil, err
			}
		}
		out[id] = cluster
	}
	return out, nil
}

// Announced is the Machine that the machine's announcements recorded, as a
// cluster would have made it, or nil if it never announced itself.
func (d Dir) Announced(id string) (*v1alpha1.Machine, error) {
	if !machineID.MatchString(id) {
		return nil, errors.New("the machine's ID is malformed")
	}
	path := filepath.Join(string(d), id+announcedSuffix)
	raw, err := os.ReadFile(path) //nolint:gosec // the ID is only hex digits
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m := &v1alpha1.Machine{}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// replace writes a file whole or not at all.
//
//nolint:gosec // The callers check the IDs in the path: they're only hex digits.
func replace(path, text string) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err == nil {
		// The name has to outlive a power cut too.
		dir, openErr := os.Open(filepath.Dir(path))
		if openErr != nil {
			return openErr
		}
		return errors.Join(dir.Sync(), dir.Close())
	}
	_ = os.Remove(f.Name())
	return err
}

func (d Dir) read(machine string) (*dirFile, error) {
	if !machineID.MatchString(machine) {
		return nil, ErrNotAccepted
	}
	raw, err := os.ReadFile(filepath.Join(string(d), machine+".json")) //nolint:gosec // the ID is only hex digits
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotAccepted
	}
	if err != nil {
		return nil, err
	}
	var s dirFile
	if err := json.Unmarshal(raw, &s); err != nil {
		// Without the error, which could quote the token.
		return nil, fmt.Errorf("%s.json isn't valid", machine)
	}
	if s.JoinToken == "" && len(s.VarKey) == 0 {
		return nil, fmt.Errorf("%s.json has neither joinToken nor varKey", machine)
	}
	if !order.MatchString(s.Reinstall) || !order.MatchString(s.Reset) || !order.MatchString(s.Wipe) {
		return nil, fmt.Errorf("%s.json: reinstall, reset or wipe isn't up to 64 letters, digits or any of .:_-", machine)
	}
	return &s, nil
}
