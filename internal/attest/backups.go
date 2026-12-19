package attest

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"hyperspike.io/crucible/internal/backup"
)

const (
	// BackupPath, then the token from an attestation, takes one snapshot with
	// PUT.
	BackupPath = "/v1/backups/"

	keptLabel = "crucible backup v1 kept\n"

	// uploadTime is how long a token works. A large snapshot takes a while
	// to send, and the operator's order lasts 30 minutes.
	uploadTime = 30 * time.Minute
	// Of all clusters together. A machine has one token at a time, so this
	// is only a backstop.
	maxUploads = 64
	// DefaultMaxBackup is the most a snapshot may be: etcd's largest quota,
	// with room for the cluster's keys and the seal.
	DefaultMaxBackup = 8<<30 + 16<<20
	// DefaultKeep, DefaultKeepHours and DefaultKeepDays are what a
	// BackupStore keeps of each cluster: the latest snapshots, and the first
	// it got in each hour and in each day.
	DefaultKeep      = 4
	DefaultKeepHours = 48
	DefaultKeepDays  = 30
)

// A snapshot's ID names its file.
var backupID = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$`)

// Backups is a Machines that keeps snapshots of etcd.
type Backups interface {
	// Upload returns a token that uploads one snapshot, of that digest and
	// size, from an attested machine.
	Upload(ctx context.Context, machine Identity, digest [32]byte, size int64) (string, error)
}

// BackupStore is what a backup server works from (docs/self-managed.md,
// "Where it goes"). It takes snapshots only from the control-plane nodes in
// the clusters' files, the same files a key server reads, and keeps each
// cluster's in a directory of its own. The cluster can add snapshots but
// not remove them: a snapshot is never overwritten, and the first of each
// hour and day stays however many come after it. Only the Keep latest can
// be pushed out by sending more.
type BackupStore struct {
	// Clusters is a directory of ClusterFiles, as a key server has.
	Clusters string
	// Dir has a directory of snapshots for each cluster, by its file's name.
	Dir string
	// Withdrawn is a key server's directory of boot keys, if there's one on
	// this machine, so that a withdrawn machine sends none.
	Withdrawn string
	// MaxSize is the most a snapshot may be.
	MaxSize int64
	// Keep is how many of the latest are kept, KeepHours for how many hours
	// the first of each hour is, and KeepDays for how many days the first of
	// each day is.
	Keep, KeepHours, KeepDays int
	// Key signs the receipts. It's the server's.
	Key crypto.Signer
	Log *slog.Logger
	Now func() time.Time

	mu      sync.Mutex
	uploads map[string]*upload
	// disk keeps one upload's placing and pruning apart from another's.
	disk sync.Mutex
}

type upload struct {
	cluster, machine string
	digest           [32]byte
	size             int64
	expires          time.Time
}

// BackupReceipt is the answer to an upload, once the snapshot is on the
// server's disk.
type BackupReceipt struct {
	// Location is where the server keeps it: the cluster's file's name and
	// the snapshot's.
	Location string `json:"location"`
	// Signature is the server's, over keptLabel, the snapshot's SHA-256 and
	// Location, so nothing else can say that it has the snapshot.
	Signature []byte `json:"signature"`
}

func (s *BackupStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Check makes sure that the directories can be used.
func (s *BackupStore) Check() error {
	if _, err := os.ReadDir(s.Clusters); err != nil {
		return err
	}
	info, err := os.Stat(s.Dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s has to be a directory that only this user can write (chmod 700)", s.Dir)
	}
	if s.Keep < 1 || s.KeepHours < 0 || s.KeepDays < 0 || s.MaxSize < 1 {
		return errors.New("a backup server keeps at least one snapshot, of at least one byte")
	}
	return nil
}

// For implements Policies: only a cluster's control-plane nodes attest here.
func (s *BackupStore) For(_ context.Context, machine Identity) (Policy, error) {
	_, p, err := s.cluster(machine)
	return p, err
}

func (s *BackupStore) cluster(machine Identity) (string, Policy, error) {
	return findCluster(s.Clusters, s.Withdrawn, s.Log, machine, func(c *ClusterFile) []string { return c.ControlPlane })
}

// Accepted implements Machines.
func (s *BackupStore) Accepted(ctx context.Context, machine Identity) error {
	_, err := s.For(ctx, machine)
	return err
}

// Announce implements Machines.
func (*BackupStore) Announce(context.Context, Identity, Facts) error {
	return errors.New("a backup server takes no new machines")
}

// Orders implements Machines.
func (*BackupStore) Orders(context.Context, Identity) (Orders, error) {
	return Orders{}, errors.New("a backup server has no orders")
}

// Made implements Machines.
func (*BackupStore) Made(context.Context, Identity, NewCluster) error {
	return errors.New("a backup server takes no new clusters")
}

// Secrets implements Machines.
func (*BackupStore) Secrets(context.Context, Identity, []Secret) (*Secrets, error) {
	return nil, errors.New("a backup server only takes backups")
}

// Upload implements Backups.
func (s *BackupStore) Upload(_ context.Context, machine Identity, digest [32]byte, size int64) (string, error) {
	cluster, _, err := s.cluster(machine)
	if err != nil {
		return "", err
	}
	if size > s.MaxSize {
		return "", fmt.Errorf("a snapshot of %d bytes is more than the %d this server takes", size, s.MaxSize)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.uploads == nil {
		s.uploads = map[string]*upload{}
	}
	for t, u := range s.uploads {
		// A machine sends one snapshot at a time, so asking again ends the
		// token it had: one that's been taken over can't hold every slot.
		if now.After(u.expires) || u.machine == machine.ID {
			delete(s.uploads, t)
		}
	}
	if len(s.uploads) >= maxUploads {
		return "", errors.New("too many snapshots are being sent at once")
	}
	token := rand.Text()
	s.uploads[token] = &upload{
		cluster: cluster, machine: machine.ID, digest: digest, size: size, expires: now.Add(uploadTime),
	}
	return token, nil
}

// take ends an upload's token, so it's good for one attempt.
func (s *BackupStore) take(token string) (*upload, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, ok := s.uploads[token]
	delete(s.uploads, token)
	if !ok || s.now().After(u.expires) {
		return nil, errors.New("there's no such upload, or its time has run out")
	}
	return u, nil
}

// Register adds the upload endpoint to a mux. The attestation's go with
// Server.RegisterNodes.
func (s *BackupStore) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT "+BackupPath+"{token}", func(w http.ResponseWriter, r *http.Request) {
		log := s.Log.With("path", BackupPath, "from", r.RemoteAddr)
		u, err := s.take(r.PathValue("token"))
		if err != nil {
			log.Warn("refused a snapshot", "error", err)
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		log = log.With("cluster", u.cluster, "machine", u.machine)
		receipt, err := s.keep(u, http.MaxBytesReader(w, r.Body, u.size))
		if err != nil {
			log.Warn("refused a snapshot", "error", err)
			http.Error(w, "refused", http.StatusForbidden)
			return
		}
		log.Info("kept a snapshot", "location", receipt.Location, "size", u.size)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(receipt)
	})
}

// keep writes the snapshot to the cluster's directory, if it's the one the
// token is for, and then removes those that the rule doesn't keep.
func (s *BackupStore) keep(u *upload, body io.Reader) (*BackupReceipt, error) {
	if !clusterName.MatchString(u.cluster) {
		return nil, fmt.Errorf("cluster %q can't name a directory", u.cluster)
	}
	dir := filepath.Join(s.Dir, u.cluster)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, ".upload-*")
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
		_ = os.Remove(f.Name())
	}()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), body)
	if err != nil {
		return nil, fmt.Errorf("read the snapshot: %w", err)
	}
	if n != u.size || !bytes.Equal(hash.Sum(nil), u.digest[:]) {
		return nil, fmt.Errorf("the snapshot isn't the one it attested for: %d bytes", n)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	h, _, err := backup.ReadHeader(f)
	if err != nil {
		return nil, err
	}
	// Anyone on the cluster can make a snapshot; only this machine attested.
	if h.Machine != u.machine {
		return nil, fmt.Errorf("its header says machine %q took it", h.Machine)
	}
	if !backupID.MatchString(h.ID) {
		return nil, fmt.Errorf("its ID %q can't name a file", h.ID)
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	name := h.ID + ".backup"
	location := u.cluster + "/" + name
	s.disk.Lock()
	defer s.disk.Unlock()
	if err := s.place(f.Name(), filepath.Join(dir, name), u.digest); err != nil {
		return nil, err
	}
	if err := syncDir(dir); err != nil {
		return nil, err
	}
	if err := s.prune(dir); err != nil {
		// It has the new one all the same.
		s.Log.Error("can't remove old snapshots", "dir", dir, "error", err)
	}
	signature, err := sign(s.Key, keptLabel, slices.Concat(u.digest[:], []byte(location)))
	if err != nil {
		return nil, err
	}
	return &BackupReceipt{Location: location, Signature: signature}, nil
}

// place links the upload in under its name, which never replaces a snapshot
// that's there. The same one again is fine: the node may not have heard the
// answer.
func (s *BackupStore) place(from, to string, digest [32]byte) error {
	err := os.Link(from, to)
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	there, err := os.Open(to) //nolint:gosec // in the cluster's directory, by a checked ID
	if err != nil {
		return err
	}
	defer func() { _ = there.Close() }()
	hash := sha256.New()
	if _, err := io.Copy(hash, there); err != nil {
		return err
	}
	if !bytes.Equal(hash.Sum(nil), digest[:]) {
		return fmt.Errorf("it has another snapshot called %s already", filepath.Base(to))
	}
	return nil
}

// prune removes the snapshots that aren't among the Keep latest, or the
// first of one of the last KeepHours hours or KeepDays days. It goes by when
// this server got them, not by what the snapshots say, which a cluster
// that's been taken over could make up. Keeping the first of each hour and
// day, not the last, is what stops such a cluster from pushing out the
// snapshots it sent before: however many it sends, they come after.
func (s *BackupStore) prune(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	type kept struct {
		name string
		time time.Time
	}
	var all []kept
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".backup") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return err
		}
		all = append(all, kept{e.Name(), info.ModTime()})
	}
	// Oldest first, so the first of each hour and day is seen first.
	slices.SortFunc(all, func(a, b kept) int { return a.time.Compare(b.time) })
	now := s.now().UTC()
	hours := now.Truncate(time.Hour).Add(-time.Duration(s.KeepHours-1) * time.Hour)
	days := now.Truncate(24*time.Hour).AddDate(0, 0, 1-s.KeepDays)
	hour, day := map[time.Time]bool{}, map[time.Time]bool{}
	for i, k := range all {
		t := k.time.UTC()
		keep := len(all)-i <= s.Keep
		if h := t.Truncate(time.Hour); s.KeepHours > 0 && !t.Before(hours) && !hour[h] {
			hour[h], keep = true, true
		}
		if d := t.Truncate(24 * time.Hour); s.KeepDays > 0 && !t.Before(days) && !day[d] {
			day[d], keep = true, true
		}
		if keep {
			continue
		}
		if err := os.Remove(filepath.Join(dir, k.name)); err != nil {
			return err
		}
		s.Log.Info("removed an old snapshot", "file", filepath.Join(dir, k.name))
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the cluster's directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}
