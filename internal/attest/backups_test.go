package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"hyperspike.io/crucible/internal/backup"
)

// backupWorld is a backup server, with the world's machine as the only
// control-plane node of its only cluster.
type backupWorld struct {
	*world
	store *BackupStore
	file  ClusterFile
	key   *ecdsa.PrivateKey
}

func newBackupWorld(t *testing.T, g Gomega) *backupWorld {
	w := &backupWorld{world: newWorld(t, g)}
	var err error
	w.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	w.store = &BackupStore{
		Clusters: t.TempDir(), Dir: t.TempDir(), Keep: 3, KeepDays: 2, MaxSize: 1 << 20, Key: w.key,
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return w.clock },
	}
	g.Expect(os.Chmod(w.store.Dir, 0o700)).To(Succeed())
	g.Expect(w.store.Check()).To(Succeed())
	site, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	w.site, err = x509.MarshalPKIXPublicKey(site.Public())
	g.Expect(err).NotTo(HaveOccurred())
	w.boot(w.site, w.good())
	w.file = ClusterFile{
		SiteKey: w.site, KernelCertificate: w.ours.Raw, Kernels: []string{hex.EncodeToString(kernel[:])},
		Machines: []string{w.id()}, ControlPlane: []string{w.id()},
	}
	w.write(g, "one", w.file)
	w.server, err = New(w.store, w.key, w.store, nil, w.store.Log)
	g.Expect(err).NotTo(HaveOccurred())
	w.server.now = func() time.Time { return w.clock }
	return w
}

func (w *backupWorld) write(g Gomega, cluster string, file ClusterFile) {
	g.Expect(os.WriteFile(filepath.Join(w.store.Clusters, cluster+".json"), must(g, file), 0o600)).To(Succeed())
}

// snapshot is one as a node seals it.
func (w *backupWorld) snapshot(g Gomega, id, machine string) []byte {
	key, err := ecdhKey()
	g.Expect(err).NotTo(HaveOccurred())
	var out bytes.Buffer
	s, err := backup.Seal(&out, key, &backup.Header{Cluster: "hub", Node: testNode, Machine: machine, ID: id, Time: w.clock})
	g.Expect(err).NotTo(HaveOccurred())
	_, err = s.Write([]byte("etcd's snapshot"))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(s.Close()).To(Succeed())
	return out.Bytes()
}

// token attests for an upload of a snapshot, as a node does, and returns
// the token, or "" if it's refused.
func (w *backupWorld) token(g Gomega, snapshot []byte) string {
	digest := sha256.Sum256(snapshot)
	s := w.attest(g, func(r *finishRequest) {
		r.Want, r.BackupDigest, r.BackupSize = []Secret{WantBackup}, digest[:], int64(len(snapshot))
	})
	if s == nil {
		return ""
	}
	return s.Backup
}

func (w *backupWorld) put(token string, body []byte) (int, *BackupReceipt) {
	mux := http.NewServeMux()
	w.store.Register(mux)
	r := httptest.NewRecorder()
	mux.ServeHTTP(r, httptest.NewRequest(http.MethodPut, BackupPath+token, bytes.NewReader(body)))
	var receipt BackupReceipt
	if r.Code == http.StatusOK && json.Unmarshal(r.Body.Bytes(), &receipt) != nil {
		return 0, nil
	}
	return r.Code, &receipt
}

// send attests and uploads, and returns where the server keeps it, or "".
func (w *backupWorld) send(g Gomega, snapshot []byte) string {
	token := w.token(g, snapshot)
	if token == "" {
		return ""
	}
	code, receipt := w.put(token, snapshot)
	if code != http.StatusOK {
		return ""
	}
	digest := sha256.Sum256(snapshot)
	signed := sha256.Sum256(slices.Concat([]byte("crucible backup v1 kept\n"), digest[:], []byte(receipt.Location)))
	g.Expect(ecdsa.VerifyASN1(&w.key.PublicKey, signed[:], receipt.Signature)).To(BeTrue())
	return receipt.Location
}

func TestAControlPlaneNodeSendsASnapshot(t *testing.T) {
	g := NewWithT(t)
	w := newBackupWorld(t, g)
	snapshot := w.snapshot(g, "20270101T000000Z", w.id())
	token := w.token(g, snapshot)
	g.Expect(token).NotTo(BeEmpty())
	code, receipt := w.put(token, snapshot)
	g.Expect(code).To(Equal(http.StatusOK))
	g.Expect(receipt.Location).To(Equal("one/20270101T000000Z.backup"))
	kept, err := os.ReadFile(filepath.Join(w.store.Dir, "one", "20270101T000000Z.backup"))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(kept).To(Equal(snapshot))
	code, _ = w.put(token, snapshot)
	g.Expect(code).To(Equal(http.StatusForbidden), "a token takes one upload")

	// The same one again is fine, as the node may not have heard the answer.
	g.Expect(w.send(g, snapshot)).To(Equal("one/20270101T000000Z.backup"))
	// Another with that name isn't.
	g.Expect(w.send(g, w.snapshot(g, "20270101T000000Z", w.id()))).To(BeEmpty(), "it's never overwritten")
	g.Expect(os.ReadFile(filepath.Join(w.store.Dir, "one", "20270101T000000Z.backup"))).To(Equal(snapshot))

	for why, body := range map[string][]byte{
		"another snapshot":                 w.snapshot(g, "20270101T010000Z", w.id()),
		"one cut short":                    snapshot[:len(snapshot)-1],
		"one that's longer":                append(slices.Clone(snapshot), 0),
		"one of another machine's":         w.snapshot(g, "20270101T010000Z", "aa"),
		"one whose ID isn't a file's name": w.snapshot(g, "../../etc/passwd", w.id()),
	} {
		code, _ := w.put(w.token(g, snapshot), body)
		g.Expect(code).To(Equal(http.StatusForbidden), why)
	}
	for why, body := range map[string][]byte{
		"one of another machine's":         w.snapshot(g, "20270101T010000Z", "aa"),
		"one whose ID isn't a file's name": w.snapshot(g, "../../etc/passwd", w.id()),
	} {
		g.Expect(w.send(g, body)).To(BeEmpty(), why)
	}

	for why, change := range map[string]func(*finishRequest){
		"without a digest": func(r *finishRequest) { r.Want, r.BackupSize = []Secret{WantBackup}, 10 },
		"without a size": func(r *finishRequest) {
			r.Want, r.BackupDigest = []Secret{WantBackup}, make([]byte, 32)
		},
		"a short digest": func(r *finishRequest) {
			r.Want, r.BackupDigest, r.BackupSize = []Secret{WantBackup}, make([]byte, 16), 10
		},
		"more than it takes": func(r *finishRequest) {
			r.Want, r.BackupDigest, r.BackupSize = []Secret{WantBackup}, make([]byte, 32), w.store.MaxSize+1
		},
		"a join token": nil,
	} {
		g.Expect(w.attest(g, change)).To(BeNil(), why)
	}

	// A machine has one token at a time, so it can't hold every slot.
	first, second := w.token(g, snapshot), w.token(g, snapshot)
	code, _ = w.put(first, snapshot)
	g.Expect(code).To(Equal(http.StatusForbidden), "a machine's earlier token")
	code, _ = w.put(second, snapshot)
	g.Expect(code).To(Equal(http.StatusOK))
	for range maxUploads + 1 {
		g.Expect(w.token(g, snapshot)).NotTo(BeEmpty())
	}

	// The token runs out.
	token = w.token(g, snapshot)
	w.clock = w.clock.Add(uploadTime + time.Second)
	code, _ = w.put(token, snapshot)
	g.Expect(code).To(Equal(http.StatusForbidden))
}

// A node that runs has closed PCR 14 long ago, and can still send its
// snapshots, but asks for nothing else so.
func TestANodeThatClosedPCR14SendsSnapshotsAndNothingElse(t *testing.T) {
	g := NewWithT(t)
	w := newBackupWorld(t, g)
	closePCR := func() {
		closed := sha256.Sum256([]byte("crucible attest closed\n"))
		again := sha256.Sum256(append(w.pcrs[firmwarePCRs], closed[:]...))
		w.pcrs[firmwarePCRs] = again[:]
	}
	closePCR()
	later := w.snapshot(g, "20270101T010000Z", w.id())
	g.Expect(w.send(g, later)).To(Equal("one/20270101T010000Z.backup"), "with PCR 14 closed")
	digest := sha256.Sum256(later)
	g.Expect(w.attest(g, func(r *finishRequest) {
		r.Want, r.BackupDigest, r.BackupSize = []Secret{WantBackup, WantJoinToken}, digest[:], int64(len(later))
	})).To(BeNil(), "a secret as well, with PCR 14 closed")
	closePCR()
	g.Expect(w.token(g, later)).To(BeEmpty(), "closed twice")
	w.boot([]byte("another site"), w.good())
	closePCR()
	g.Expect(w.token(g, later)).To(BeEmpty(), "another site's config, closed")
}

func TestOnlyControlPlaneNodesThatArentWithdrawnSendSnapshots(t *testing.T) {
	g := NewWithT(t)
	w := newBackupWorld(t, g)
	snapshot := w.snapshot(g, "20270101T000000Z", w.id())
	refused := func(why string) {
		code, _ := w.post(BeginPath, w.beginBody(g))
		g.ExpectWithOffset(1, code).To(Equal(http.StatusForbidden), why)
	}
	worker := w.file
	worker.ControlPlane = nil
	w.write(g, "one", worker)
	refused("a worker")

	w.write(g, "one", w.file)
	keys := t.TempDir()
	w.store.Withdrawn = keys
	g.Expect(w.send(g, snapshot)).NotTo(BeEmpty())
	g.Expect((&KeyStore{Keys: keys}).withdraw(Withdrawal{Cluster: "one", Machine: w.id()}, w.clock)).To(Succeed())
	refused("a withdrawn machine")

	broken := w.file
	broken.ControlPlane = []string{hex.EncodeToString(make([]byte, 32))}
	_, err := broken.Policy()
	g.Expect(err).To(MatchError(ContainSubstring("isn't one of machines")))
}

func TestABackupServerKeepsTheFirstOfEachHourAndDay(t *testing.T) {
	g := NewWithT(t)
	w := newBackupWorld(t, g)
	w.store.Keep, w.store.KeepHours, w.store.KeepDays = 2, 3, 2
	dir := filepath.Join(w.store.Dir, "one")
	g.Expect(os.MkdirAll(dir, 0o700)).To(Succeed())
	w.clock = time.Date(2027, 1, 10, 12, 30, 0, 0, time.UTC)
	add := func(name string, at time.Time) {
		path := filepath.Join(dir, name+".backup")
		g.Expect(os.WriteFile(path, []byte(name), 0o600)).To(Succeed())
		g.Expect(os.Chtimes(path, at, at)).To(Succeed())
	}
	today := func(h, m int) time.Time { return time.Date(2027, 1, 10, h, m, 0, 0, time.UTC) }
	for name, at := range map[string]time.Time{
		"a": today(12, 25), "b": today(12, 20), "c": today(12, 5), // the two latest, and the first of 12:00
		"d": today(11, 50), "e": today(11, 10), // e is the first of 11:00
		"f": today(10, 40), // the first of 10:00, the last of the three hours
		"g": today(9, 30),  // in no hour that's kept
		"h": today(0, 10),  // the first of today
		"i": time.Date(2027, 1, 9, 8, 0, 0, 0, time.UTC), "j": time.Date(2027, 1, 9, 20, 0, 0, 0, time.UTC),
		"k": time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC), // more than two days back
	} {
		add(name, at)
	}
	g.Expect(os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600)).To(Succeed())
	left := func() []string {
		g.Expect(w.store.prune(dir)).To(Succeed())
		left, err := filepath.Glob(filepath.Join(dir, "*"))
		g.Expect(err).NotTo(HaveOccurred())
		for i := range left {
			left[i] = filepath.Base(left[i])
		}
		return left
	}
	g.Expect(left()).To(ConsistOf("a.backup", "b.backup", "c.backup", "e.backup", "f.backup", "h.backup",
		"i.backup", "notes.txt"))

	// A cluster that's been taken over sends many: they push out the latest,
	// but not what came first in an hour or a day.
	for i := range 10 {
		add(fmt.Sprintf("junk%d", i), today(12, 26).Add(time.Duration(i)*time.Second))
	}
	g.Expect(left()).To(ConsistOf("junk8.backup", "junk9.backup", "c.backup", "e.backup", "f.backup", "h.backup",
		"i.backup", "notes.txt"))
}

func ecdhKey() (hpke.PublicKey, error) {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		return nil, err
	}
	return k.PublicKey(), nil
}
