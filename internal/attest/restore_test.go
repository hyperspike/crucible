package attest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"hyperspike.io/crucible/internal/backup"
	"hyperspike.io/crucible/pkg/machineconfig"
)

// testNode is the node that took a snapshot.
const testNode = "cp1"

const restoreCA = "sha256:" + "ab0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcd"

// restoreWorld is a seed with a snapshot to restore, and the world's
// machine, whose config says to restore it.
type restoreWorld struct {
	*world
	restore *Restore
	site    *ecdsa.PrivateKey
	plain   []byte
}

func newRestoreWorld(t *testing.T, g Gomega) *restoreWorld {
	w := &restoreWorld{world: newWorld(t, g)}
	seed, err := hpke.MLKEM768X25519().GenerateKey()
	g.Expect(err).NotTo(HaveOccurred())
	// The cluster's keys and then etcd's data, as a node seals them, with
	// more than one chunk of each.
	keys := []byte(`{"ca.crt":"..."}`)
	w.plain = binary.BigEndian.AppendUint32(nil, uint32(len(keys)))
	w.plain = append(w.plain, keys...)
	w.plain = append(w.plain, bytes.Repeat([]byte("etcd's data "), RestoreChunk/4)...)
	var sealed bytes.Buffer
	s, err := backup.Seal(&sealed, seed.PublicKey(),
		&backup.Header{Cluster: "hub", Node: testNode, ID: "20270101T000000Z", CAHash: restoreCA, Time: w.clock})
	g.Expect(err).NotTo(HaveOccurred())
	_, err = s.Write(w.plain)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(s.Close()).To(Succeed())
	snapshot := filepath.Join(t.TempDir(), "restore.backup")
	g.Expect(os.WriteFile(snapshot, sealed.Bytes(), 0o600)).To(Succeed())

	w.site, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	w.restore = &Restore{
		Snapshot: snapshot, Key: seed, Machines: t.TempDir(), Site: &w.site.PublicKey,
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return w.clock },
	}
	h, err := w.restore.Check()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(h.CAHash).To(Equal(restoreCA))
	w.config(g, w.id(), "Restore", restoreCA)
	w.server.Restoring(w.restore)
	return w
}

func (w *restoreWorld) config(g Gomega, machine, action, ca string) {
	config := map[string]any{"hostname": testNode, "kubeadm": map[string]any{"action": action, "caCertHash": ca}}
	signed, err := machineconfig.Sign(w.site, machine, 1, config)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.WriteFile(filepath.Join(w.restore.Machines, w.id()+".json"), signed, 0o600)).To(Succeed())
}

// grant attests for the snapshot as a node does, and returns what it gets,
// or nil.
func (w *restoreWorld) grant(g Gomega) *RestoreGrant {
	s := w.attest(g, func(r *finishRequest) { r.Want = []Secret{WantJoinToken, WantRestore} })
	if s == nil {
		return nil
	}
	g.Expect(s.JoinToken).NotTo(BeEmpty())
	return s.Restore
}

func (w *restoreWorld) get(token string) (int, []byte) {
	mux := http.NewServeMux()
	w.server.Register(mux)
	r := httptest.NewRecorder()
	mux.ServeHTTP(r, httptest.NewRequest(http.MethodGet, RestorePath+token, nil))
	return r.Code, r.Body.Bytes()
}

func TestTheMachineThatRestoresGetsTheSnapshot(t *testing.T) {
	g := NewWithT(t)
	w := newRestoreWorld(t, g)
	grant := w.grant(g)
	g.Expect(grant).NotTo(BeNil())
	g.Expect(grant.Key).To(HaveLen(32))
	code, stream := w.get(grant.Token)
	g.Expect(code).To(Equal(http.StatusOK))
	var plain bytes.Buffer
	g.Expect(DecryptRestore(&plain, bytes.NewReader(stream), grant.Key)).To(Succeed())
	g.Expect(plain.Bytes()).To(Equal(w.plain))
	g.Expect(bytes.Contains(stream, []byte("etcd's data"))).To(BeFalse(), "it's encrypted")
	code, _ = w.get(grant.Token)
	g.Expect(code).To(Equal(http.StatusForbidden), "a token takes one download")

	// It can try again with another attestation, until its time runs out.
	grant = w.grant(g)
	w.clock = w.clock.Add(restoreTime + time.Second)
	code, _ = w.get(grant.Token)
	g.Expect(code).To(Equal(http.StatusForbidden))
}

func TestOnlyAMachineThatRestoresThatClusterGetsTheSnapshot(t *testing.T) {
	g := NewWithT(t)
	w := newRestoreWorld(t, g)
	w.config(g, w.id(), "Join", restoreCA)
	g.Expect(w.grant(g)).To(BeNil(), "it joins")
	w.config(g, w.id(), "Restore", "sha256:"+string(bytes.Repeat([]byte("0"), 64)))
	g.Expect(w.grant(g)).To(BeNil(), "another cluster's CA")
	// Another machine's ID: the same but for its first character, which is
	// never what it was.
	other := "0"
	if w.id()[0] == '0' {
		other = "1"
	}
	w.config(g, other+w.id()[1:], "Restore", restoreCA)
	g.Expect(w.grant(g)).To(BeNil(), "another machine's config")
	g.Expect(os.WriteFile(filepath.Join(w.restore.Machines, w.id()+".json"), []byte("{}"), 0o600)).To(Succeed())
	g.Expect(w.grant(g)).To(BeNil(), "a config the site didn't sign")

	// A server without a snapshot has none to give.
	w.server.restore = nil
	g.Expect(w.grant(g)).To(BeNil())
	code, _ := w.get("x")
	g.Expect(code).To(Equal(http.StatusNotFound))
}

func TestARestoreStreamCantBeChanged(t *testing.T) {
	g := NewWithT(t)
	key := bytes.Repeat([]byte{7}, 32)
	for _, size := range []int{0, 1, RestoreChunk, RestoreChunk + 1, 2*RestoreChunk + 5} {
		plain := bytes.Repeat([]byte{3}, size)
		var stream bytes.Buffer
		g.Expect(EncryptRestore(&stream, bytes.NewReader(plain), key)).To(Succeed())
		var out bytes.Buffer
		g.Expect(DecryptRestore(&out, bytes.NewReader(stream.Bytes()), key)).To(Succeed())
		g.Expect(out.Len()).To(Equal(size))
		if size > RestoreChunk {
			cut := stream.Bytes()[:4+RestoreChunk+16]
			g.Expect(DecryptRestore(io.Discard, bytes.NewReader(cut), key)).NotTo(Succeed(), "without its last chunk")
		}
		g.Expect(DecryptRestore(io.Discard, bytes.NewReader(stream.Bytes()), bytes.Repeat([]byte{8}, 32))).
			NotTo(Succeed())
	}
}

// node/crates/attest has the same numbers in its test.
func TestARestoreStreamIsAsTheNodeReadsIt(t *testing.T) {
	g := NewWithT(t)
	var stream bytes.Buffer
	g.Expect(EncryptRestore(&stream, bytes.NewReader([]byte("etcd")), bytes.Repeat([]byte{7}, 32))).To(Succeed())
	g.Expect(stream.Len()).To(Equal(4 + 4 + 16))
	g.Expect(stream.Bytes()[:4]).To(Equal([]byte{0, 0, 0, 20}))
	g.Expect(hex.EncodeToString(stream.Bytes()[4:])).To(Equal("04acc7d69fe30c81ee9a9c25bf185002cb48c9d2"))
}
