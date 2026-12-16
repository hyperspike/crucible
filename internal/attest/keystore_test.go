package attest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	. "github.com/onsi/gomega"
)

// keyWorld is a key server, with the world's machine in its only cluster.
type keyWorld struct {
	*world
	store *KeyStore
	file  ClusterFile
}

func newKeyWorld(t *testing.T, g Gomega) *keyWorld {
	w := &keyWorld{world: newWorld(t, g)}
	w.store = &KeyStore{Clusters: t.TempDir(), Keys: t.TempDir(), Log: slog.New(slog.DiscardHandler)}
	g.Expect(os.Chmod(w.store.Keys, 0o700)).To(Succeed())
	g.Expect(w.store.Check()).To(Succeed())
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	w.site, err = x509.MarshalPKIXPublicKey(key.Public())
	g.Expect(err).NotTo(HaveOccurred())
	w.boot(w.site, w.good())
	w.file = ClusterFile{
		SiteKey: w.site, KernelCertificate: w.ours.Raw, Kernels: []string{hex.EncodeToString(kernel[:])},
		Machines: []string{w.id()},
	}
	w.write(g, "one", w.file)
	w.server, err = New(w.store, key, w.store, nil, w.store.Log)
	g.Expect(err).NotTo(HaveOccurred())
	return w
}

func (w *keyWorld) write(g Gomega, cluster string, file ClusterFile) {
	g.Expect(os.WriteFile(filepath.Join(w.store.Clusters, cluster+".json"), must(g, file), 0o600)).To(Succeed())
}

// give offers a key as a node does, with no other wish.
func (w *keyWorld) give(g Gomega, key []byte) *Secrets {
	return w.attest(g, func(r *finishRequest) {
		r.Want, r.GiveBootKey = nil, w.seal(g, r.Session, key)
	})
}

func (w *keyWorld) seal(g Gomega, session string, key []byte) []byte {
	secret := w.secret(g, session)
	open := w.server.sessions[session]
	k, err := hkdf.Key(sha256.New, secret, transcript(open.begin, open.answer), "crucible attest v1 boot key", 32)
	g.Expect(err).NotTo(HaveOccurred())
	block, err := aes.NewCipher(k)
	g.Expect(err).NotTo(HaveOccurred())
	gcm, err := cipher.NewGCM(block)
	g.Expect(err).NotTo(HaveOccurred())
	return gcm.Seal(nil, make([]byte, 12), key, nil)
}

func (w *keyWorld) want(g Gomega, id string) []byte {
	s := w.attest(g, func(r *finishRequest) { r.Want, r.BootKeyID = []Secret{WantBootKey}, id })
	if s == nil {
		return nil
	}
	return s.BootKey
}

func bootKey(n byte) []byte { return bytes.Repeat([]byte{n}, bootKeySize) }

func TestANodeGetsItsBootKeyBack(t *testing.T) {
	g := NewWithT(t)
	w := newKeyWorld(t, g)
	id := BootKeyID(bootKey(1))
	g.Expect(w.want(g, id)).To(BeNil(), "it never gave one")
	for range maxBootKeys + 1 { // the same one again doesn't count
		g.Expect(w.give(g, bootKey(1))).To(Equal(&Secrets{}))
	}
	g.Expect(w.want(g, id)).To(Equal(bootKey(1)))

	// The old one is still there after a new one, up to a limit.
	for n := range byte(maxBootKeys - 1) {
		g.Expect(w.give(g, bootKey(n+2))).NotTo(BeNil())
	}
	g.Expect(w.give(g, bootKey(9))).To(BeNil(), "one too many")
	g.Expect(w.give(g, bootKey(1))).NotTo(BeNil(), "one it has")
	g.Expect(w.want(g, id)).To(Equal(bootKey(1)))

	files, err := os.ReadDir(w.store.Keys)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(files).To(HaveLen(maxBootKeys))
	info, err := files[0].Info()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(info.Mode().Perm()).To(Equal(os.FileMode(0o600)))

	// Giving and asking at once, and nothing that isn't a boot key.
	s := w.attest(g, func(r *finishRequest) {
		r.Want, r.BootKeyID, r.GiveBootKey = []Secret{WantBootKey}, id, w.seal(g, r.Session, bootKey(1))
	})
	g.Expect(s.BootKey).To(Equal(bootKey(1)))
	for why, change := range map[string]func(*finishRequest){
		"a token":               func(*finishRequest) {},
		"an ID without wanting": func(r *finishRequest) { r.Want, r.BootKeyID = nil, id },
		"wanting without an ID": func(r *finishRequest) { r.Want = []Secret{WantBootKey} },
		"a path for an ID":      func(r *finishRequest) { r.Want, r.BootKeyID = []Secret{WantBootKey}, "../../../../etc" },
		"a short key":           func(r *finishRequest) { r.Want, r.GiveBootKey = nil, w.seal(g, r.Session, []byte("short")) },
		"a key in the clear":    func(r *finishRequest) { r.Want, r.GiveBootKey = nil, bootKey(1) },
	} {
		g.Expect(w.attest(g, change)).To(BeNil(), why)
	}

	g.Expect(os.WriteFile(filepath.Join(w.store.Keys, w.id()+"."+id+".json"), []byte("{"), 0o600)).To(Succeed())
	g.Expect(w.want(g, id)).To(BeNil(), "a damaged file")
	g.Expect(w.give(g, bootKey(1))).To(BeNil(), "and it isn't overwritten")
}

func TestOnlyAClustersOwnNodesGetBootKeys(t *testing.T) {
	g := NewWithT(t)
	w := newKeyWorld(t, g)
	id := BootKeyID(bootKey(1))
	g.Expect(w.give(g, bootKey(1))).NotTo(BeNil())

	refused := func(why string) {
		code, _ := w.post(BeginPath, w.beginBody(g))
		g.ExpectWithOffset(1, code).To(Equal(http.StatusForbidden), why)
	}
	// Another cluster's broken file is no reason not to start.
	g.Expect(os.WriteFile(filepath.Join(w.store.Clusters, "broken.json"), []byte("{"), 0o600)).To(Succeed())
	g.Expect(w.want(g, id)).To(Equal(bootKey(1)))
	w.write(g, "two", w.file)
	refused("two clusters have it")
	g.Expect(os.Remove(filepath.Join(w.store.Clusters, "two.json"))).To(Succeed())

	changed := w.file
	changed.Kernels = []string{hex.EncodeToString(make([]byte, 32))}
	w.write(g, "one", changed)
	g.Expect(w.want(g, id)).To(BeNil(), "a kernel of another release")
	changed = w.file
	changed.Machines = nil
	w.write(g, "one", changed)
	refused("it's no longer accepted")
	w.write(g, "one", w.file)

	// It's dropped while it attests.
	g.Expect(w.attest(g, func(r *finishRequest) {
		r.Want, r.BootKeyID = []Secret{WantBootKey}, id
		w.write(g, "one", changed)
	})).To(BeNil())
	w.write(g, "one", w.file)
	w.boot([]byte("another site"), w.good())
	g.Expect(w.want(g, id)).To(BeNil(), "another site's config")

	g.Expect(os.Chmod(w.store.Keys, 0o755)).To(Succeed())
	g.Expect(w.store.Check()).NotTo(Succeed())
}

func TestAnOldAnswerCantBeReplayed(t *testing.T) {
	g := NewWithT(t)
	w := newWorld(t, g)
	var begin map[string]any
	g.Expect(json.Unmarshal(w.beginBody(g), &begin)).To(Succeed())
	for _, nonce := range []any{nil, "", []byte("short"), make([]byte, 33)} {
		begin["nonce"] = nonce
		code, _ := w.post(BeginPath, must(g, begin))
		g.Expect(code).To(Equal(http.StatusForbidden))
	}
	// The boot server of a cluster has no boot keys to give or keep.
	g.Expect(w.attest(g, func(r *finishRequest) { r.GiveBootKey = []byte("x") })).To(BeNil())
}

// crates/attest has the same numbers in its test.
func TestBootKeysAreSealedAsTheNodeDoes(t *testing.T) {
	g := NewWithT(t)
	s := &session{secret: bytes.Repeat([]byte{7}, 32)}
	gcm, err := s.cipher(transcript([]byte("begin"), []byte("answer")), bootKeyInfo)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(BootKeyID(bootKey(1))).To(Equal("4f5bc876998438b1"))
	g.Expect(BootKeyID(bootKey(7))).To(Equal("4bc4628c3e4bd2fa"))
	g.Expect(hex.EncodeToString(gcm.Seal(nil, make([]byte, 12), bootKey(1), nil))).To(Equal("100c0297a90a253e8707b457d1bad11d69487f9e2d004dd7e6bb077c2adb3b9440e363a86dd9488392d87f2a1dbf1941"))
}
