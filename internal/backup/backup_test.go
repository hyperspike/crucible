package backup

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"
)

const (
	testCluster = "hub"
	testNode    = "cp1"
)

// testKey is one of those node/crates/recovery's tests use.
func testKey(t *testing.T, b byte) hpke.PrivateKey {
	t.Helper()
	k, err := kem.NewPrivateKey(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// testdata/backup is what node/crates/recovery's test writes_what_go_opens
// wrote, if $CRUCIBLE_WRITE_BACKUP names a file: three chunks.
func TestOpensWhatANodeSealed(t *testing.T) {
	sealed, err := os.ReadFile("testdata/backup")
	if err != nil {
		t.Fatal(err)
	}
	h, sealedTo, err := ReadHeader(bytes.NewReader(sealed))
	if err != nil {
		t.Fatal(err)
	}
	if h.Cluster != testCluster {
		t.Errorf("cluster %q", h.Cluster)
	}
	key := testKey(t, 7)
	if want := sha256.Sum256(key.PublicKey().Bytes()); sealedTo != want {
		t.Error("it doesn't say which key it's sealed to")
	}
	_, plain, err := Open(bytes.NewReader(sealed), key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(plain)
	if err != nil || string(got) != "etcd's snapshot" {
		t.Fatalf("%q, %v", got, err)
	}
	if _, _, err := Open(bytes.NewReader(sealed), testKey(t, 8)); err == nil {
		t.Error("another key opened it")
	}
	// Without its last chunk: 15 bytes in chunks of 8, so the last has 7.
	if _, plain, err := Open(bytes.NewReader(sealed[:len(sealed)-(4+7+tagSize)]), key); err != nil {
		t.Fatal(err)
	} else if _, err := io.ReadAll(plain); err == nil {
		t.Error("a backup that's cut short opened")
	}
	changed := bytes.Clone(sealed)
	changed[len(magic)+6] = 'C'
	if _, plain, err := Open(bytes.NewReader(changed), key); err == nil {
		if _, err := io.ReadAll(plain); err == nil {
			t.Error("a changed header opened")
		}
	}
}

func TestResealsWithoutChangingIt(t *testing.T) {
	recovery, seed := testKey(t, 7), testKey(t, 9)
	h := &Header{Cluster: testCluster, Node: testNode, ID: "20270101T000000Z", Time: time.Unix(1798761600, 0).UTC(),
		Revision: 42, CAHash: "sha256:00"}
	keys, _ := json.Marshal(map[string]string{"ca.crt": "-----BEGIN CERTIFICATE-----"})
	content := binary.BigEndian.AppendUint32(nil, uint32(len(keys)))
	content = append(content, keys...)
	content = append(content, bytes.Repeat([]byte("etcd"), Chunk/2+3)...)
	for _, size := range []int{0, len(content)} {
		var sealed bytes.Buffer
		w, err := Seal(&sealed, recovery.PublicKey(), h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content[:size]); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		var resealed bytes.Buffer
		if _, err := Reseal(&resealed, &sealed, recovery, seed.PublicKey()); err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(resealed.Bytes(), []byte("etcdetcd")) {
			t.Fatal("it's in the clear")
		}
		got, plain, err := Open(bytes.NewReader(resealed.Bytes()), seed)
		if err != nil {
			t.Fatal(err)
		}
		if *got != *h {
			t.Errorf("header %+v, want %+v", got, h)
		}
		if size == 0 {
			if b, err := io.ReadAll(plain); err != nil || len(b) != 0 {
				t.Errorf("%d bytes, %v", len(b), err)
			}
			continue
		}
		k, err := ReadKeys(plain)
		if err != nil || k["ca.crt"] == "" {
			t.Fatalf("%v, %v", k, err)
		}
		rest, err := io.ReadAll(plain)
		if err != nil || !bytes.Equal(rest, content[4+len(keys):]) {
			t.Fatalf("%d bytes, %v", len(rest), err)
		}
	}
}

func TestRefusesWhatIsNoBackup(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("crucible-backup 1\n"), []byte("crucible-recovery 1\n\x00\x00\x00\x00"),
		append([]byte(magic), 0xff, 0xff, 0xff, 0xff)} {
		if _, _, err := ReadHeader(bytes.NewReader(b)); err == nil {
			t.Errorf("%q", b)
		}
	}
}
