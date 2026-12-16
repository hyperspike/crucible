package recovery

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// testKey is the one node/crates/recovery's tests use.
func testKey(t *testing.T, b byte) *Key {
	t.Helper()
	k, err := kem.NewPrivateKey(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return &Key{k}
}

// partition has the record that node/crates/recovery wrote: its test
// only_the_recovery_key_opens_it does, if $CRUCIBLE_WRITE_RECORD names a file.
func partition(t *testing.T) []byte {
	t.Helper()
	record, err := os.ReadFile("testdata/record")
	if err != nil {
		t.Fatal(err)
	}
	return append(make([]byte, recordOffset), record...)
}

func TestOpensWhatANodeSealed(t *testing.T) {
	record, err := ReadRecord(bytes.NewReader(partition(t)))
	if err != nil {
		t.Fatal(err)
	}
	if want := strings.Repeat("ab", 32); record.Machine != want {
		t.Errorf("machine %s, want %s", record.Machine, want)
	}
	key, err := record.Open(testKey(t, 7))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(key, bytes.Repeat([]byte{0x5a}, KeySize)) {
		t.Errorf("the wrong key: %x", key)
	}
	if _, err := record.Open(testKey(t, 8)); err == nil || !strings.Contains(err.Error(), "another recovery key") {
		t.Errorf("another key: %v", err)
	}
}

func TestRefusesDamage(t *testing.T) {
	// In the machine's ID, the encapsulated key and the sealed one.
	for _, at := range []int{len(magic), headSize, headSize + sealedSize - 1} {
		p := partition(t)
		p[recordOffset+at] ^= 1
		record, err := ReadRecord(bytes.NewReader(p))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := record.Open(testKey(t, 7)); err == nil {
			t.Errorf("opened with byte %d changed", at)
		}
	}
	if _, err := ReadRecord(bytes.NewReader(make([]byte, 1<<20))); err == nil {
		t.Error("found a record in zeros")
	}
	if _, err := ReadRecord(bytes.NewReader(nil)); err == nil {
		t.Error("found a record in nothing")
	}
}

func TestKeyRoundTrip(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	private, err := k.Private()
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseKey(private + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if k.Public() != again.Public() {
		t.Error("the key changed")
	}
	// node/crates/config checks this length.
	if n := len(strings.TrimPrefix(k.Public(), publicKeyPrefix)); n != 1622 {
		t.Errorf("a public key of %d characters", n)
	}
	if _, err := ParseKey(k.Public()); err == nil {
		t.Error("took a public key for a private one")
	}
}
