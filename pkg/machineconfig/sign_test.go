package machineconfig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
)

// The node's tests read this file too, so it shows that both halves agree.
const signed = "../../node/crates/trust/testdata/signed.json"

var update = flag.Bool("update", false, "sign "+signed+" again")

var machine = strings.Repeat("0", 62) + "aa"

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSign(t *testing.T) {
	got, err := Sign(newKey(t), machine, 7, map[string]string{"hostname": "from-go"})
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(signed, append(got, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(signed)
	if err != nil {
		t.Fatal(err)
	}
	var envelopes [2]Envelope
	for i, raw := range [][]byte{got, want} {
		if err := json.Unmarshal(raw, &envelopes[i]); err != nil {
			t.Fatal(err)
		}
		e := envelopes[i]
		public, err := x509.ParsePKIXPublicKey(e.Signatures[0].KeyID)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(signedBytes(e.Payload))
		if !ecdsa.VerifyASN1(public.(*ecdsa.PublicKey), digest[:], e.Signatures[0].Sig) {
			t.Errorf("envelope %d: the signature is wrong", i)
		}
	}
	if string(envelopes[0].Payload) != string(envelopes[1].Payload) || envelopes[0].PayloadType != envelopes[1].PayloadType {
		t.Errorf("the payload changed: run go test ./pkg/machineconfig -update, and check that nodes still take it")
	}
}

func TestSignRefuses(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Sign(p384, machine, 1, nil); err == nil {
		t.Error("it signed with a P-384 key, which no node accepts")
	}
	for _, id := range []string{"", "aa", strings.ToUpper(machine), machine + "00"} {
		if _, err := Sign(newKey(t), id, 1, nil); err == nil {
			t.Errorf("it signed for machine %q", id)
		}
	}
}

func TestVerify(t *testing.T) {
	site := newKey(t)
	envelope, err := Sign(site, machine, 3, map[string]string{"hostname": "n1"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(&site.PublicKey, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if got.Machine != machine || got.Serial != 3 || string(got.Config) != `{"hostname":"n1"}` {
		t.Errorf("got %+v", got)
	}

	if _, err := Verify(&newKey(t).PublicKey, envelope); err == nil {
		t.Error("took a config that another key signed")
	}
	var e Envelope
	if err := json.Unmarshal(envelope, &e); err != nil {
		t.Fatal(err)
	}
	e.Payload = []byte(strings.Replace(string(e.Payload), "n1", "n2", 1))
	changed, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(&site.PublicKey, changed); err == nil {
		t.Error("took a config that was changed after it was signed")
	}
}
