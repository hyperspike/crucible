package attest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

// The cluster that newKeyWorld makes.
const one = "one"

func newKey(g Gomega) (*ecdsa.PrivateKey, []byte) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	g.Expect(err).NotTo(HaveOccurred())
	return key, der
}

func TestARetiredMachineIsWithdrawn(t *testing.T) {
	g := NewWithT(t)
	w := newKeyWorld(t, g)
	id := BootKeyID(bootKey(1))
	g.Expect(w.give(g, bootKey(1))).NotTo(BeNil())

	withdrawKey, withdrawPublic := newKey(g)
	w.file.WithdrawKey = withdrawPublic
	w.write(g, one, w.file)
	serverKey, serverPublic := newKey(g)
	now := time.Unix(1_800_000_000, 0)
	mux := http.NewServeMux()
	(&Withdrawals{Store: w.store, Key: serverKey, Now: func() time.Time { return now }}).Register(mux)
	server := httptest.NewServer(mux)
	defer server.Close()
	public := base64.StdEncoding.EncodeToString(serverPublic)

	send := func(key *ecdsa.PrivateKey, what Withdrawal) error {
		req, err := SignWithdrawal(key, what)
		g.Expect(err).NotTo(HaveOccurred())
		return Withdraw(context.Background(), server.Client(), server.URL, public, req)
	}
	ours := Withdrawal{Cluster: one, Machine: w.id(), Time: now.Unix()}

	// Refused, and nothing changes.
	other, _ := newKey(g)
	for why, what := range map[string]Withdrawal{
		"too old":         {Cluster: one, Machine: w.id(), Time: now.Add(-6 * time.Minute).Unix()},
		"from the future": {Cluster: one, Machine: w.id(), Time: now.Add(6 * time.Minute).Unix()},
		"no such cluster": {Cluster: "two", Machine: w.id(), Time: now.Unix()},
		"a path":          {Cluster: "../one", Machine: w.id(), Time: now.Unix()},
		"a malformed ID":  {Cluster: one, Machine: "../" + w.id()[3:], Time: now.Unix()},
	} {
		g.Expect(send(withdrawKey, what)).NotTo(Succeed(), why)
	}
	g.Expect(send(other, ours)).NotTo(Succeed(), "another key")
	noKey := w.file
	noKey.WithdrawKey = nil
	w.write(g, "two", noKey)
	g.Expect(send(withdrawKey, Withdrawal{Cluster: "two", Machine: w.id(), Time: now.Unix()})).NotTo(Succeed(),
		"a cluster without a withdraw key")
	g.Expect(os.Remove(filepath.Join(w.store.Clusters, "two.json"))).To(Succeed())
	g.Expect(w.want(g, id)).To(Equal(bootKey(1)))

	// Another cluster can't withdraw this one's machine, but isn't told so.
	elsewhere := w.file
	elsewhere.Machines = []string{"00" + w.id()[2:]}
	w.write(g, "three", elsewhere)
	g.Expect(send(withdrawKey, Withdrawal{Cluster: "three", Machine: w.id(), Time: now.Unix()})).To(Succeed())
	g.Expect(w.want(g, id)).To(Equal(bootKey(1)))
	g.Expect(os.Remove(filepath.Join(w.store.Clusters, "three.json"))).To(Succeed())

	// An answer has to come from the server the operator knows.
	req, err := SignWithdrawal(withdrawKey, ours)
	g.Expect(err).NotTo(HaveOccurred())
	_, wrong := newKey(g)
	g.Expect(Withdraw(context.Background(), server.Client(), server.URL,
		base64.StdEncoding.EncodeToString(wrong), req)).NotTo(Succeed())
	// That one was written all the same.
	g.Expect(w.store.Withdrawn(w.id())).To(BeTrue())

	for range 2 { // and saying it again is fine
		g.Expect(send(withdrawKey, ours)).To(Succeed())
	}
	// It's refused from the first request, so it can neither get nor give one.
	code, _ := w.post(BeginPath, w.beginBody(g))
	g.Expect(code).To(Equal(http.StatusForbidden), "withdrawn")
	_, err = os.Stat(filepath.Join(w.store.Keys, w.id()+"."+id+".json"))
	g.Expect(err).NotTo(HaveOccurred(), "the key is kept")
	var record withdrawnFile
	raw, err := os.ReadFile(filepath.Join(w.store.Keys, w.id()+".withdrawn"))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(json.Unmarshal(raw, &record)).To(Succeed())
	g.Expect(record).To(Equal(withdrawnFile{Cluster: one, Time: now.UTC()}))

	// Only a person on the server undoes it.
	g.Expect(w.store.Restore(w.id())).To(Succeed())
	g.Expect(w.store.Restore(w.id())).NotTo(Succeed(), "it isn't withdrawn")
	g.Expect(w.store.Restore("../etc")).NotTo(Succeed())
	g.Expect(w.want(g, id)).To(Equal(bootKey(1)))
}

func TestAWithdrawKeyIsChecked(t *testing.T) {
	g := NewWithT(t)
	w := newKeyWorld(t, g)
	w.file.WithdrawKey = []byte("not a key")
	_, err := w.file.Policy()
	g.Expect(err).To(MatchError(ContainSubstring("withdrawKey")))
}
