package site

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"

	"hyperspike.io/crucible/pkg/machineconfig"
)

const (
	mac1   = "52:54:00:00:00:01"
	addr11 = "10.0.0.11/24"
	addr12 = "10.0.0.12/24"
	addr13 = "10.0.0.13/24"
)

func newKey(g Gomega) *ecdsa.PrivateKey {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	g.Expect(err).NotTo(HaveOccurred())
	return key
}

func machineID(n int) string { return fmt.Sprintf("%064x", n) }

type iface struct {
	MAC       string   `json:"mac"`
	Addresses []string `json:"addresses"`
	Gateway   string   `json:"gateway,omitempty"`
}

// WriteConfig signs a machine config the way the seed does, and writes it
// where netboot serves it.
func writeConfig(g Gomega, dir string, key *ecdsa.PrivateKey, file, machine, hostname string, ifaces ...iface) {
	config := map[string]any{"hostname": hostname, "network": map[string]any{"interfaces": ifaces}}
	envelope, err := machineconfig.Sign(key, machine, 1, config)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(os.WriteFile(filepath.Join(dir, file+".json"), envelope, 0o600)).To(Succeed())
}

func TestLeases(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	key := newKey(g)
	writeConfig(g, dir, key, machineID(1), machineID(1), "cp1",
		iface{MAC: mac1, Addresses: []string{"fd00::11/64", addr11}, Gateway: "10.0.0.1"},
		// The storage network's NIC gets a lease of its own.
		iface{MAC: "52:54:00:00:01:01", Addresses: []string{"10.1.0.11/24"}},
		// Only IPv6: nothing to lease.
		iface{MAC: "52:54:00:00:02:01", Addresses: []string{"fd01::11/64"}},
	)
	writeConfig(g, dir, key, machineID(2), machineID(2), "cp2",
		iface{MAC: "52:54:00:00:00:02", Addresses: []string{addr12}})
	// Not a machine's config.
	g.Expect(os.WriteFile(filepath.Join(dir, "notes.json"), []byte("{}"), 0o600)).To(Succeed())

	leases, err := Leases(dir, &key.PublicKey)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(leases).To(HaveLen(3))
	g.Expect(leases[0].Hostname).To(Equal("cp1"))
	g.Expect(leases[0].MAC.String()).To(Equal(mac1))
	g.Expect(leases[0].Address).To(Equal(netip.MustParsePrefix(addr11)))
	g.Expect(leases[0].Gateway).To(Equal(netip.MustParseAddr("10.0.0.1")))
	g.Expect(leases[1].Hostname).To(Equal("cp2"))
	g.Expect(leases[2].Address.String()).To(Equal("10.1.0.11/24"))
	g.Expect(leases[2].Gateway.IsValid()).To(BeFalse())
	g.Expect(leases[0].Primary).To(BeTrue())
	g.Expect(leases[1].Primary).To(BeTrue())
	g.Expect(leases[2].Primary).To(BeFalse())
}

func TestLeasesLeavesOutWhatItCantTrust(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	key := newKey(g)
	good := iface{MAC: mac1, Addresses: []string{addr11}}
	writeConfig(g, dir, key, machineID(1), machineID(1), "cp1", good)
	writeConfig(g, dir, newKey(g), machineID(2), machineID(2), "forged",
		iface{MAC: "52:54:00:00:00:02", Addresses: []string{addr12}})
	// Signed, but for machine 4, so it could take another machine's place.
	writeConfig(g, dir, key, machineID(3), machineID(4), "moved",
		iface{MAC: "52:54:00:00:00:03", Addresses: []string{addr13}})
	writeConfig(g, dir, key, machineID(5), machineID(5), "bad\nname",
		iface{MAC: "52:54:00:00:00:05", Addresses: []string{"10.0.0.15/24"}})

	leases, err := Leases(dir, &key.PublicKey)
	g.Expect(leases).To(HaveLen(1))
	g.Expect(leases[0].Hostname).To(Equal("cp1"))
	g.Expect(err).To(HaveOccurred())
	for _, m := range []string{machineID(2), machineID(3), machineID(5)} {
		g.Expect(err.Error()).To(ContainSubstring(m))
	}
}

func TestLeasesLeavesOutConflicts(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	key := newKey(g)
	writeConfig(g, dir, key, machineID(1), machineID(1), "a",
		iface{MAC: mac1, Addresses: []string{addr11}})
	writeConfig(g, dir, key, machineID(2), machineID(2), "b",
		iface{MAC: mac1, Addresses: []string{addr12}})
	writeConfig(g, dir, key, machineID(3), machineID(3), "c",
		iface{MAC: "52:54:00:00:00:03", Addresses: []string{addr13}})
	writeConfig(g, dir, key, machineID(4), machineID(4), "d",
		iface{MAC: "52:54:00:00:00:04", Addresses: []string{addr13}})
	writeConfig(g, dir, key, machineID(5), machineID(5), "e",
		iface{MAC: "52:54:00:00:00:05", Addresses: []string{"10.0.0.15/24"}})
	writeConfig(g, dir, key, machineID(6), machineID(6), "e",
		iface{MAC: "52:54:00:00:00:06", Addresses: []string{"10.0.0.16/24"}})
	writeConfig(g, dir, key, machineID(7), machineID(7), "g",
		iface{MAC: "52:54:00:00:00:07", Addresses: []string{"10.0.0.17/24"}})

	leases, err := Leases(dir, &key.PublicKey)
	g.Expect(leases).To(HaveLen(1))
	g.Expect(leases[0].Hostname).To(Equal("g"))
	g.Expect(err).To(HaveOccurred())
	for _, s := range []string{"MAC 52:54:00:00:00:01", "address 10.0.0.13", "hostname e"} {
		g.Expect(strings.Count(err.Error(), s)).To(Equal(1), s)
	}
}

func TestCache(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	key := newKey(g)
	cache := &Cache{Dir: dir, SiteKey: &key.PublicKey, MaxAge: time.Hour}
	leases, err := cache.Leases()
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(leases).To(BeEmpty())

	// A new file changes the directory, so it counts at once.
	writeConfig(g, dir, key, machineID(1), machineID(1), "a", iface{MAC: mac1, Addresses: []string{addr11}})
	g.Expect(os.Chtimes(dir, time.Now().Add(time.Minute), time.Now().Add(time.Minute))).To(Succeed())
	g.Expect(cache.Leases()).To(HaveLen(1))

	// One written in place counts after MaxAge.
	writeConfig(g, dir, key, machineID(1), machineID(1), "b", iface{MAC: mac1, Addresses: []string{addr11}})
	leases, _ = cache.Leases()
	g.Expect(leases[0].Hostname).To(Equal("a"))
	cache.MaxAge = 0
	leases, _ = cache.Leases()
	g.Expect(leases[0].Hostname).To(Equal("b"))
}
