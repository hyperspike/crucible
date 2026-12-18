package netboot

import (
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"
	. "github.com/onsi/gomega"

	"hyperspike.io/crucible/internal/site"
)

var (
	nodeMAC = net.HardwareAddr{0x52, 0x54, 0, 0, 0, 0x11}
	// In the range on purpose: nobody else may get it.
	node = site.Lease{
		Machine: "aa", Hostname: "cp1", MAC: nodeMAC,
		Address: netip.MustParsePrefix("10.9.0.100/24"), Gateway: netip.MustParseAddr("10.9.0.254"),
	}
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func dhcpServer(g Gomega, leases string, c *clock, nodes ...site.Lease) *DHCP {
	u, err := url.Parse(installerURL)
	g.Expect(err).NotTo(HaveOccurred())
	d := &DHCP{
		Address:   netip.MustParseAddr("10.9.0.2"),
		Subnet:    netip.MustParsePrefix("10.9.0.0/24"),
		Range:     [2]netip.Addr{netip.MustParseAddr("10.9.0.100"), netip.MustParseAddr("10.9.0.103")},
		Router:    netip.MustParseAddr("10.9.0.1"),
		DNS:       []netip.Addr{netip.MustParseAddr("10.9.0.2"), netip.MustParseAddr("10.9.0.3")},
		Domain:    "site.example.com",
		LeaseTime: time.Hour,
		Installer: u,
		Nodes:     func() ([]site.Lease, error) { return nodes, nil },
		LeaseFile: leases,
		Log:       slog.New(slog.DiscardHandler),
		Now:       c.now,
	}
	g.Expect(d.Check()).To(Succeed())
	return d
}

func mac(n byte) net.HardwareAddr { return net.HardwareAddr{0x52, 0x54, 0, 0, 1, n} }

func request(g Gomega, offer *dhcpv4.DHCPv4, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	req, err := dhcpv4.NewRequestFromOffer(offer, mods...)
	g.Expect(err).NotTo(HaveOccurred())
	return req
}

// exchange is DISCOVER, OFFER, REQUEST and ACK, as a machine does it.
func exchange(g Gomega, d *DHCP, hw net.HardwareAddr, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	disc, err := dhcpv4.NewDiscovery(hw, mods...)
	g.Expect(err).NotTo(HaveOccurred())
	offer, err := d.Reply(disc)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(offer).NotTo(BeNil())
	g.Expect(offer.MessageType()).To(Equal(dhcpv4.MessageTypeOffer))
	ack, err := d.Reply(request(g, offer, mods...))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(ack).NotTo(BeNil())
	g.Expect(ack.MessageType()).To(Equal(dhcpv4.MessageTypeAck))
	g.Expect(ack.YourIPAddr.Equal(offer.YourIPAddr)).To(BeTrue())
	// Read it back as the machine would.
	ack, err = dhcpv4.FromBytes(ack.ToBytes())
	g.Expect(err).NotTo(HaveOccurred())
	return ack
}

func httpBoot() []dhcpv4.Modifier {
	return []dhcpv4.Modifier{
		dhcpv4.WithOption(dhcpv4.OptClassIdentifier("HTTPClient:Arch:00016:UNDI:003001")),
		dhcpv4.WithOption(dhcpv4.OptClientArch(iana.EFI_X86_64_HTTP)),
	}
}

func TestDHCPGivesANodeItsAddressAndTheInstaller(t *testing.T) {
	g := NewWithT(t)
	d := dhcpServer(g, filepath.Join(t.TempDir(), "leases.json"), &clock{time.Unix(1e9, 0)}, node)
	ack := exchange(g, d, nodeMAC, httpBoot()...)

	g.Expect(ack.YourIPAddr.String()).To(Equal("10.9.0.100"))
	g.Expect(ack.SubnetMask().String()).To(Equal(net.CIDRMask(24, 32).String()))
	g.Expect(ack.Router()).To(Equal([]net.IP{{10, 9, 0, 254}}))
	g.Expect(ack.HostName()).To(Equal("cp1"))
	g.Expect(ack.DomainName()).To(Equal("site.example.com"))
	g.Expect(ack.DNS()).To(HaveLen(2))
	g.Expect(ack.ServerIdentifier().String()).To(Equal("10.9.0.2"))
	g.Expect(ack.ClassIdentifier()).To(Equal("HTTPClient"))
	g.Expect(ack.BootFileNameOption()).To(Equal(installerURL))
}

func TestDHCPGivesOthersTheRange(t *testing.T) {
	g := NewWithT(t)
	leases := filepath.Join(t.TempDir(), "leases.json")
	c := &clock{time.Unix(1e9, 0)}
	d := dhcpServer(g, leases, c, node)

	// The node's address is skipped, though it's in the range.
	first := exchange(g, d, mac(1))
	g.Expect(first.YourIPAddr.String()).To(Equal("10.9.0.101"))
	g.Expect(first.Router()).To(Equal([]net.IP{{10, 9, 0, 1}}))
	g.Expect(first.HostName()).To(BeEmpty())
	// An ordinary client isn't sent to the installer.
	g.Expect(first.Options.Has(dhcpv4.OptionBootfileName)).To(BeFalse())
	g.Expect(first.Options.Has(dhcpv4.OptionClassIdentifier)).To(BeFalse())
	g.Expect(exchange(g, d, mac(2)).YourIPAddr.String()).To(Equal("10.9.0.102"))

	// After a restart, and after its lease ran out, a machine gets its
	// address back.
	c.t = c.t.Add(2 * time.Hour)
	d = dhcpServer(g, leases, c, node)
	g.Expect(exchange(g, d, mac(2)).YourIPAddr.String()).To(Equal("10.9.0.102"))
	// An expired lease is given to someone else only when nothing else is
	// free.
	g.Expect(exchange(g, d, mac(3)).YourIPAddr.String()).To(Equal("10.9.0.103"))
	g.Expect(exchange(g, d, mac(4)).YourIPAddr.String()).To(Equal("10.9.0.101"))

	// Nothing left.
	disc, err := dhcpv4.NewDiscovery(mac(5))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(d.Reply(disc)).To(BeNil())

	// A released address is free at once.
	release, err := dhcpv4.New(dhcpv4.WithHwAddr(mac(3)), dhcpv4.WithMessageType(dhcpv4.MessageTypeRelease),
		dhcpv4.WithClientIP(net.IP{10, 9, 0, 103}))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(d.Reply(release)).To(BeNil())
	g.Expect(exchange(g, d, mac(5)).YourIPAddr.String()).To(Equal("10.9.0.103"))
}

func TestDHCPHoldsAnOffer(t *testing.T) {
	g := NewWithT(t)
	d := dhcpServer(g, filepath.Join(t.TempDir(), "leases.json"), &clock{time.Unix(1e9, 0)})
	offered := make([]string, 0, 2)
	for _, n := range []byte{1, 2} {
		disc, err := dhcpv4.NewDiscovery(mac(n))
		g.Expect(err).NotTo(HaveOccurred())
		offer, err := d.Reply(disc)
		g.Expect(err).NotTo(HaveOccurred())
		offered = append(offered, offer.YourIPAddr.String())
	}
	g.Expect(offered).To(Equal([]string{"10.9.0.100", "10.9.0.101"}))
}

func TestDHCPRequests(t *testing.T) {
	g := NewWithT(t)
	d := dhcpServer(g, filepath.Join(t.TempDir(), "leases.json"), &clock{time.Unix(1e9, 0)}, node)
	ask := func(hw net.HardwareAddr, address string, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
		req, err := dhcpv4.New(append([]dhcpv4.Modifier{
			dhcpv4.WithHwAddr(hw), dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest),
			dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.ParseIP(address))),
		}, mods...)...)
		g.Expect(err).NotTo(HaveOccurred())
		reply, err := d.Reply(req)
		g.Expect(err).NotTo(HaveOccurred())
		return reply
	}
	nak := Satisfy(func(r *dhcpv4.DHCPv4) bool { return r != nil && r.MessageType() == dhcpv4.MessageTypeNak })

	// A machine coming back asks for its old address, which is free.
	g.Expect(ask(mac(1), "10.9.0.102").MessageType()).To(Equal(dhcpv4.MessageTypeAck))
	// It's someone else's now.
	g.Expect(ask(mac(2), "10.9.0.102")).To(nak)
	// The node's, to anyone else.
	g.Expect(ask(mac(2), "10.9.0.100")).To(nak)
	// A node asking for any other address than its own.
	g.Expect(ask(nodeMAC, "10.9.0.103")).To(nak)
	// Another network.
	g.Expect(ask(mac(2), "192.168.1.5")).To(nak)
	// In the other site server's range: not this one's to refuse.
	g.Expect(ask(mac(2), "10.9.0.150")).To(BeNil())
	// The machine took the other server's offer.
	g.Expect(ask(mac(3), "10.9.0.103",
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(net.IP{10, 9, 0, 3})))).To(BeNil())
}

func TestDHCPLeavesOtherSubnetsAlone(t *testing.T) {
	g := NewWithT(t)
	d := dhcpServer(g, filepath.Join(t.TempDir(), "leases.json"), &clock{time.Unix(1e9, 0)})
	disc, err := dhcpv4.NewDiscovery(mac(1), dhcpv4.WithGatewayIP(net.IP{10, 8, 0, 1}))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(d.Reply(disc)).To(BeNil())

	// From a relay on this subnet, it's answered.
	disc, err = dhcpv4.NewDiscovery(mac(1), dhcpv4.WithGatewayIP(net.IP{10, 9, 0, 1}))
	g.Expect(err).NotTo(HaveOccurred())
	offer, err := d.Reply(disc)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(offer.GatewayIPAddr.String()).To(Equal("10.9.0.1"))
}

func TestDHCPCheck(t *testing.T) {
	g := NewWithT(t)
	for name, change := range map[string]func(*DHCP){
		"range outside the subnet": func(d *DHCP) { d.Range[1] = netip.MustParseAddr("10.9.1.5") },
		"range backwards":          func(d *DHCP) { d.Range[0], d.Range[1] = d.Range[1], d.Range[0] },
		"server outside":           func(d *DHCP) { d.Address = netip.MustParseAddr("10.8.0.2") },
		"subnet with host bits":    func(d *DHCP) { d.Subnet = netip.MustParsePrefix("10.9.0.7/24") },
		"no lease file":            func(d *DHCP) { d.LeaseFile = "" },
	} {
		d := dhcpServer(g, "leases.json", &clock{})
		change(d)
		g.Expect(d.Check()).To(HaveOccurred(), name)
	}
}

// FuzzDHCPReply sends the server whatever parses as DHCP.
func FuzzDHCPReply(f *testing.F) {
	for _, kind := range []dhcpv4.MessageType{
		dhcpv4.MessageTypeDiscover, dhcpv4.MessageTypeRequest, dhcpv4.MessageTypeRelease,
		dhcpv4.MessageTypeDecline, dhcpv4.MessageTypeInform,
	} {
		m, err := dhcpv4.New(dhcpv4.WithHwAddr(mac(1)), dhcpv4.WithMessageType(kind),
			dhcpv4.WithOption(dhcpv4.OptRequestedIPAddress(net.IP{10, 9, 0, 101})))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(m.ToBytes())
	}
	f.Fuzz(func(t *testing.T, packet []byte) {
		req, err := dhcpv4.FromBytes(packet)
		if err != nil {
			return
		}
		d := dhcpServer(NewWithT(t), filepath.Join(t.TempDir(), "leases.json"), &clock{time.Unix(1e9, 0)}, node)
		reply, err := d.Reply(req)
		if err != nil || reply == nil {
			return
		}
		if ip, ok := netip.AddrFromSlice(reply.YourIPAddr.To4()); ok && !ip.IsUnspecified() &&
			reply.MessageType() != dhcpv4.MessageTypeNak && !d.Subnet.Contains(ip) {
			t.Fatalf("gave out %s", ip)
		}
	})
}
