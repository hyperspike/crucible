package netboot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/insomniacslk/dhcp/iana"

	"hyperspike.io/crucible/internal/site"
)

// DHCPMode is which DHCP a boot server does.
type DHCPMode string

const (
	// DHCPProxy answers only the boot part of a request, beside the site's
	// own DHCP server.
	DHCPProxy DHCPMode = "proxy"
	// DHCPServe is a whole DHCP server, for a site server.
	DHCPServe DHCPMode = "serve"
	// DHCPOff is for a site whose DHCP server sends the boot options itself,
	// as two answers would race.
	DHCPOff DHCPMode = "off"
)

// offerHeld is how long an offered address is kept for the machine it was
// offered to, before it asks for it.
const offerHeld = time.Minute

// keepExpired is how long an expired lease is remembered.
const keepExpired = 7 * 24 * time.Hour

// DHCP hands out addresses on one subnet: each node's from its machine
// config, and to other machines from a range. Machines that ask for UEFI
// HTTP Boot are also told where the installer is.
//
// Two site servers can serve the same subnet: they give nodes the same
// addresses, and each its own range to the rest, so neither gives out an
// address the other has. See docs/self-managed.md, "The site servers do
// them".
type DHCP struct {
	// Address is this server's, on the subnet.
	Address netip.Addr
	// Subnet is the network served. Relayed requests from others are left
	// alone.
	Subnet netip.Prefix
	// Range is the addresses for machines without a machine config, first
	// and last.
	Range [2]netip.Addr
	// Router is the default route of machines without one in their config.
	// Optional.
	Router netip.Addr
	// DNS and Domain are the resolvers and domain name machines are given.
	// Optional.
	DNS    []netip.Addr
	Domain string
	// LeaseTime is how long an address from the range is given for.
	LeaseTime time.Duration
	// Installer is the URL of the signed installer kernel.
	Installer *url.URL
	// InstallerFor picks a machine's own, if it isn't nil.
	InstallerFor InstallerFor
	// Nodes returns the nodes' leases. It's called for every request, so a
	// new machine config counts at once.
	Nodes func() ([]site.Lease, error)
	// LeaseFile keeps the leases given from the range, so a restart doesn't
	// give an address twice.
	LeaseFile string
	Log       *slog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	mu      sync.Mutex
	loaded  bool
	leases  map[string]lease // by MAC
	offers  map[string]lease // by MAC
	lastErr string
}

type lease struct {
	MAC     string     `json:"mac"`
	Address netip.Addr `json:"address"`
	Expires time.Time  `json:"expires"`
}

// Check says what's wrong with the configuration, if anything.
func (d *DHCP) Check() error {
	switch {
	case !d.Address.Is4() || !d.Subnet.Addr().Is4():
		return errors.New("DHCP is IPv4 only")
	case d.Subnet != d.Subnet.Masked():
		return fmt.Errorf("subnet %s has host bits set", d.Subnet)
	case !d.Subnet.Contains(d.Address):
		return fmt.Errorf("this server's address %s isn't in subnet %s", d.Address, d.Subnet)
	case !d.Subnet.Contains(d.Range[0]) || !d.Subnet.Contains(d.Range[1]) || d.Range[1].Less(d.Range[0]):
		return fmt.Errorf("range %s-%s isn't in subnet %s, first to last", d.Range[0], d.Range[1], d.Subnet)
	case d.Router.IsValid() && !d.Subnet.Contains(d.Router):
		return fmt.Errorf("router %s isn't in subnet %s", d.Router, d.Subnet)
	case d.LeaseTime < time.Minute:
		return errors.New("the lease time is under a minute")
	case d.Installer == nil || d.Nodes == nil || d.LeaseFile == "":
		return errors.New("DHCP needs the installer's URL, the nodes' leases and a lease file")
	}
	return nil
}

// Serve answers requests on an interface until ctx is done.
func (d *DHCP) Serve(ctx context.Context, iface string) error {
	if err := d.Check(); err != nil {
		return err
	}
	d.mu.Lock()
	err := d.load()
	d.mu.Unlock()
	if err != nil {
		return err
	}
	server, err := server4.NewServer(iface, &net.UDPAddr{Port: dhcpv4.ServerPort}, d.handle)
	if err != nil {
		return fmt.Errorf("DHCP on %s: %w", iface, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(); ctx.Err() == nil {
		return fmt.Errorf("DHCP on %s: %w", iface, errors.Join(err, server.Close()))
	}
	return nil
}

func (d *DHCP) handle(conn net.PacketConn, _ net.Addr, req *dhcpv4.DHCPv4) {
	log := d.Log.With("mac", req.ClientHWAddr.String())
	reply, err := d.Reply(req)
	if err != nil {
		log.Error("answer a DHCP request", "type", req.MessageType().String(), "error", err)
		return
	}
	if reply == nil {
		return
	}
	if _, err := conn.WriteTo(reply.ToBytes(), destination(req)); err != nil {
		log.Error("answer a DHCP request", "error", err)
		return
	}
	log.Info("answered", "request", req.MessageType().String(), "reply", reply.MessageType().String(),
		"address", reply.YourIPAddr.String())
}

// destination is where a reply goes, as RFC 2131 4.1 says, short of sending
// to a MAC, which takes a raw socket.
func destination(req *dhcpv4.DHCPv4) *net.UDPAddr {
	switch {
	case req.GatewayIPAddr != nil && !req.GatewayIPAddr.IsUnspecified():
		return &net.UDPAddr{IP: req.GatewayIPAddr, Port: dhcpv4.ServerPort}
	case req.ClientIPAddr != nil && !req.ClientIPAddr.IsUnspecified() && !req.IsBroadcast():
		return &net.UDPAddr{IP: req.ClientIPAddr, Port: dhcpv4.ClientPort}
	}
	return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
}

// Reply is the answer to a request, or nil when there's none to give.
func (d *DHCP) Reply(req *dhcpv4.DHCPv4) (*dhcpv4.DHCPv4, error) {
	if req.OpCode != dhcpv4.OpcodeBootRequest || req.HWType != iana.HWTypeEthernet || len(req.ClientHWAddr) != 6 {
		return nil, nil
	}
	if relay := req.GatewayIPAddr; relay != nil && !relay.IsUnspecified() {
		if a, ok := netip.AddrFromSlice(relay.To4()); !ok || !d.Subnet.Contains(a) {
			return nil, nil
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.load(); err != nil {
		return nil, err
	}
	nodes := d.nodes()
	mac := req.ClientHWAddr.String()
	now := d.now()

	switch req.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		address, node := d.pick(nodes, mac, requested(req), now, true)
		if !address.IsValid() {
			d.Log.Warn("no address to offer", "mac", mac, "range", fmt.Sprintf("%s-%s", d.Range[0], d.Range[1]))
			return nil, nil
		}
		d.offers[mac] = lease{MAC: mac, Address: address, Expires: now.Add(offerHeld)}
		return d.answer(req, dhcpv4.MessageTypeOffer, address, node)

	case dhcpv4.MessageTypeRequest:
		return d.request(req, nodes, mac, now)

	case dhcpv4.MessageTypeRelease:
		if l, ok := d.leases[mac]; ok && net.IP(l.Address.AsSlice()).Equal(req.ClientIPAddr) {
			delete(d.leases, mac)
			return nil, d.save()
		}
		return nil, nil

	case dhcpv4.MessageTypeDecline:
		// Something else has the address. Keep it from everyone for a lease.
		if address := requested(req); d.inRange(address) {
			declined := "declined " + address.String()
			d.leases[declined] = lease{MAC: declined, Address: address, Expires: now.Add(d.LeaseTime)}
			delete(d.leases, mac)
			delete(d.offers, mac)
			return nil, d.save()
		}
		return nil, nil

	case dhcpv4.MessageTypeInform:
		// The machine has an address already, and asks only for the rest.
		reply, err := d.answer(req, dhcpv4.MessageTypeAck, netip.Addr{}, nil)
		if reply != nil {
			reply.YourIPAddr = net.IPv4zero
			reply.Options.Del(dhcpv4.OptionIPAddressLeaseTime)
		}
		return reply, err
	}
	return nil, nil
}

// request answers a REQUEST: to take an offer, to come back after a restart,
// or to renew.
func (d *DHCP) request(req *dhcpv4.DHCPv4, nodes []site.Lease, mac string, now time.Time) (*dhcpv4.DHCPv4, error) {
	if id := req.ServerIdentifier(); id != nil && !id.Equal(d.Address.AsSlice()) {
		// The machine took another server's offer.
		delete(d.offers, mac)
		return nil, nil
	}
	want := requested(req)
	if !want.IsValid() {
		want, _ = netip.AddrFromSlice(req.ClientIPAddr.To4())
	}
	if !want.IsValid() || want.IsUnspecified() {
		return nil, nil
	}
	address, node := d.pick(nodes, mac, want, now, false)
	if address != want {
		// Only an address this server gives out is its to refuse: one
		// from the other site server's range isn't.
		if d.Subnet.Contains(want) && !d.inRange(want) && !isNode(nodes, want) && want != d.Address {
			return nil, nil
		}
		delete(d.offers, mac)
		return dhcpv4.NewReplyFromRequest(req,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeNak),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(d.Address.AsSlice())),
			dhcpv4.WithBroadcast(true),
		)
	}
	delete(d.offers, mac)
	if node == nil {
		d.leases[mac] = lease{MAC: mac, Address: address, Expires: now.Add(d.LeaseTime)}
		if err := d.save(); err != nil {
			return nil, err
		}
	}
	return d.answer(req, dhcpv4.MessageTypeAck, address, node)
}

func requested(req *dhcpv4.DHCPv4) netip.Addr {
	a, _ := netip.AddrFromSlice(req.RequestedIPAddress().To4())
	return a
}

// pick is the address for a MAC: its node's, or the one it has from the
// range, or else the one it asks for if that's free, or else, if fresh, the
// first free one. It returns the node too, if it's one.
func (d *DHCP) pick(nodes []site.Lease, mac string, hint netip.Addr, now time.Time, fresh bool) (netip.Addr, *site.Lease) {
	for i, n := range nodes {
		if n.MAC.String() == mac {
			if !d.Subnet.Contains(n.Address.Addr()) {
				// Its NIC is on this network, but its address isn't. Better
				// no answer than one the node's config contradicts.
				return netip.Addr{}, nil
			}
			return n.Address.Addr(), &nodes[i]
		}
	}
	taken := func(a netip.Addr) bool {
		if a == d.Address || a == d.Router || isNode(nodes, a) {
			return true
		}
		for _, m := range []map[string]lease{d.leases, d.offers} {
			for other, l := range m {
				if other != mac && l.Address == a && l.Expires.After(now) {
					return true
				}
			}
		}
		return false
	}
	for _, m := range []map[string]lease{d.leases, d.offers} {
		// Even an expired lease is given back, if nobody else has it.
		if l, ok := m[mac]; ok && d.inRange(l.Address) && !taken(l.Address) {
			return l.Address, nil
		}
	}
	if d.inRange(hint) && !taken(hint) {
		return hint, nil
	}
	if !fresh {
		return netip.Addr{}, nil
	}
	// An address nobody has had first, so one whose lease ran out goes back
	// to its machine if it returns.
	remembered := func(a netip.Addr) bool {
		return slices.ContainsFunc(slices.Collect(maps.Values(d.leases)), func(l lease) bool { return l.Address == a })
	}
	for _, reuse := range []bool{false, true} {
		for a := d.Range[0]; a.IsValid() && !d.Range[1].Less(a); a = a.Next() {
			if !taken(a) && (reuse || !remembered(a)) {
				return a, nil
			}
		}
	}
	return netip.Addr{}, nil
}

func (d *DHCP) inRange(a netip.Addr) bool {
	return a.IsValid() && !a.Less(d.Range[0]) && !d.Range[1].Less(a)
}

func isNode(nodes []site.Lease, a netip.Addr) bool {
	return slices.ContainsFunc(nodes, func(n site.Lease) bool { return n.Address.Addr() == a })
}

func (d *DHCP) answer(req *dhcpv4.DHCPv4, kind dhcpv4.MessageType, address netip.Addr,
	node *site.Lease) (*dhcpv4.DHCPv4, error) {
	router := d.Router
	mods := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(kind),
		dhcpv4.WithServerIP(d.Address.AsSlice()),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(d.Address.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptSubnetMask(net.CIDRMask(d.Subnet.Bits(), 32))),
		dhcpv4.WithOption(dhcpv4.OptIPAddressLeaseTime(d.LeaseTime)),
	}
	if address.IsValid() {
		mods = append(mods, dhcpv4.WithYourIP(address.AsSlice()))
	}
	if node != nil {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptHostName(node.Hostname)))
		if node.Gateway.IsValid() {
			router = node.Gateway
		}
	}
	if router.IsValid() {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptRouter(router.AsSlice())))
	}
	if len(d.DNS) > 0 {
		ips := make([]net.IP, 0, len(d.DNS))
		for _, a := range d.DNS {
			ips = append(ips, a.AsSlice())
		}
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDNS(ips...)))
	}
	if d.Domain != "" {
		mods = append(mods, dhcpv4.WithOption(dhcpv4.OptDomainName(d.Domain)))
	}
	if wantsInstaller(req) {
		mods = append(mods,
			dhcpv4.WithOption(dhcpv4.OptClassIdentifier(httpClient)),
			dhcpv4.WithOption(dhcpv4.OptBootFileName(d.installer(req.ClientHWAddr).String())))
	}
	return dhcpv4.NewReplyFromRequest(req, mods...)
}

func (d *DHCP) installer(mac net.HardwareAddr) *url.URL {
	if d.InstallerFor != nil {
		return d.InstallerFor(mac)
	}
	return d.Installer
}

// nodes are the nodes' leases. A machine config that's wrong is logged when
// it first is, not at every request.
func (d *DHCP) nodes() []site.Lease {
	nodes, err := d.Nodes()
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if msg != d.lastErr {
		if err != nil {
			d.Log.Error("machine configs left out", "error", err)
		} else {
			d.Log.Info("every machine config is good again")
		}
		d.lastErr = msg
	}
	return nodes
}

func (d *DHCP) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *DHCP) load() error {
	if d.loaded {
		return nil
	}
	d.leases, d.offers = map[string]lease{}, map[string]lease{}
	raw, err := os.ReadFile(d.LeaseFile)
	if errors.Is(err, fs.ErrNotExist) {
		d.loaded = true
		return nil
	}
	if err != nil {
		return err
	}
	var leases []lease
	if err := json.Unmarshal(raw, &leases); err != nil {
		return fmt.Errorf("%s: %w", d.LeaseFile, err)
	}
	for _, l := range leases {
		d.leases[l.MAC] = l
	}
	d.loaded = true
	return nil
}

// save writes the leases, and replaces the file only once they're all
// written, so a crash leaves the old ones.
func (d *DHCP) save() error {
	now := d.now()
	leases := []lease{}
	for mac, l := range d.leases {
		// An expired lease is kept for a while, so a machine that comes back
		// gets the same address, if nobody else has taken it.
		if l.Expires.Before(now.Add(-keepExpired)) {
			delete(d.leases, mac)
			continue
		}
		leases = append(leases, l)
	}
	slices.SortFunc(leases, func(a, b lease) int { return a.Address.Compare(b.Address) })
	raw, err := json.MarshalIndent(leases, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(d.LeaseFile), ".leases-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(raw); err != nil {
		return errors.Join(err, tmp.Close())
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), d.LeaseFile)
}
