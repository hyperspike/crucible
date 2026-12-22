// Package netboot boots bare-metal machines from the network. It answers
// UEFI HTTP Boot requests beside the site's own DHCP server and serves the
// installer and the images it writes.
//
// Nothing here is trusted by what it boots: the firmware checks the
// installer's signature, and the installer checks everything else it
// fetches. See docs/self-managed.md, "Booting from the network".
package netboot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/insomniacslk/dhcp/iana"
)

// httpClient is the vendor class of a firmware's HTTP Boot request, which
// the answer has to repeat.
const httpClient = "HTTPClient"

// ProxyDHCP tells machines where to boot from, and leaves their addresses to
// the site's DHCP server: a machine combines the two answers itself. Only
// UEFI HTTP Boot on x86_64 gets one.
type ProxyDHCP struct {
	// Address is this server's, on the machines' network.
	Address netip.Addr
	// Installer is the URL of the signed installer kernel.
	Installer *url.URL
	// InstallerFor picks a machine's own, if it isn't nil.
	InstallerFor InstallerFor
	Log          *slog.Logger
}

func (p *ProxyDHCP) installer(mac net.HardwareAddr) *url.URL {
	if p.InstallerFor != nil {
		return p.InstallerFor(mac)
	}
	return p.Installer
}

// Reply is the answer to a request, or nil when it isn't ours to answer.
func (p *ProxyDHCP) Reply(req *dhcpv4.DHCPv4) (*dhcpv4.DHCPv4, error) {
	// The address is settled with the site's server alone, so only the first
	// message of the exchange concerns us.
	if req.OpCode != dhcpv4.OpcodeBootRequest || req.MessageType() != dhcpv4.MessageTypeDiscover {
		return nil, nil
	}
	if !wantsInstaller(req) {
		return nil, nil
	}
	// A server on another subnet is reached through a relay, whose address
	// the reply keeps, and sends to it rather than to the machine.
	return dhcpv4.NewReplyFromRequest(req,
		dhcpv4.WithMessageType(dhcpv4.MessageTypeOffer),
		// Nothing but this says where to send the answer, as the machine has
		// no address yet.
		dhcpv4.WithBroadcast(true),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(p.Address.AsSlice())),
		dhcpv4.WithOption(dhcpv4.OptClassIdentifier(httpClient)),
		dhcpv4.WithOption(dhcpv4.OptBootFileName(p.installer(req.ClientHWAddr).String())),
	)
}

// wantsInstaller is a request from UEFI HTTP Boot on x86_64, the only
// firmware the installer is for.
func wantsInstaller(req *dhcpv4.DHCPv4) bool {
	class, _, _ := strings.Cut(req.ClassIdentifier(), ":")
	return class == httpClient && slices.Contains(req.ClientArch(), iana.EFI_X86_64_HTTP)
}

// Serve answers requests on an interface until ctx is done.
func (p *ProxyDHCP) Serve(ctx context.Context, iface string) error {
	server, err := server4.NewServer(iface, &net.UDPAddr{Port: dhcpv4.ServerPort}, p.handle)
	if err != nil {
		return fmt.Errorf("proxyDHCP on %s: %w", iface, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(); ctx.Err() == nil {
		return fmt.Errorf("proxyDHCP on %s: %w", iface, errors.Join(err, server.Close()))
	}
	return nil
}

func (p *ProxyDHCP) handle(conn net.PacketConn, _ net.Addr, req *dhcpv4.DHCPv4) {
	log := p.Log.With("mac", req.ClientHWAddr.String())
	reply, err := p.Reply(req)
	if err != nil {
		log.Error("answer a boot request", "error", err)
		return
	}
	if reply == nil {
		return
	}
	to := &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
	if relay := req.GatewayIPAddr; relay != nil && !relay.IsUnspecified() {
		to = &net.UDPAddr{IP: relay, Port: dhcpv4.ServerPort}
	}
	if _, err := conn.WriteTo(reply.ToBytes(), to); err != nil {
		log.Error("answer a boot request", "error", err)
		return
	}
	log.Info("offered the installer", "url", reply.BootFileNameOption())
}
