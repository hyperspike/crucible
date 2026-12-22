package netboot

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"hyperspike.io/crucible/internal/attest"
)

// Server is a boot server on one network: the DHCP answers and the files
// they lead to.
type Server struct {
	// Interface is the network interface the machines are on.
	Interface string
	// Address is this server's on that interface, with the port to serve
	// files on. Nil takes the interface's first IPv4 address and port 80.
	Address *netip.AddrPort
	// Images is the directory the node image was built into, and the other
	// releases' directories in it (see Releases).
	Images string
	// Release returns the kernel digest of the release that the Machine with
	// a network card's address names, or "" for the default. Nil gives
	// every machine the default.
	Release func(mac net.HardwareAddr) (string, error)
	// Machines is the directory with each machine's config.
	Machines string
	// Attest gives nodes their secrets, at the same address. Optional.
	Attest *attest.Server
	// DHCP is which DHCP it does; empty is DHCPProxy.
	DHCP DHCPMode
	// Serve is the DHCP server for DHCPServe. Run fills in its Address and
	// Installer.
	Serve *DHCP
	Log   *slog.Logger
}

// Run serves until ctx is done.
func (s *Server) Run(ctx context.Context) error {
	address, err := s.address()
	if err != nil {
		return err
	}
	handler, err := Handler(s.Images, s.Machines, s.Log)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/", handler)
	if s.Attest != nil {
		s.Attest.Register(mux)
	}
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", address.String())
	if err != nil {
		return err
	}
	// No limit on writing: a slow network may need minutes for a root.
	files := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	installer := &url.URL{Scheme: "http", Host: address.String(), Path: InstallerPath}
	releases, err := Releases(s.Images)
	if err != nil {
		return err
	}
	served := map[string]bool{}
	for _, r := range releases {
		served[r.Kernel] = true
	}
	installerFor := installers(installer, served, s.Release, s.Log.Warn)
	var dhcp func(context.Context, string) error
	switch s.DHCP {
	case DHCPProxy, "":
		dhcp = (&ProxyDHCP{Address: address.Addr(), Installer: installer, InstallerFor: installerFor, Log: s.Log}).Serve
	case DHCPServe:
		if s.Serve == nil {
			return errors.New("DHCP serve needs its configuration")
		}
		s.Serve.Address, s.Serve.Installer, s.Serve.InstallerFor = address.Addr(), installer, installerFor
		if !s.Serve.Subnet.IsValid() {
			if s.Serve.Subnet, err = s.subnet(address.Addr()); err != nil {
				return err
			}
		}
		if err := s.Serve.Check(); err != nil {
			return err
		}
		dhcp = s.Serve.Serve
	case DHCPOff:
	default:
		return fmt.Errorf("DHCP mode %q isn't proxy, serve or off", s.DHCP)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	go func() {
		if dhcp == nil {
			// Nothing to answer, but the files still end with ctx.
			<-ctx.Done()
			done <- nil
			return
		}
		done <- dhcp(ctx, s.Interface)
	}()
	go func() {
		err := files.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	s.Log.Info("serving network boots", "interface", s.Interface, "installer", installer.String(), "dhcp", s.DHCP)

	// Either one alone is of no use, so the first to end ends the other.
	var first error
	waiting := 2
	select {
	case <-ctx.Done():
	case first = <-done:
		waiting--
	}
	cancel()
	_ = files.Close()
	for range waiting {
		first = errors.Join(first, <-done)
	}
	return first
}

func (s *Server) address() (netip.AddrPort, error) {
	if s.Address != nil {
		return *s.Address, nil
	}
	iface, err := net.InterfaceByName(s.Interface)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("interface %s: %w", s.Interface, err)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("interface %s: %w", s.Interface, err)
	}
	for _, a := range addresses {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil && prefix.Addr().Is4() {
			return netip.AddrPortFrom(prefix.Addr(), 80), nil
		}
	}
	return netip.AddrPort{}, fmt.Errorf("interface %s has no IPv4 address", s.Interface)
}

// subnet is the network of the interface's address.
func (s *Server) subnet(address netip.Addr) (netip.Prefix, error) {
	iface, err := net.InterfaceByName(s.Interface)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("interface %s: %w", s.Interface, err)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("interface %s: %w", s.Interface, err)
	}
	for _, a := range addresses {
		if prefix, err := netip.ParsePrefix(a.String()); err == nil && prefix.Addr() == address {
			return prefix.Masked(), nil
		}
	}
	return netip.Prefix{}, fmt.Errorf("interface %s doesn't have %s, so its subnet isn't known", s.Interface, address)
}
