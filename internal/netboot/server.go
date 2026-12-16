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

// Server is a boot server on one network: the proxyDHCP answers and the files
// they lead to.
type Server struct {
	// Interface is the network interface the machines are on.
	Interface string
	// Address is this server's on that interface, with the port to serve
	// files on. Nil takes the interface's first IPv4 address and port 80.
	Address *netip.AddrPort
	// Images is the directory the node image was built into.
	Images string
	// Machines is the directory with each machine's config.
	Machines string
	// Attest gives nodes their secrets, at the same address. Optional.
	Attest *attest.Server
	Log    *slog.Logger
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
	proxy := &ProxyDHCP{
		Address:   address.Addr(),
		Installer: &url.URL{Scheme: "http", Host: address.String(), Path: InstallerPath},
		Log:       s.Log,
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- proxy.Serve(ctx, s.Interface) }()
	go func() {
		err := files.Serve(listener)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	s.Log.Info("serving network boots", "interface", s.Interface, "installer", proxy.Installer.String())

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
