package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"strings"
	"time"

	"hyperspike.io/crucible/internal/site"
	"hyperspike.io/crucible/internal/sitedns"
)

// Private networks and loopback: whose queries are forwarded by default.
const privateNetworks = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.0/8,fc00::/7,::1/128"

func runDNS(ctx context.Context, args []string) error {
	s := &sitedns.Server{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	var listen stringList
	fs.Var(&listen, "listen", "address and port to serve on, over UDP and TCP (repeatable; default :53)")
	machines := fs.String("machines", "", "directory with each machine's signed config, <machine ID>.json (required)")
	siteKey := fs.String("site-key", "", "the public key that machine configs are signed with, in PEM (required)")
	fs.StringVar(&s.Domain, "domain", "",
		"the site's domain (required). Each node is <hostname>.<domain>, and names under it are never forwarded")
	fs.StringVar(&s.APIName, "api-name", "", "the API server's name under --domain. Needs --api-address")
	apiAddress := fs.String("api-address", "", "the API server's address, the one people use")
	forward := fs.String("forward", "",
		"the site's resolvers, which every other name goes to, separated by commas. Without them other names are refused")
	clients := fs.String("clients", privateNetworks,
		"the networks whose queries for other names are forwarded, separated by commas. Anyone may ask for names under "+
			"--domain")
	ttl := fs.Uint("ttl", 60, "the answers' time to live, in seconds")
	fs.DurationVar(&s.Timeout, "timeout", 2*time.Second, "how long a resolver gets to answer")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *machines == "" || *siteKey == "" || s.Domain == "" {
		return errors.New("dns needs --machines, --site-key and --domain")
	}
	key, err := readSiteKey(*siteKey)
	if err != nil {
		return err
	}
	s.Nodes = (&site.Cache{Dir: *machines, SiteKey: key, MaxAge: leaseCacheAge}).Leases
	s.TTL = uint32(min(*ttl, 1<<31-1)) //nolint:gosec // bounded just above
	if *apiAddress != "" {
		if s.APIAddress, err = netip.ParseAddr(*apiAddress); err != nil {
			return fmt.Errorf("--api-address: %w", err)
		}
	}
	for a := range strings.SplitSeq(*forward, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		address, err := netip.ParseAddrPort(a)
		if err != nil {
			plain, err := netip.ParseAddr(a)
			if err != nil {
				return fmt.Errorf("--forward: %q isn't an address, with or without a port", a)
			}
			address = netip.AddrPortFrom(plain, 53)
		}
		s.Forward = append(s.Forward, address)
	}
	for c := range strings.SplitSeq(*clients, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(c)
		if err != nil {
			return fmt.Errorf("--clients: %w", err)
		}
		s.Clients = append(s.Clients, prefix)
	}
	if len(listen) == 0 {
		listen = stringList{":53"}
	}
	return s.Run(ctx, listen)
}
