package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"

	"hyperspike.io/crucible/internal/routeros"
	"hyperspike.io/crucible/internal/site"
)

func runSite(args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "routeros" {
		return errors.New("usage: crucible site routeros [flags]")
	}
	return runSiteRouterOS(args[1:], stdout)
}

// runSiteRouterOS writes the RouterOS script for a first cluster, which no
// operator reconciles yet. Its entries carry the tags the cluster's
// NetworkDevice will have, so the operator takes them over.
func runSiteRouterOS(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("site routeros", flag.ExitOnError)
	machines := fs.String("machines", "", "directory with each machine's signed config, <machine ID>.json (required)")
	siteKey := fs.String("site-key", "", "the public key that machine configs are signed with, in PEM (required)")
	cluster := fs.String("cluster", "", "the name of the crucible Cluster the machines are for (required)")
	device := fs.String("device", "router", "the name of the cluster's NetworkDevice for this router")
	var w routeros.Want
	fs.StringVar(&w.Server, "server", "", "the name of the router's DHCP server on the nodes' network (required)")
	fs.StringVar(&w.Pool, "pool", "", "that server's address pool (default: looked up on the router)")
	boot := fs.String("boot-server", "",
		"where the installer is served, such as http://10.0.0.5. Machines that ask for UEFI HTTP Boot are sent there. "+
			"Without it, no boot options")
	fs.StringVar(&w.Domain, "domain", "", "the site's domain, for the nodes' DNS records. Without it, no records")
	fs.StringVar(&w.APIName, "api-name", "", "the API server's name under --domain. Needs --api-address")
	apiAddress := fs.String("api-address", "", "the API server's address, the one people use")
	fs.StringVar(&w.TTL, "ttl", "5m", "the DNS records' time to live, as RouterOS writes it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *machines == "" || *siteKey == "" || *cluster == "" || w.Server == "" {
		return errors.New("site routeros needs --machines, --site-key, --cluster and --server")
	}
	key, err := readSiteKey(*siteKey)
	if err != nil {
		return err
	}
	if w.Leases, err = site.Leases(*machines, key); err != nil {
		// The rest are still good, and the script is still of use.
		fmt.Fprintln(os.Stderr, "warning:", err)
	}
	if *boot != "" {
		if w.BootServer, err = url.Parse(*boot); err != nil {
			return fmt.Errorf("--boot-server: %w", err)
		}
	}
	if *apiAddress != "" {
		if w.APIAddress, err = netip.ParseAddr(*apiAddress); err != nil {
			return fmt.Errorf("--api-address: %w", err)
		}
	}
	owner := routeros.Owner{Cluster: *cluster, Resource: "NetworkDevice/" + *device}
	entries, err := routeros.Entries(owner, w)
	if err != nil {
		return err
	}
	_, err = io.WriteString(stdout, routeros.Script(owner, w, entries))
	return err
}
