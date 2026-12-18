// Package site works out what a site's DHCP and DNS serve for its nodes,
// from their signed machine configs. The router is configured with the same
// list, or the site servers serve it; see docs/self-managed.md, "DHCP and
// DNS".
package site

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"hyperspike.io/crucible/pkg/machineconfig"
)

// Lease is a node's static DHCP lease, and its DNS record.
type Lease struct {
	// Machine is the SHA-256 of the machine's endorsement key, in hex.
	Machine  string
	Hostname string
	// MAC is the NIC's, from the interface that has Address.
	MAC net.HardwareAddr
	// Address is the node's on that interface, with its prefix length.
	Address netip.Prefix
	// Gateway is the interface's, if its config gives one.
	Gateway netip.Addr
	// Primary is the node's first lease in its config. Its name in DNS is
	// for this address alone.
	Primary bool
}

// The part of a machine config that matters here; node/crates/config has
// all of it.
type config struct {
	Hostname string `json:"hostname"`
	Network  struct {
		Interfaces []struct {
			MAC       string   `json:"mac"`
			Addresses []string `json:"addresses"`
			Gateway   string   `json:"gateway"`
		} `json:"interfaces"`
	} `json:"network"`
}

var machineFile = regexp.MustCompile(`^([0-9a-f]{64})\.json$`)

// Leases reads every <machine ID>.json in dir, and returns a lease for each
// interface with an IPv4 address. A config that the site's key didn't sign,
// or that's for another machine than its name says, gives none.
//
// Two leases that claim one MAC or one address are both left out, as either
// could be the wrong one. The error says which configs were left out and
// why; the leases returned are still good.
func Leases(dir string, siteKey *ecdsa.PublicKey) ([]Lease, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var leases []Lease
	var errs []error
	for _, f := range files {
		m := machineFile.FindStringSubmatch(f.Name())
		if m == nil || !f.Type().IsRegular() {
			continue
		}
		got, err := read(filepath.Join(dir, f.Name()), m[1], siteKey)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", f.Name(), err))
			continue
		}
		leases = append(leases, got...)
	}
	leases, err = dropConflicts(leases)
	return leases, errors.Join(append(errs, err)...)
}

func read(path, machine string, siteKey *ecdsa.PublicKey) ([]Lease, error) {
	envelope, err := os.ReadFile(path) //nolint:gosec // the name matched machineFile, in the dir we were given
	if err != nil {
		return nil, err
	}
	signed, err := machineconfig.Verify(siteKey, envelope)
	if err != nil {
		return nil, err
	}
	if signed.Machine != machine {
		return nil, fmt.Errorf("it's for machine %s", signed.Machine)
	}
	var c config
	if err := json.Unmarshal(signed.Config, &c); err != nil {
		return nil, fmt.Errorf("decode the config: %w", err)
	}
	if !validHostname(c.Hostname) {
		return nil, fmt.Errorf("hostname %q isn't a DNS label", c.Hostname)
	}
	var leases []Lease
	for _, iface := range c.Network.Interfaces {
		mac, err := net.ParseMAC(iface.MAC)
		if err != nil || len(mac) != 6 {
			return nil, fmt.Errorf("interface MAC %q isn't an Ethernet address", iface.MAC)
		}
		// A DHCP server tells a machine's NICs apart by MAC alone, so a second
		// interface on the same NIC gets nothing.
		if slices.ContainsFunc(leases, func(l Lease) bool { return bytes.Equal(l.MAC, mac) }) {
			continue
		}
		var gateway netip.Addr
		if iface.Gateway != "" {
			if gateway, err = netip.ParseAddr(iface.Gateway); err != nil {
				return nil, fmt.Errorf("gateway: %w", err)
			}
		}
		for _, a := range iface.Addresses {
			prefix, err := netip.ParsePrefix(a)
			if err != nil {
				return nil, fmt.Errorf("address: %w", err)
			}
			// One lease per NIC: DHCP gives each one address.
			if prefix.Addr().Is4() {
				leases = append(leases, Lease{
					Machine: machine, Hostname: c.Hostname, MAC: mac, Address: prefix, Gateway: gateway,
					Primary: len(leases) == 0,
				})
				break
			}
		}
	}
	return leases, nil
}

// validHostname is a single DNS label, as a node's hostname is. Anything else
// would end up in DHCP answers, in DNS and in a RouterOS script.
func validHostname(s string) bool {
	if len(s) == 0 || len(s) > 63 || strings.HasPrefix(s, "-") || strings.HasSuffix(s, "-") {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

func dropConflicts(leases []Lease) ([]Lease, error) {
	byMAC := map[string][]int{}
	byAddress := map[netip.Addr][]int{}
	byHostname := map[string]map[string]bool{}
	for i, l := range leases {
		byMAC[l.MAC.String()] = append(byMAC[l.MAC.String()], i)
		byAddress[l.Address.Addr()] = append(byAddress[l.Address.Addr()], i)
		if byHostname[l.Hostname] == nil {
			byHostname[l.Hostname] = map[string]bool{}
		}
		byHostname[l.Hostname][l.Machine] = true
	}
	drop := map[int]bool{}
	var errs []error
	conflict := func(what string, indexes []int) {
		machines := make([]string, 0, len(indexes))
		for _, i := range indexes {
			drop[i] = true
			machines = append(machines, leases[i].Machine)
		}
		slices.Sort(machines)
		errs = append(errs, fmt.Errorf("%s is in more than one lease, of machines %s: left out",
			what, strings.Join(slices.Compact(machines), ", ")))
	}
	for mac, indexes := range byMAC {
		if len(indexes) > 1 {
			conflict("MAC "+mac, indexes)
		}
	}
	for address, indexes := range byAddress {
		if len(indexes) > 1 {
			conflict("address "+address.String(), indexes)
		}
	}
	for i, l := range leases {
		// One machine may have several NICs, but a name is for one machine.
		if len(byHostname[l.Hostname]) > 1 {
			drop[i] = true
		}
	}
	for name, machines := range byHostname {
		if len(machines) > 1 {
			errs = append(errs, fmt.Errorf("hostname %s is in more than one machine's config: left out", name))
		}
	}
	var kept []Lease
	for i, l := range leases {
		if !drop[i] {
			kept = append(kept, l)
		}
	}
	slices.SortFunc(kept, func(a, b Lease) int { return a.Address.Addr().Compare(b.Address.Addr()) })
	slices.SortFunc(errs, func(a, b error) int { return strings.Compare(a.Error(), b.Error()) })
	return kept, errors.Join(errs...)
}
