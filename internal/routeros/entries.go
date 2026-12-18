// Package routeros configures a MikroTik RouterOS v7 router's DHCP and DNS
// for a cluster's nodes: static leases, the boot options and DNS records.
//
// A router is shared, so every entry is owned by tags in its comment, and
// only entries with this cluster's tags are ever changed or removed. The
// entries can be applied over RouterOS's REST API, or rendered as a script
// for an administrator to run, which finds them by the same tags. See
// docs/self-managed.md, "The router does them".
package routeros

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/netboot"
	"hyperspike.io/crucible/internal/site"
)

// The menus entries go in, in the order they're added: an option set names
// options, and a matcher an option set. They're removed in the reverse.
const (
	pathOption = "/ip/dhcp-server/option"
	pathSets   = "/ip/dhcp-server/option/sets"
	pathMatch  = "/ip/dhcp-server/matcher"
	pathLease  = "/ip/dhcp-server/lease"
	pathDNS    = "/ip/dns/static"
)

var paths = []string{pathOption, pathSets, pathMatch, pathLease, pathDNS}

// Fields that several kinds of entry have.
const (
	// fieldCode is a DHCP option's number, in options and matchers.
	fieldCode    = "code"
	fieldName    = "name"
	fieldServer  = "server"
	fieldMAC     = "mac-address"
	fieldAddress = "address"
	fieldValue   = "value"
)

// tagEntry names an entry among its owner's.
const tagEntry = "crucible.hyperspike.io/entry"

// serverPool stands for the DHCP server's own address pool, which a matcher
// must name, or the machines it matches get only static leases. It's looked
// up on the router.
const serverPool = "\x00pool"

// Owner is whose entries they are: one NetworkDevice of one cluster.
type Owner struct {
	// Cluster is the crucible Cluster's name.
	Cluster string
	// Resource is the owning object's kind and name, NetworkDevice/<name>.
	Resource string
}

var ownerName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

func (o Owner) check() error {
	kind, name, ok := strings.Cut(o.Resource, "/")
	if !ownerName.MatchString(o.Cluster) || !ok || kind != "NetworkDevice" || !ownerName.MatchString(name) {
		return fmt.Errorf("owner %q, %q isn't a cluster and NetworkDevice/<name>", o.Cluster, o.Resource)
	}
	return nil
}

// prefix is what every comment of the owner's starts with.
func (o Owner) prefix() string {
	return fmt.Sprintf("%s=crucible %s=%s %s=%s %s=", v1alpha1.TagManagedBy, v1alpha1.TagCluster, o.Cluster,
		v1alpha1.TagResource, o.Resource, tagEntry)
}

func (o Owner) comment(key string) string { return o.prefix() + key }

// key is the entry's key, if the comment is the owner's.
func (o Owner) key(comment string) (string, bool) {
	key, ok := strings.CutPrefix(comment, o.prefix())
	return key, ok && key != "" && !strings.ContainsAny(key, " ")
}

// Want is what a cluster wants of the router.
type Want struct {
	// Server is the name of the router's DHCP server for the nodes' network.
	// Empty is DNS alone: no leases and no boot options.
	Server string
	// Pool is that server's address pool, for machines nobody knows. Empty
	// is looked up on the router.
	Pool string
	// BootServer is where the installer is served, such as
	// http://10.0.0.5. Optional: without it, no boot options.
	BootServer *url.URL
	// Leases are the nodes'. Only each node's primary one counts: the
	// router's DHCP server is on one network.
	Leases []site.Lease
	// Domain is the domain of the nodes' names. Optional: without it, no
	// DNS records.
	Domain string
	// APIName and APIAddress are the API server's record, under Domain.
	// Optional.
	APIName    string
	APIAddress netip.Addr
	// TTL is the DNS records', as RouterOS writes it, such as 5m.
	TTL string
}

// Entry is one configuration entry on the router.
type Entry struct {
	Path string
	// Key names it among its owner's entries.
	Key string
	// Fields are what it's set to, without its comment.
	Fields map[string]string
}

// The boot options' names. A name must be unique on the router, so it has
// the cluster's in it.
func bootNames(o Owner) (option60, option67, set, matcher string) {
	base := "crucible-" + o.Cluster
	return base + "-60", base + "-67", base + "-boot", base + "-http"
}

var (
	label     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	routerArg = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9_.]*$`)
	ttl       = regexp.MustCompile(`^([0-9]+[wdhms])+$`)
)

// Entries are the entries an owner wants on the router.
func Entries(o Owner, w Want) ([]Entry, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	if w.Server == "" {
		// DNS alone.
		if w.BootServer != nil || w.Pool != "" {
			return nil, errors.New("boot options and a pool need a DHCP server")
		}
	} else if !routerArg.MatchString(w.Server) || (w.Pool != "" && w.Pool != serverPool && !routerArg.MatchString(w.Pool)) {
		return nil, fmt.Errorf("DHCP server %q or pool %q isn't a RouterOS name", w.Server, w.Pool)
	}
	var entries []Entry
	if w.BootServer != nil {
		installer, err := installerURL(w.BootServer)
		if err != nil {
			return nil, err
		}
		pool := w.Pool
		if pool == "" {
			pool = serverPool
		}
		o60, o67, set, matcher := bootNames(o)
		entries = append(entries,
			Entry{Path: pathOption, Key: "option/60", Fields: map[string]string{
				fieldName: o60, fieldCode: "60", fieldValue: "'HTTPClient'"}},
			Entry{Path: pathOption, Key: "option/67", Fields: map[string]string{
				fieldName: o67, fieldCode: "67", fieldValue: "'" + installer + "'"}},
			Entry{Path: pathSets, Key: "boot", Fields: map[string]string{
				fieldName: set, "options": o60 + "," + o67}},
			Entry{Path: pathMatch, Key: "boot", Fields: map[string]string{
				fieldName: matcher, fieldServer: w.Server, fieldCode: "60", fieldValue: "HTTPClient",
				"matching-type": "substring", "option-set": set, "address-pool": pool}},
		)
	}
	for _, l := range w.Leases {
		if w.Server == "" || !l.Primary || !l.Address.Addr().Is4() || len(l.MAC) != 6 {
			continue
		}
		mac := strings.ToUpper(l.MAC.String())
		entries = append(entries, Entry{Path: pathLease, Key: "lease/" + mac, Fields: map[string]string{
			fieldServer: w.Server, fieldMAC: mac, fieldAddress: l.Address.Addr().String(),
		}})
	}
	if w.Domain == "" {
		if w.APIName != "" {
			return nil, errors.New("the API server's record needs a domain")
		}
		return entries, nil
	}
	if !validDomain(w.Domain) || !ttl.MatchString(w.TTL) {
		return nil, fmt.Errorf("domain %q or TTL %q isn't one", w.Domain, w.TTL)
	}
	record := func(name string, address netip.Addr) Entry {
		return Entry{Path: pathDNS, Key: "dns/" + name, Fields: map[string]string{
			fieldName: name + "." + w.Domain, "type": "A", fieldAddress: address.String(), "ttl": w.TTL,
		}}
	}
	if w.APIName != "" {
		if !label.MatchString(w.APIName) || !w.APIAddress.Is4() {
			return nil, fmt.Errorf("the API server's name %q or address %s isn't one", w.APIName, w.APIAddress)
		}
		entries = append(entries, record(w.APIName, w.APIAddress))
	}
	for _, l := range w.Leases {
		if l.Primary && l.Address.Addr().Is4() && label.MatchString(l.Hostname) && l.Hostname != w.APIName {
			entries = append(entries, record(l.Hostname, l.Address.Addr()))
		}
	}
	return entries, nil
}

func validDomain(d string) bool {
	for l := range strings.SplitSeq(d, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return len(d) <= 253
}

// installerURL is the installer's URL on the boot server. It goes in a
// RouterOS string between single quotes, so it's kept to characters that
// can't end one.
func installerURL(boot *url.URL) (string, error) {
	u := *boot
	u.Path = netboot.InstallerPath
	s := u.String()
	if (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		strings.ContainsAny(s, "'\"\\$ ;{}[]") {
		return "", fmt.Errorf("boot server %q isn't a plain http or https URL", boot)
	}
	return s, nil
}
