package routeros

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"

	. "github.com/onsi/gomega"

	"hyperspike.io/crucible/internal/routeros/fake"
	"hyperspike.io/crucible/internal/site"
)

const (
	device  = "NetworkDevice/router"
	server  = "site"
	fType   = "type"
	fCommnt = "comment"
)

var owner = Owner{Cluster: "prod", Resource: device}

func lease(host, mac, address string, primary bool) site.Lease {
	hw, err := net.ParseMAC(mac)
	if err != nil {
		panic(err)
	}
	return site.Lease{Hostname: host, MAC: hw, Address: netip.MustParsePrefix(address), Primary: primary}
}

func want() Want {
	boot, _ := url.Parse("http://10.9.0.5")
	return Want{
		Server:     server,
		BootServer: boot,
		Leases: []site.Lease{
			lease("cp1", "52:54:00:00:00:11", "10.9.0.11/24", true),
			lease("cp1", "52:54:00:00:01:11", "10.1.0.11/24", false),
			lease("cp2", "52:54:00:00:00:12", "10.9.0.12/24", true),
		},
		Domain:     "site.example.com",
		APIName:    "prod",
		APIAddress: netip.MustParseAddr("10.9.0.100"),
		TTL:        "5m",
	}
}

func byKey(entries []Entry) map[string]Entry {
	m := map[string]Entry{}
	for _, e := range entries {
		m[e.Path+" "+e.Key] = e
	}
	return m
}

func TestEntries(t *testing.T) {
	g := NewWithT(t)
	w := want()
	w.Pool = "site-pool"
	entries, err := Entries(owner, w)
	g.Expect(err).NotTo(HaveOccurred())
	m := byKey(entries)
	g.Expect(m).To(HaveLen(4 + 2 + 3))
	g.Expect(m["/ip/dhcp-server/option option/67"].Fields[fieldValue]).To(Equal("'http://10.9.0.5/images/installer.efi'"))
	g.Expect(m["/ip/dhcp-server/matcher boot"].Fields).To(Equal(map[string]string{
		fieldName: "crucible-prod-http", fieldServer: server, "code": "60", "value": "HTTPClient",
		"matching-type": "substring", "option-set": "crucible-prod-boot", "address-pool": "site-pool",
	}))
	// Only a node's primary NIC: the router's server is on one network.
	g.Expect(m["/ip/dhcp-server/lease lease/52:54:00:00:00:11"].Fields).To(Equal(map[string]string{
		fieldServer: server, fieldMAC: "52:54:00:00:00:11", fieldAddress: "10.9.0.11",
	}))
	g.Expect(m).NotTo(HaveKey("/ip/dhcp-server/lease lease/52:54:00:00:01:11"))
	g.Expect(m["/ip/dns/static dns/prod"].Fields[fieldName]).To(Equal("prod.site.example.com"))
	g.Expect(m["/ip/dns/static dns/cp2"].Fields).To(Equal(map[string]string{
		fieldName: "cp2.site.example.com", fType: "A", fieldAddress: "10.9.0.12", "ttl": "5m",
	}))

	// Without a boot server or a domain, only leases.
	w.BootServer, w.Domain, w.APIName = nil, "", ""
	entries, err = Entries(owner, w)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(entries).To(HaveLen(2))
}

func TestEntriesRefusesWhatAScriptWouldMisread(t *testing.T) {
	g := NewWithT(t)
	for name, change := range map[string]func(*Want, *Owner){
		fieldServer:     func(w *Want, _ *Owner) { w.Server = `site" ; /system reset` },
		"pool":          func(w *Want, _ *Owner) { w.Pool = "a b" },
		"boot server":   func(w *Want, _ *Owner) { w.BootServer.Host = "10.9.0.5'" },
		"not http":      func(w *Want, _ *Owner) { w.BootServer.Scheme = "tftp" },
		"domain":        func(w *Want, _ *Owner) { w.Domain = "site..example" },
		"TTL":           func(w *Want, _ *Owner) { w.TTL = "$x" },
		"API name":      func(w *Want, _ *Owner) { w.APIName = "a.b" },
		"cluster":       func(_ *Want, o *Owner) { o.Cluster = "Prod X" },
		"resource kind": func(_ *Want, o *Owner) { o.Resource = "Cluster/prod" },
	} {
		w, o := want(), owner
		change(&w, &o)
		_, err := Entries(o, w)
		g.Expect(err).To(HaveOccurred(), name)
	}
}

func TestQuote(t *testing.T) {
	g := NewWithT(t)
	g.Expect(quote(`a"b\c$d?e` + "\n")).To(Equal(`"a\"b\\c\$d\?e\0A"`))
}

func newRouter(t *testing.T) (*fake.Router, *Client) {
	router := fake.New("crucible", "secret")
	server := httptest.NewServer(router)
	t.Cleanup(server.Close)
	base, _ := url.Parse(server.URL)
	return router, &Client{Base: base, User: "crucible", Password: "secret", HTTP: server.Client()}
}

func TestApply(t *testing.T) {
	g := NewWithT(t)
	ctx := context.Background()
	router, client := newRouter(t)
	// The administrator's own, and another cluster's, which are left alone
	// whatever they say.
	admin := router.Add(pathLease, map[string]string{fieldServer: server, fieldMAC: "52:54:00:00:00:99",
		fieldAddress: "10.9.0.99", fCommnt: "printer"})
	other := Owner{Cluster: "dev", Resource: device}
	theirs := router.Add(pathDNS, map[string]string{fieldName: "cp1.site.example.com", fType: "A",
		fieldAddress: "10.9.0.200", fCommnt: other.comment("dns/cp1")})

	changes, err := Apply(ctx, client, owner, want())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(changes).To(HaveLen(9))
	for _, c := range changes {
		g.Expect(c.Op).To(Equal("add"))
	}
	matcher := router.Entries(pathMatch)[0]
	g.Expect(matcher["address-pool"]).To(Equal("site-pool"))
	g.Expect(matcher["comment"]).To(Equal(
		"crucible.hyperspike.io/managed-by=crucible crucible.hyperspike.io/cluster=prod " +
			"crucible.hyperspike.io/resource=NetworkDevice/router crucible.hyperspike.io/entry=boot"))

	// Again, nothing to do.
	changes, err = Apply(ctx, client, owner, want())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(changes).To(BeEmpty())

	// A node moves, one goes, and a copy of an entry appears.
	w := want()
	w.Leases = []site.Lease{lease("cp1", "52:54:00:00:00:11", "10.9.0.21/24", true)}
	router.Add(pathDNS, map[string]string{fieldName: "x", fType: "A", fieldAddress: "10.9.0.1",
		fCommnt: owner.comment("dns/prod")})
	changes, err = Apply(ctx, client, owner, w)
	g.Expect(err).NotTo(HaveOccurred())
	ops := make([]string, 0, len(changes))
	for _, c := range changes {
		ops = append(ops, c.Op+" "+c.Key)
	}
	g.Expect(ops).To(ConsistOf("remove dns/cp2", "remove dns/prod", "remove lease/52:54:00:00:00:12",
		"set lease/52:54:00:00:00:11", "set dns/cp1"))
	g.Expect(Apply(ctx, client, owner, w)).To(BeEmpty())

	// Nothing wanted: all of ours goes, and nothing else.
	changes, err = Apply(ctx, client, owner, Want{Server: server})
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(changes).To(HaveLen(7))
	g.Expect(router.Entries(pathLease)).To(ConsistOf(HaveKeyWithValue(".id", admin)))
	g.Expect(router.Entries(pathDNS)).To(ConsistOf(HaveKeyWithValue(".id", theirs)))
	for _, p := range []string{pathOption, pathSets, pathMatch} {
		g.Expect(router.Entries(p)).To(BeEmpty())
	}
}

func TestApplyReportsWhatTheRouterRefuses(t *testing.T) {
	g := NewWithT(t)
	router, client := newRouter(t)
	// The administrator already has a static lease for this NIC.
	router.Add(pathLease, map[string]string{fieldServer: server, fieldMAC: "52:54:00:00:00:11", fieldAddress: "10.9.0.50"})
	changes, err := Apply(context.Background(), client, owner, want())
	g.Expect(err).To(MatchError(ContainSubstring("already have static lease")))
	g.Expect(err).To(MatchError(ContainSubstring("lease/52:54:00:00:00:11")))
	// What came before it was made.
	g.Expect(changes).To(HaveLen(4))

	_, err = Apply(context.Background(), client, owner, Want{Server: "nope", BootServer: want().BootServer})
	g.Expect(err).To(MatchError(ContainSubstring(`no DHCP server "nope"`)))

	client.Password = "wrong"
	_, err = client.Version(context.Background())
	g.Expect(err).To(MatchError(ContainSubstring("401")))
}

func TestScript(t *testing.T) {
	g := NewWithT(t)
	entries, err := Entries(owner, want())
	g.Expect(err).NotTo(HaveOccurred())
	script := Script(owner, want(), entries)
	// The pool is looked up on the router.
	g.Expect(script).To(ContainSubstring(`:local pool [/ip dhcp-server get [find where name="site"] address-pool]`))
	g.Expect(script).To(ContainSubstring("address-pool=$pool"))
	g.Expect(script).To(ContainSubstring(`/ip dhcp-server lease add address="10.9.0.11" ` +
		`mac-address="52:54:00:00:00:11" server="site" comment=$c`))
	g.Expect(script).To(ContainSubstring(`value="'http://10.9.0.5/images/installer.efi'"`))
	// Options go after the matcher that names them, and come before it.
	g.Expect(strings.Index(script, "/ip dhcp-server matcher remove")).
		To(BeNumerically("<", strings.Index(script, "/ip dhcp-server option remove")))
	g.Expect(strings.Index(script, "/ip dhcp-server option add")).
		To(BeNumerically("<", strings.Index(script, "/ip dhcp-server matcher add")))
}

// TestOnARouter runs against a real RouterOS v7, such as a Cloud Hosted
// Router in QEMU, given as ROUTEROS_TEST_URL=http://user:password@host:port.
// It needs a DHCP server named site with an address pool, and changes only
// entries of cluster crucible-test. It runs the script and Apply in turn, and
// checks that each leaves the router as the other would.
func TestOnARouter(t *testing.T) {
	raw := os.Getenv("ROUTEROS_TEST_URL")
	if raw == "" {
		t.Skip("ROUTEROS_TEST_URL isn't set")
	}
	g := NewWithT(t)
	ctx := context.Background()
	base, err := url.Parse(raw)
	g.Expect(err).NotTo(HaveOccurred())
	password, _ := base.User.Password()
	client := &Client{Base: &url.URL{Scheme: base.Scheme, Host: base.Host}, User: base.User.Username(),
		Password: password, HTTP: http.DefaultClient}
	o := Owner{Cluster: "crucible-test", Resource: device}
	// A domain of its own: RouterOS refuses a second record with the same
	// name and address, even another cluster's.
	want := func() Want {
		w := want()
		w.Domain = "crucible-test.example"
		return w
	}
	g.Expect(client.Version(ctx)).To(HavePrefix("7."))

	run := func(w Want) {
		entries, err := Entries(o, w)
		g.Expect(err).NotTo(HaveOccurred())
		script := Script(o, w, entries)
		var out map[string]string
		// as-string waits for the script to end, and returns what it printed.
		g.Expect(client.do(ctx, http.MethodPost, "/execute", map[string]string{"script": script, "as-string": ""}, &out)).
			To(Succeed(), script)
		// A script that fails says so in what it returns, not its status.
		g.Expect(out["ret"]).NotTo(Or(ContainSubstring("failure"), ContainSubstring("error")), script)
	}
	settled := func(w Want) {
		changes, err := Apply(ctx, client, o, w)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(changes).To(BeEmpty())
	}

	t.Cleanup(func() { _, _ = Apply(ctx, client, o, Want{Server: server}) })
	_, err = Apply(ctx, client, o, Want{Server: server})
	g.Expect(err).NotTo(HaveOccurred())
	admin := map[string]string{fieldName: "admin.site.example.com", fType: "A", fieldAddress: "10.9.0.250",
		fCommnt: "the administrator's"}
	g.Expect(client.do(ctx, http.MethodPut, pathDNS, admin, nil)).To(Succeed())
	t.Cleanup(func() {
		found, _ := client.list(ctx, pathDNS+query("comment", admin[fCommnt]))
		for _, f := range found {
			_ = client.do(ctx, http.MethodDelete, pathDNS+"/"+f[".id"], nil, nil)
		}
	})

	// The script makes what Apply would, and again changes nothing.
	run(want())
	settled(want())
	run(want())
	settled(want())

	// Apply changes it, and the script takes the change back out.
	w := want()
	w.Leases = w.Leases[:1]
	w.BootServer = nil
	_, err = Apply(ctx, client, o, want())
	g.Expect(err).NotTo(HaveOccurred())
	run(w)
	settled(w)

	// The administrator's entry is still there.
	found, err := client.list(ctx, pathDNS+query("comment", admin[fCommnt]))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(found).To(HaveLen(1))
}
