package netboot

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"
	. "github.com/onsi/gomega"
)

const installerURL = "http://10.9.0.2/images/installer.efi"

// What OVMF sends when it tries HTTP Boot.
func discover(g Gomega, class string, arch iana.Arch, mods ...dhcpv4.Modifier) *dhcpv4.DHCPv4 {
	mac := net.HardwareAddr{0x52, 0x54, 0, 9, 0, 1}
	req, err := dhcpv4.NewDiscovery(mac, append([]dhcpv4.Modifier{
		dhcpv4.WithOption(dhcpv4.OptClassIdentifier(class)),
		dhcpv4.WithOption(dhcpv4.OptClientArch(arch)),
	}, mods...)...)
	g.Expect(err).NotTo(HaveOccurred())
	return req
}

func proxy(g Gomega) *ProxyDHCP {
	u, err := url.Parse(installerURL)
	g.Expect(err).NotTo(HaveOccurred())
	return &ProxyDHCP{Address: netip.MustParseAddr("10.9.0.2"), Installer: u, Log: slog.New(slog.DiscardHandler)}
}

func TestProxyDHCPOffersOnlyTheInstaller(t *testing.T) {
	g := NewWithT(t)
	req := discover(g, "HTTPClient:Arch:00016:UNDI:003001", iana.EFI_X86_64_HTTP)
	reply, err := proxy(g).Reply(req)
	g.Expect(err).NotTo(HaveOccurred())

	// Read it back as the firmware would.
	reply, err = dhcpv4.FromBytes(reply.ToBytes())
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reply.MessageType()).To(Equal(dhcpv4.MessageTypeOffer))
	g.Expect(reply.TransactionID).To(Equal(req.TransactionID))
	g.Expect(reply.ClientHWAddr).To(Equal(req.ClientHWAddr))
	g.Expect(reply.ClassIdentifier()).To(Equal("HTTPClient"))
	g.Expect(reply.BootFileNameOption()).To(Equal(installerURL))
	g.Expect(reply.ServerIdentifier().String()).To(Equal("10.9.0.2"))
	g.Expect(reply.IsBroadcast()).To(BeTrue())

	// Anything that looks like a lease would compete with the site's server.
	g.Expect(reply.YourIPAddr.IsUnspecified()).To(BeTrue())
	for _, o := range []dhcpv4.OptionCode{
		dhcpv4.OptionIPAddressLeaseTime, dhcpv4.OptionSubnetMask, dhcpv4.OptionRouter, dhcpv4.OptionDomainNameServer,
	} {
		g.Expect(reply.Options.Has(o)).To(BeFalse(), o.String())
	}
}

func TestProxyDHCPKeepsTheRelay(t *testing.T) {
	g := NewWithT(t)
	relay := net.IPv4(10, 8, 0, 1)
	req := discover(g, "HTTPClient", iana.EFI_X86_64_HTTP, dhcpv4.WithGatewayIP(relay))
	reply, err := proxy(g).Reply(req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reply.GatewayIPAddr.Equal(relay)).To(BeTrue())
}

func TestProxyDHCPLeavesOthersAlone(t *testing.T) {
	g := NewWithT(t)
	for name, req := range map[string]*dhcpv4.DHCPv4{
		"an ordinary client": discover(g, "systemd-networkd", iana.EFI_X86_64_HTTP),
		"no vendor class":    discover(g, "", iana.EFI_X86_64_HTTP),
		"a PXE client":       discover(g, "PXEClient:Arch:00007:UNDI:003001", iana.EFI_X86_64),
		"an arm64 machine":   discover(g, "HTTPClient:Arch:00019:UNDI:003001", iana.EFI_ARM64_HTTP),
		"a request for a lease": discover(g, "HTTPClient:Arch:00016", iana.EFI_X86_64_HTTP,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeRequest)),
	} {
		reply, err := proxy(g).Reply(req)
		g.Expect(err).NotTo(HaveOccurred(), name)
		g.Expect(reply).To(BeNil(), name)
	}
}

func TestHandler(t *testing.T) {
	g := NewWithT(t)
	dir := t.TempDir()
	_, err := Handler(dir, dir, slog.New(slog.DiscardHandler))
	g.Expect(err).To(MatchError(os.ErrNotExist), "a release with files missing")

	for _, name := range append([]string{"db.key"}, imageFiles...) {
		g.Expect(os.WriteFile(filepath.Join(dir, name), []byte("contents of "+name), 0o600)).To(Succeed())
	}
	h, err := Handler(dir, dir, slog.New(slog.DiscardHandler))
	g.Expect(err).NotTo(HaveOccurred())
	do := func(method, path, byteRange string) (int, string, http.Header) {
		r := httptest.NewRequest(method, path, nil)
		if byteRange != "" {
			r.Header.Set("Range", byteRange)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		body, err := io.ReadAll(w.Result().Body)
		g.Expect(err).NotTo(HaveOccurred())
		return w.Code, string(body), w.Header()
	}

	code, body, _ := do(http.MethodGet, InstallerPath, "")
	g.Expect(code).To(Equal(http.StatusOK))
	g.Expect(body).To(Equal("contents of installer.signed.efi"))

	code, _, header := do(http.MethodHead, InstallerPath, "")
	g.Expect(code).To(Equal(http.StatusOK))
	g.Expect(header.Get("Content-Length")).To(Equal("32"))

	code, body, _ = do(http.MethodGet, "/images/root.erofs", "bytes=12-")
	g.Expect(code).To(Equal(http.StatusPartialContent))
	g.Expect(body).To(Equal("root.erofs"))

	mac := "52:54:00:09:00:01"
	g.Expect(os.Mkdir(filepath.Join(dir, mac), 0o700)).To(Succeed())
	for _, name := range []string{"disk.json", "notes"} {
		g.Expect(os.WriteFile(filepath.Join(dir, mac, name), []byte("contents of "+name), 0o600)).To(Succeed())
	}
	code, body, _ = do(http.MethodGet, "/machines/52:54:00:09:00:01/disk.json", "")
	g.Expect(code).To(Equal(http.StatusOK))
	g.Expect(body).To(Equal("contents of disk.json"))

	for _, path := range []string{
		"/machines/" + mac + "/notes", "/machines/" + mac + "/machine.json", "/machines/52:54:00:09:00:02/disk.json",
		"/machines/%2e%2e/disk.json", "/machines/" + mac + "/..%2f..%2fdb.key",
		"/images/db.key", "/images/", "/", "/images/%2e%2e/db.key",
	} {
		code, body, _ = do(http.MethodGet, path, "")
		g.Expect(code).NotTo(Equal(http.StatusOK), path)
		g.Expect(body).NotTo(ContainSubstring("contents"), path)
	}
}
