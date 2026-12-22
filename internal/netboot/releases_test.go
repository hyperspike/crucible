package netboot

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/insomniacslk/dhcp/iana"
	. "github.com/onsi/gomega"
)

// writeRelease makes a `make node-image` output in dir, with a release.json
// for kernel unless it's "".
func writeRelease(g Gomega, dir, kernel string) {
	g.Expect(os.MkdirAll(dir, 0o750)).To(Succeed())
	for _, name := range imageFiles {
		g.Expect(os.WriteFile(filepath.Join(dir, name), []byte(kernel+" "+name), 0o600)).To(Succeed())
	}
	if kernel != "" {
		release := fmt.Sprintf(`{"version":"v-%s","kubernetes":"1.35.3","blocks":100,"root":%q,"kernel":%q}`,
			kernel[:4], strings.Repeat("e", 64), kernel)
		g.Expect(os.WriteFile(filepath.Join(dir, releaseFile), []byte(release), 0o600)).To(Succeed())
	}
}

func TestReleases(t *testing.T) {
	g := NewWithT(t)
	top, a, b := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	dir := t.TempDir()
	writeRelease(g, dir, top)
	writeRelease(g, filepath.Join(dir, "r2"), a)
	writeRelease(g, filepath.Join(dir, "r3"), b)
	g.Expect(os.MkdirAll(filepath.Join(dir, "notes"), 0o750)).To(Succeed())

	releases, err := Releases(dir)
	g.Expect(err).NotTo(HaveOccurred())
	kernels := make([]string, 0, len(releases))
	for _, r := range releases {
		kernels = append(kernels, r.Kernel)
	}
	g.Expect(kernels).To(Equal([]string{top, a, b}))
	g.Expect(releases[1].Dir).To(Equal(filepath.Join(dir, "r2")))
	g.Expect(releases[1].Kubernetes).To(Equal("1.35.3"))

	writeRelease(g, filepath.Join(dir, "again"), a)
	_, err = Releases(dir)
	g.Expect(err).To(MatchError(ContainSubstring("in both")))

	old := t.TempDir()
	writeRelease(g, old, "")
	releases, err = Releases(old)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(releases).To(BeEmpty(), "an image from before release.json is served only at the old paths")

	bad := t.TempDir()
	g.Expect(os.WriteFile(filepath.Join(bad, releaseFile), []byte(`{"kernel":"x"}`), 0o600)).To(Succeed())
	_, err = Releases(bad)
	g.Expect(err).To(HaveOccurred())
}

func TestHandlerServesEveryRelease(t *testing.T) {
	g := NewWithT(t)
	top, other := strings.Repeat("1", 64), strings.Repeat("2", 64)
	dir := t.TempDir()
	writeRelease(g, dir, top)
	writeRelease(g, filepath.Join(dir, "next"), other)
	h, err := Handler(dir, dir, slog.New(slog.DiscardHandler))
	g.Expect(err).NotTo(HaveOccurred())
	get := func(path string) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		body, err := io.ReadAll(w.Result().Body)
		g.Expect(err).NotTo(HaveOccurred())
		return w.Code, string(body)
	}
	for path, want := range map[string]string{
		InstallerPath:                         top + " installer.signed.efi",
		"/images/root.erofs":                  top + " root.erofs",
		ReleasePath(top, "kernel.signed.efi"): top + " kernel.signed.efi",
		ReleasePath(other, "installer.efi"):   other + " installer.signed.efi",
		ReleasePath(other, "root.erofs"):      other + " root.erofs",
	} {
		code, body := get(path)
		g.Expect(code).To(Equal(http.StatusOK), path)
		g.Expect(body).To(Equal(want), path)
	}
	code, body := get(ReleasePath(other, releaseFile))
	g.Expect(code).To(Equal(http.StatusOK))
	g.Expect(body).To(ContainSubstring(`"kernel":"` + other + `"`))
	for _, path := range []string{
		ReleasePath(other, "installer.signed.efi"), ReleasePath(other, "db.key"),
		ReleasePath(strings.Repeat("4", 64), "root.erofs"), "/images/next/root.erofs", "/images/" + other + "/",
	} {
		code, _ := get(path)
		g.Expect(code).To(Equal(http.StatusNotFound), path)
	}

	g.Expect(os.Remove(filepath.Join(dir, "next", "root.erofs"))).To(Succeed())
	_, err = Handler(dir, dir, slog.New(slog.DiscardHandler))
	g.Expect(err).To(MatchError(ContainSubstring("missing")), "a release with a file missing")
}

func TestAMachineGetsItsRelease(t *testing.T) {
	g := NewWithT(t)
	base, err := url.Parse(installerURL)
	g.Expect(err).NotTo(HaveOccurred())
	mine, theirs := net.HardwareAddr{0x52, 0x54, 0, 9, 0, 1}, net.HardwareAddr{0x52, 0x54, 0, 9, 0, 2}
	have, missing := strings.Repeat("2", 64), strings.Repeat("9", 64)
	names := map[string]string{mine.String(): have}
	var lookup error
	release := func(mac net.HardwareAddr) (string, error) { return names[mac.String()], lookup }
	var warned []string
	pick := installers(base, map[string]bool{have: true}, release, func(msg string, _ ...any) {
		warned = append(warned, msg)
	})

	g.Expect(pick(mine).String()).To(Equal("http://10.9.0.2" + ReleasePath(have, "installer.efi")))
	g.Expect(pick(theirs).String()).To(Equal(installerURL))
	names[mine.String()] = missing
	g.Expect(pick(mine).String()).To(Equal(installerURL), "a release this server doesn't have")
	lookup = errors.New("no API server")
	g.Expect(pick(theirs).String()).To(Equal(installerURL))
	g.Expect(warned).To(HaveLen(2))
	g.Expect(base.String()).To(Equal(installerURL), "the default is left as it was")

	// Both kinds of DHCP give it.
	names[mine.String()], lookup = have, nil
	p := proxy(g)
	p.InstallerFor = pick
	reply, err := p.Reply(discover(g, "HTTPClient:Arch:00016:UNDI:003001", iana.EFI_X86_64_HTTP))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reply.BootFileNameOption()).To(HaveSuffix(ReleasePath(have, "installer.efi")))
	d := &DHCP{Installer: base, InstallerFor: pick}
	g.Expect(d.installer(mine).Path).To(Equal(ReleasePath(have, "installer.efi")))
	g.Expect((&DHCP{Installer: base}).installer(mine).Path).To(Equal(InstallerPath))
}
