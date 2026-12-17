package redfish

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

// bmc is one with a machine on each path, and what it was told.
type bmc struct {
	systems map[string]string
	said    []string
	// offAfter is how many more times a machine that was turned off is On.
	offAfter int
}

const (
	path  = "/redfish/v1/Systems/1"
	reset = path + "/Actions/ComputerSystem.Reset"
)

func one(power, boot, types string) map[string]string {
	return map[string]string{path: fmt.Sprintf(`{"SerialNumber": "S1", "SKU": "TAG1", "PowerState": %q, "Boot": {%s},
		"Actions": {"#ComputerSystem.Reset": {"target": %q %s}}}`, power, boot, reset, types)}
}

func (b *bmc) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if user, password, _ := r.BasicAuth(); user != "admin" || password != "secret" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodGet {
		body, _ := io.ReadAll(r.Body)
		b.said = append(b.said, strings.TrimSpace(r.Method+" "+r.URL.Path+" "+string(body)+" "+r.Header.Get("If-Match")))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/redfish/v1/Systems" {
		members := []link{}
		for path := range b.systems {
			members = append(members, link{path})
		}
		slices.SortFunc(members, func(a, b link) int { return strings.Compare(a.ID, b.ID) })
		_ = json.NewEncoder(w).Encode(map[string]any{"Members": members})
		return
	}
	s, ok := b.systems[r.URL.Path]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if slices.ContainsFunc(b.said, func(s string) bool { return strings.Contains(s, "ForceOff") }) {
		if b.offAfter--; b.offAfter < 0 {
			s = strings.Replace(s, `"On"`, `"Off"`, 1)
		}
	}
	w.Header().Set("ETag", `"7"`)
	_, _ = io.WriteString(w, s)
}

func (b *bmc) serve(t *testing.T, g *WithT) *Client {
	server := httptest.NewTLSServer(b)
	t.Cleanup(server.Close)
	certificate, err := Fingerprint(t.Context(), server.URL)
	g.Expect(err).NotTo(HaveOccurred())
	c, err := New(server.URL, "admin", "secret", certificate)
	g.Expect(err).NotTo(HaveOccurred())
	c.poll = time.Millisecond
	return c
}

func TestStart(t *testing.T) {
	const (
		types = `, "ResetType@Redfish.AllowableValues": `
		boots = `"BootSourceOverrideTarget@Redfish.AllowableValues": `
	)
	post := func(how string) string { return fmt.Sprintf(`POST %s {"ResetType":%q}`, reset, how) }
	patch := func(boot string) string { return "PATCH " + path + ` {"Boot":{` + boot + `}} "7"` }
	for name, c := range map[string]struct {
		systems map[string]string
		network bool
		want    []string
		err     string
	}{
		"off":              {systems: one("Off", "", types+`["On", "ForceRestart"]`), want: []string{post("On")}},
		"on":               {systems: one("On", "", types+`["On", "ForceRestart"]`), want: []string{post("ForceRestart")}},
		"it says nothing":  {systems: one("On", "", ""), want: []string{post("ForceRestart")}},
		"it cycles":        {systems: one("On", "", types+`["On", "PowerCycle"]`), want: []string{post("PowerCycle")}},
		"only off and on":  {systems: one("On", "", types+`["On", "ForceOff"]`), want: []string{post("ForceOff"), post("On")}},
		"it can't":         {systems: one("On", "", types+`["On"]`), err: "can't restart"},
		"it has no action": {systems: map[string]string{path: `{"SerialNumber": "S1"}`}, err: "no way to reset"},
		"as an action info": {
			systems: func() map[string]string {
				s := one("On", "", `, "@Redfish.ActionInfo": "/redfish/v1/info"`)
				s["/redfish/v1/info"] = `{"Parameters": [{"Name": "ResetType", "AllowableValues": ["PowerCycle"]}]}`
				return s
			}(),
			want: []string{post("PowerCycle")},
		},
		"from the network": {
			systems: one("On", boots+`["Hdd", "Pxe", "UefiHttp"], "BootSourceOverrideMode": "Legacy"`, ""), network: true,
			want: []string{
				patch(`"BootSourceOverrideEnabled":"Once","BootSourceOverrideMode":"UEFI","BootSourceOverrideTarget":"UefiHttp"`),
				post("ForceRestart"),
			},
		},
		"with PXE": {
			systems: one("Off", boots+`["Hdd", "Pxe"]`, ""), network: true,
			want: []string{patch(`"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"Pxe"`), post("On")},
		},
		"it has no network boot": {systems: one("On", boots+`["Hdd"]`, ""), network: true, err: "boot from the network"},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			b := &bmc{systems: c.systems, offAfter: 3}
			client := b.serve(t, g)
			// The action info is no machine.
			s := &System{client: client, path: path}
			var err error
			s.etag, err = client.get(t.Context(), path, &s.data)
			g.Expect(err).NotTo(HaveOccurred())
			s.Off = s.data.PowerState == "Off"
			err = s.Start(t.Context(), c.network)
			if c.err != "" {
				g.Expect(err).To(MatchError(ContainSubstring(c.err)))
			} else {
				g.Expect(err).NotTo(HaveOccurred())
			}
			g.Expect(b.said).To(Equal(c.want))
		})
	}
}

func TestItHasToBeTheRightMachine(t *testing.T) {
	g := NewWithT(t)
	b := &bmc{systems: one("Off", "", "")}
	c := b.serve(t, g)
	for serial, ok := range map[string]bool{"S1": true, "TAG1": true, " S1 ": true, "": true, "S2": false, "s1": false} {
		s, err := c.System(t.Context(), serial)
		if ok {
			g.Expect(err).NotTo(HaveOccurred(), serial)
			g.Expect(s.Off).To(BeTrue())
		} else {
			g.Expect(err).To(MatchError(ContainSubstring("isn't this machine's")), serial)
		}
	}
	b.systems[path] = `{"SerialNumber": " "}`
	_, err := c.System(t.Context(), "S1")
	g.Expect(err).NotTo(HaveOccurred(), "it doesn't say")

	b.systems = map[string]string{"/a": `{"SerialNumber": "A"}`, "/b": `{"SerialNumber": "B"}`, "/c": `{}`}
	s, err := c.System(t.Context(), "B")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(s.path).To(Equal("/b"))
	for _, serial := range []string{"", "D"} {
		_, err = c.System(t.Context(), serial)
		g.Expect(err).To(HaveOccurred(), "it can't tell which")
	}
}

func TestThePasswordGoesNowhereElse(t *testing.T) {
	g := NewWithT(t)
	asked := 0
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
	defer other.Close()
	b := &bmc{systems: map[string]string{}}
	c := b.serve(t, g)

	for _, link := range []string{other.URL, strings.TrimPrefix(other.URL, "https:"), "redfish", ""} {
		_, err := c.get(t.Context(), link, nil)
		g.Expect(err).To(MatchError(ContainSubstring("somewhere else")), link)
	}
	// Another certificate at the same address.
	pinned, err := New(other.URL, "admin", "secret", strings.Repeat("00", 32))
	g.Expect(err).NotTo(HaveOccurred())
	_, err = pinned.System(t.Context(), "S1")
	g.Expect(err).To(MatchError(ErrCertificate))
	g.Expect(asked).To(BeZero())

	redirects := httptest.NewTLSServer(http.RedirectHandler(other.URL, http.StatusTemporaryRedirect))
	defer redirects.Close()
	certificate, err := Fingerprint(t.Context(), redirects.URL)
	g.Expect(err).NotTo(HaveOccurred())
	pinned, err = New(redirects.URL, "admin", "secret", certificate)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = pinned.System(t.Context(), "S1")
	g.Expect(err).To(MatchError(ContainSubstring("307")))
	g.Expect(asked).To(BeZero())

	c.password = "wrong"
	_, err = c.System(t.Context(), "S1")
	g.Expect(err).To(MatchError(ContainSubstring("refuses")))
	for _, address := range []string{"http://bmc", "bmc", "https://", "https://a:b@bmc", "https://bmc/x", "https://bmc?x"} {
		_, err := New(address, "", "", certificate)
		g.Expect(err).To(HaveOccurred(), address)
	}
}

func TestErrorsAreTheSameEachTime(t *testing.T) {
	g := NewWithT(t)
	server := httptest.NewTLSServer(nil)
	address := server.URL
	server.Close()
	_, first := Fingerprint(t.Context(), address)
	_, second := Fingerprint(t.Context(), address)
	g.Expect(first).To(MatchError(ContainSubstring("can't reach it")))
	g.Expect(first.Error()).To(Equal(second.Error()))
	g.Expect(first.Error()).NotTo(ContainSubstring("127.0.0.1"))
}
