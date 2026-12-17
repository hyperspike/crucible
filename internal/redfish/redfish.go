// Package redfish turns machines on and restarts them through their BMCs, with
// as little of DMTF's Redfish (DSP0266) as that takes.
package redfish

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	// Some BMCs take seconds for each answer.
	requestTimeout = 20 * time.Second
	maxAnswer      = 1 << 20
	maxSystems     = 32
	// How long a machine may take to turn off.
	offTimeout = 30 * time.Second
)

// ErrCertificate is returned if the BMC has another certificate than it should.
var ErrCertificate = errors.New("it has another certificate than before; if that's right, " +
	"set certificateSHA256 to the new one's")

// Client talks to one BMC.
type Client struct {
	base               *url.URL
	username, password string
	http               *http.Client
	// poll is how often to look whether a machine is off yet.
	poll time.Duration
}

// New returns a client of the BMC at an https:// address, which has to have the
// certificate with this SHA-256, in hex. Nothing else about the certificate
// counts: most BMCs made theirs themselves.
func New(address, username, password, certificate string) (*Client, error) {
	base, err := parse(address)
	if err != nil {
		return nil, err
	}
	if certificate == "" {
		return nil, errors.New("its certificate isn't known")
	}
	config := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // VerifyConnection does it.
		VerifyConnection: func(s tls.ConnectionState) error {
			if !strings.EqualFold(fingerprint(s), certificate) {
				return ErrCertificate
			}
			return nil
		},
	}
	return &Client{
		base: base, username: username, password: password, poll: time.Second,
		http: &http.Client{
			Timeout: requestTimeout,
			// No proxy: it's on the site's own network. And no connection is
			// kept, as BMCs have few to give.
			Transport:     &http.Transport{TLSClientConfig: config, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Fingerprint returns the SHA-256 of the certificate that a BMC has now, in
// hex. It sends it nothing.
func Fingerprint(ctx context.Context, address string) (string, error) {
	base, err := parse(address)
	if err != nil {
		return "", err
	}
	host := base.Host
	if base.Port() == "" {
		host = net.JoinHostPort(base.Hostname(), "443")
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec // It's only looked at.
	conn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return "", plain(err)
	}
	defer func() { _ = conn.Close() }()
	return fingerprint(conn.(*tls.Conn).ConnectionState()), nil
}

func parse(address string) (*url.URL, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return nil, errors.New("its address isn't https:// and a host")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

func fingerprint(s tls.ConnectionState) string {
	if len(s.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(s.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

// System is a machine that a BMC controls.
type System struct {
	// Off says that its power is off.
	Off bool

	client *Client
	path   string
	etag   string
	data   system
}

type link struct {
	ID string `json:"@odata.id"`
}

type system struct {
	SerialNumber string `json:"SerialNumber"`
	// SKU is the service tag on Dell's machines, which is what their firmware
	// gives the OS for a serial number.
	SKU        string `json:"SKU"`
	PowerState string `json:"PowerState"`
	Boot       struct {
		Mode    *string  `json:"BootSourceOverrideMode"`
		Targets []string `json:"BootSourceOverrideTarget@Redfish.AllowableValues"`
	} `json:"Boot"`
	Actions struct {
		Reset struct {
			Target string   `json:"target"`
			Types  []string `json:"ResetType@Redfish.AllowableValues"`
			Info   string   `json:"@Redfish.ActionInfo"`
		} `json:"#ComputerSystem.Reset"`
	} `json:"Actions"`
}

// System finds the machine with a serial number. A BMC with one machine that
// has none is taken to be the right one, and so is any with one machine if the
// serial number isn't known.
func (c *Client) System(ctx context.Context, serial string) (*System, error) {
	var all struct {
		Members []link `json:"Members"`
	}
	if _, err := c.get(ctx, "/redfish/v1/Systems", &all); err != nil {
		return nil, err
	}
	if len(all.Members) == 0 || len(all.Members) > maxSystems {
		return nil, fmt.Errorf("it has %d machines", len(all.Members))
	}
	serial = strings.TrimSpace(serial)
	var others []string
	for _, m := range all.Members {
		s := &System{client: c, path: m.ID}
		var err error
		if s.etag, err = c.get(ctx, m.ID, &s.data); err != nil {
			return nil, err
		}
		s.Off = s.data.PowerState == "Off"
		var has []string
		for _, n := range []string{s.data.SerialNumber, s.data.SKU} {
			if n = strings.TrimSpace(n); n != "" {
				has = append(has, n)
			}
		}
		unsure := len(has) == 0 || serial == ""
		if slices.Contains(has, serial) || len(all.Members) == 1 && unsure {
			return s, nil
		}
		others = append(others, has...)
	}
	return nil, fmt.Errorf("it isn't this machine's: it has the serial number %q, and not %q", others, serial)
}

// Start turns the machine on, or restarts it if it's on, without asking its OS.
// With network, it boots from the network, once.
func (s *System) Start(ctx context.Context, network bool) error {
	types, err := s.resetTypes(ctx)
	if err != nil {
		return err
	}
	if network {
		if err := s.bootNetwork(ctx); err != nil {
			return fmt.Errorf("set it to boot from the network: %w", err)
		}
	}
	can := func(t string) bool { return len(types) == 0 || slices.Contains(types, t) }
	switch {
	case s.Off:
		return s.reset(ctx, "On")
	case can("ForceRestart"):
		return s.reset(ctx, "ForceRestart")
	case can("PowerCycle"):
		return s.reset(ctx, "PowerCycle")
	case !can("ForceOff"):
		return fmt.Errorf("it can't restart the machine, only %v", types)
	}
	if err := s.reset(ctx, "ForceOff"); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, offTimeout)
	defer cancel()
	for {
		var now system
		if _, err := s.client.get(ctx, s.path, &now); err != nil {
			return err
		}
		if now.PowerState == "Off" {
			return s.reset(ctx, "On")
		}
		select {
		case <-ctx.Done():
			return errors.New("the machine doesn't turn off")
		case <-time.After(s.client.poll):
		}
	}
}

// resetTypes returns the ways to reset it, or none if the BMC doesn't say.
func (s *System) resetTypes(ctx context.Context) ([]string, error) {
	reset := s.data.Actions.Reset
	if len(reset.Types) > 0 || reset.Info == "" {
		return reset.Types, nil
	}
	var info struct {
		Parameters []struct {
			Name   string   `json:"Name"`
			Values []string `json:"AllowableValues"`
		} `json:"Parameters"`
	}
	if _, err := s.client.get(ctx, reset.Info, &info); err != nil {
		return nil, err
	}
	for _, p := range info.Parameters {
		if p.Name == "ResetType" {
			return p.Values, nil
		}
	}
	return nil, nil
}

func (s *System) reset(ctx context.Context, how string) error {
	target := s.data.Actions.Reset.Target
	if target == "" {
		return errors.New("it has no way to reset the machine")
	}
	_, err := s.client.do(ctx, http.MethodPost, target, "", map[string]string{"ResetType": how}, nil)
	return err
}

func (s *System) bootNetwork(ctx context.Context) error {
	// HTTP Boot first: PXE needs the site to serve TFTP too.
	target := ""
	for _, t := range []string{"UefiHttp", "Pxe"} {
		if slices.Contains(s.data.Boot.Targets, t) {
			target = t
			break
		}
	}
	if target == "" {
		return fmt.Errorf("it only knows %v", s.data.Boot.Targets)
	}
	boot := map[string]string{"BootSourceOverrideEnabled": "Once", "BootSourceOverrideTarget": target}
	if s.data.Boot.Mode != nil {
		boot["BootSourceOverrideMode"] = "UEFI"
	}
	_, err := s.client.do(ctx, http.MethodPatch, s.path, s.etag, map[string]any{"Boot": boot}, nil)
	return err
}

func (c *Client) get(ctx context.Context, path string, into any) (string, error) {
	return c.do(ctx, http.MethodGet, path, "", nil, into)
}

// do returns the answer's ETag. Some BMCs want it back with a change.
func (c *Client) do(ctx context.Context, method, path, etag string, body, into any) (string, error) {
	// The password only goes to the BMC itself, whatever it links to.
	at, err := url.Parse(path)
	if err != nil || at.IsAbs() || at.Host != "" || !strings.HasPrefix(at.Path, "/") {
		return "", errors.New("it links to somewhere else")
	}
	var content io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return "", err
		}
		content = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.ResolveReference(at).String(), content)
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OData-Version", "4.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		req.Header.Set("If-Match", etag)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", plain(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", errors.New("it refuses the username or password")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return "", fmt.Errorf("%s %s: %d", method, at.Path, resp.StatusCode)
	}
	if into != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(into); err != nil {
			return "", fmt.Errorf("%s %s: that's not Redfish", method, at.Path)
		}
	}
	return resp.Header.Get("ETag"), nil
}

// plain leaves out what differs each time, such as ports: errors end up in a
// Machine's status, and changing that for nothing wakes whoever watches it.
func plain(err error) error {
	if errors.Is(err, ErrCertificate) {
		return ErrCertificate
	}
	var timeout net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("it doesn't answer")
	}
	if op, ok := errors.AsType[*net.OpError](err); ok {
		return fmt.Errorf("can't reach it: %w", op.Err)
	}
	if u, ok := errors.AsType[*url.Error](err); ok {
		return u.Err
	}
	return err
}
