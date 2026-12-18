package routeros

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
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Client is RouterOS v7's REST API.
type Client struct {
	// Base is the router's address, such as https://10.0.0.1.
	Base           *url.URL
	User, Password string
	HTTP           *http.Client
}

// requestTimeout bounds each request to the router.
const requestTimeout = 30 * time.Second

// New is a client of the router at an https:// address. With a certificate,
// the SHA-256 of its DER in hex, the router must have that one, and nothing
// else about it counts: most routers made theirs themselves. Without one,
// the router's certificate must be from a CA the system trusts.
func New(address, user, password, certificate string) (*Client, error) {
	base, err := url.Parse(address)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		strings.Trim(base.Path, "/") != "" || base.RawQuery != "" {
		return nil, fmt.Errorf("address %q isn't https:// and a host", address)
	}
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if certificate != "" {
		config.InsecureSkipVerify = true //nolint:gosec // VerifyConnection does it.
		config.VerifyConnection = func(s tls.ConnectionState) error {
			if len(s.PeerCertificates) == 0 {
				return errors.New("the router sent no certificate")
			}
			sum := sha256.Sum256(s.PeerCertificates[0].Raw)
			if !strings.EqualFold(hex.EncodeToString(sum[:]), certificate) {
				return errors.New("the router's certificate isn't the one pinned")
			}
			return nil
		}
	}
	return &Client{
		Base: &url.URL{Scheme: base.Scheme, Host: base.Host}, User: user, Password: password,
		HTTP: &http.Client{
			Timeout: requestTimeout,
			// No proxy: it's on the site's own network.
			Transport:     &http.Transport{TLSClientConfig: config},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// restError is how RouterOS says what went wrong.
type restError struct {
	Error   int    `json:"error"`
	Message string `json:"message"`
	Detail  string `json:"detail"`
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	u := c.Base.JoinPath("/rest", path)
	if before, query, ok := strings.Cut(path, "?"); ok {
		u = c.Base.JoinPath("/rest", before)
		u.RawQuery = query
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reader)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.User, c.Password)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e restError
		if json.Unmarshal(raw, &e) == nil && e.Message != "" {
			return fmt.Errorf("%s %s: %d %s: %s", method, path, resp.StatusCode, e.Message, e.Detail)
		}
		return fmt.Errorf("%s %s: %s", method, path, resp.Status)
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// list returns a menu's entries; a query such as ?name=site picks some.
func (c *Client) list(ctx context.Context, path string) ([]map[string]string, error) {
	var entries []map[string]string
	return entries, c.do(ctx, http.MethodGet, path, nil, &entries)
}

// query picks a menu's entries by a field. RouterOS doesn't read + as a
// space, so spaces are %20.
func query(field, value string) string {
	return "?" + url.QueryEscape(field) + "=" + strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

// Version is the router's RouterOS version.
func (c *Client) Version(ctx context.Context) (string, error) {
	var r map[string]string
	if err := c.do(ctx, http.MethodGet, "/system/resource", nil, &r); err != nil {
		return "", err
	}
	return r["version"], nil
}

// entryID is RouterOS's ID of an entry, such as *1F.
var entryID = regexp.MustCompile(`^\*[0-9A-F]+$`)

// What a Change does.
const (
	OpAdd    = "add"
	OpSet    = "set"
	OpRemove = "remove"
)

// Change is one change to the router.
type Change struct {
	// Op is OpAdd, OpSet or OpRemove.
	Op   string
	Path string
	Key  string
	// ID is RouterOS's, of an entry that's set or removed.
	ID string
	// Fields are what's added or set.
	Fields map[string]string
}

func (c Change) String() string {
	return fmt.Sprintf("%s %s %s", c.Op, c.Path, c.Key)
}

// Apply makes the owner's entries on the router what it wants, and returns
// what it changed. It stops at the first change the router refuses.
func Apply(ctx context.Context, c *Client, o Owner, w Want) ([]Change, error) {
	if w.BootServer != nil && w.Pool == "" {
		servers, err := c.list(ctx, "/ip/dhcp-server"+query("name", w.Server))
		if err != nil {
			return nil, err
		}
		if len(servers) != 1 || servers[0]["address-pool"] == "" {
			return nil, fmt.Errorf("the router has no DHCP server %q with an address pool", w.Server)
		}
		w.Pool = servers[0]["address-pool"]
	}
	entries, err := Entries(o, w)
	if err != nil {
		return nil, err
	}
	existing := map[string][]map[string]string{}
	for _, path := range paths {
		if existing[path], err = c.list(ctx, path); err != nil {
			return nil, err
		}
	}
	changes := Plan(o, entries, existing)
	for i, ch := range changes {
		// RouterOS doesn't decode %2A, so the ID goes as it is, and must be
		// one.
		if ch.Op != OpAdd && !entryID.MatchString(ch.ID) {
			return changes[:i], fmt.Errorf("%s: the router gave it ID %q", ch, ch.ID)
		}
		switch ch.Op {
		case OpAdd:
			fields := maps.Clone(ch.Fields)
			fields["comment"] = o.comment(ch.Key)
			err = c.do(ctx, http.MethodPut, ch.Path, fields, nil)
		case OpSet:
			err = c.do(ctx, http.MethodPatch, ch.Path+"/"+ch.ID, ch.Fields, nil)
		case OpRemove:
			err = c.do(ctx, http.MethodDelete, ch.Path+"/"+ch.ID, nil, nil)
		}
		if err != nil {
			return changes[:i], fmt.Errorf("%s: %w", ch, err)
		}
	}
	return changes, nil
}

// Plan is the changes that make the owner's entries among existing, by
// menu, into entries. Entries without the owner's tags are left alone.
func Plan(o Owner, entries []Entry, existing map[string][]map[string]string) []Change {
	want := map[string]bool{}
	for _, e := range entries {
		want[e.Path+" "+e.Key] = true
	}
	var changes []Change
	have := map[string]map[string]string{}
	for _, path := range slices.Backward(paths) {
		for _, found := range existing[path] {
			key, ok := o.key(found["comment"])
			if !ok {
				continue
			}
			id := path + " " + key
			// A second entry with the same tags, as from a copy, goes too.
			if !want[id] || have[id] != nil {
				changes = append(changes, Change{Op: OpRemove, Path: path, Key: key, ID: found[".id"]})
				continue
			}
			have[id] = found
		}
	}
	for _, e := range entries {
		found := have[e.Path+" "+e.Key]
		if found == nil {
			changes = append(changes, Change{Op: OpAdd, Path: e.Path, Key: e.Key, Fields: e.Fields})
			continue
		}
		changed := map[string]string{}
		for k, v := range e.Fields {
			if !strings.EqualFold(found[k], v) {
				changed[k] = v
			}
		}
		if len(changed) > 0 {
			changes = append(changes, Change{Op: OpSet, Path: e.Path, Key: e.Key, ID: found[".id"], Fields: changed})
		}
	}
	return changes
}
