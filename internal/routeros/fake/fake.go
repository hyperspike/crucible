// Package fake is an in-memory RouterOS REST API, enough of it for crucible's
// tests: menus of entries that can be listed, added, set and removed.
package fake

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
)

// Router is a RouterOS REST API. Its menus start empty, except for what's
// put in Menus.
type Router struct {
	User, Password string

	mu sync.Mutex
	// Menus are the entries by menu, such as /ip/dns/static.
	Menus map[string][]map[string]string
	next  int
}

// New is a router with one DHCP server, site, whose pool is site-pool.
func New(user, password string) *Router {
	return &Router{User: user, Password: password, Menus: map[string][]map[string]string{
		"/ip/dhcp-server": {{".id": "*1", "name": "site", "address-pool": "site-pool", "interface": "ether2"}},
	}, next: 100}
}

// Entries is a copy of a menu's entries.
func (r *Router) Entries(menu string) []map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]map[string]string, 0, len(r.Menus[menu]))
	for _, e := range r.Menus[menu] {
		out = append(out, maps.Clone(e))
	}
	return out
}

// Add puts an entry in a menu, as an administrator would.
func (r *Router) Add(menu string, fields map[string]string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.add(menu, fields)
}

func (r *Router) add(menu string, fields map[string]string) string {
	r.next++
	e := maps.Clone(fields)
	e[".id"] = fmt.Sprintf("*%X", r.next)
	if r.Menus == nil {
		r.Menus = map[string][]map[string]string{}
	}
	r.Menus[menu] = append(r.Menus[menu], e)
	return e[".id"]
}

func fail(w http.ResponseWriter, code int, detail string) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": code, "message": http.StatusText(code), "detail": detail})
}

func (r *Router) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if user, password, ok := req.BasicAuth(); !ok || user != r.User || password != r.Password {
		fail(w, http.StatusUnauthorized, "")
		return
	}
	path, ok := strings.CutPrefix(req.URL.Path, "/rest")
	if !ok {
		fail(w, http.StatusNotFound, "no such command")
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if path == "/system/resource" && req.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]string{"version": "7.25.3 (stable)"})
		return
	}
	menu, id := path, ""
	if i := strings.LastIndex(path, "/"); i >= 0 && strings.HasPrefix(path[i+1:], "*") {
		menu, id = path[:i], path[i+1:]
	}
	index := -1
	for i, e := range r.Menus[menu] {
		if id != "" && e[".id"] == id {
			index = i
		}
	}
	if id != "" && index < 0 {
		fail(w, http.StatusNotFound, "no such item")
		return
	}
	switch {
	case req.Method == http.MethodGet && id == "":
		out := []map[string]string{}
		for _, e := range r.Menus[menu] {
			match := true
			for k, v := range req.URL.Query() {
				match = match && e[k] == v[0]
			}
			if match {
				out = append(out, e)
			}
		}
		_ = json.NewEncoder(w).Encode(out)
	case req.Method == http.MethodPut && id == "":
		var fields map[string]string
		if err := json.NewDecoder(req.Body).Decode(&fields); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		if menu == "/ip/dhcp-server/lease" {
			for _, e := range r.Menus[menu] {
				if strings.EqualFold(e["mac-address"], fields["mac-address"]) && e["server"] == fields["server"] {
					fail(w, http.StatusBadRequest, "failure: already have static lease for this client")
					return
				}
			}
		}
		r.add(menu, fields)
		_ = json.NewEncoder(w).Encode(r.Menus[menu][len(r.Menus[menu])-1])
	case req.Method == http.MethodPatch:
		var fields map[string]string
		if err := json.NewDecoder(req.Body).Decode(&fields); err != nil {
			fail(w, http.StatusBadRequest, err.Error())
			return
		}
		maps.Copy(r.Menus[menu][index], fields)
		_ = json.NewEncoder(w).Encode(r.Menus[menu][index])
	case req.Method == http.MethodDelete:
		r.Menus[menu] = append(r.Menus[menu][:index], r.Menus[menu][index+1:]...)
		w.WriteHeader(http.StatusNoContent)
	default:
		fail(w, http.StatusBadRequest, "no such command")
	}
}
