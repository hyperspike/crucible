package netboot

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
)

// InstallerPath is where the installer kernel is served. The installer finds
// the rest of the server from it, so it's a fixed part of the protocol.
const InstallerPath = "/images/installer.efi"

// The files of a release that a machine fetches, by the name `make
// node-image` gives them. Nothing else in the directory is served.
var imageFiles = []string{"installer.signed.efi", "kernel.signed.efi", "root.erofs"}

// The files a machine fetches about itself: which disk to install on, and its
// machine config.
var machineFiles = []string{"disk.json", "machine.json"}

// Handler serves a release's files under /images/, from the directory the node
// image was built into, and each machine's files from
// <machines>/<its MAC address>/.
//
// A machine is only known by its MAC, which anyone can claim, and nothing is
// encrypted. So until machines prove who they are, a machine config with
// secrets in it must only be served on a network where that's acceptable.
func Handler(dir, machines string, log *slog.Logger) (http.Handler, error) {
	mux := http.NewServeMux()
	for _, name := range imageFiles {
		path := filepath.Join(dir, name)
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("node image: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("node image: %s isn't a file", path)
		}
		// ServeFile handles HEAD, which the firmware sends first to learn
		// the size, and ranges, so a cut-off download can resume.
		served := "/images/" + name
		if name == "installer.signed.efi" {
			served = InstallerPath
		}
		mux.HandleFunc("GET "+served, func(w http.ResponseWriter, r *http.Request) {
			log.Info("serving", "file", name, "method", r.Method, "to", r.RemoteAddr)
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeFile(w, r, path)
		})
	}
	mux.HandleFunc("GET /machines/{mac}/{file}", func(w http.ResponseWriter, r *http.Request) {
		// Written out again from its parsed form, the MAC can't be a path.
		mac, err := net.ParseMAC(r.PathValue("mac"))
		file := r.PathValue("file")
		if err != nil || !slices.Contains(machineFiles, file) {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(machines, mac.String(), file)
		contents, err := os.ReadFile(path)
		if err != nil {
			log.Error("a machine asked for a file", "mac", mac.String(), "file", file, "error", err)
			http.NotFound(w, r)
			return
		}
		log.Info("serving", "file", file, "to", r.RemoteAddr, "mac", mac.String())
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(contents)
	})
	return mux, nil
}
