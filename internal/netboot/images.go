package netboot

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// InstallerPath is where the installer kernel is served. The installer finds
// the rest of the server from it, so it's a fixed part of the protocol.
const InstallerPath = "/images/installer.efi"

// The files of a release that a machine fetches, by the name `make
// node-image` gives them. Nothing else in the directory is served.
var imageFiles = []string{signedInstaller, signedKernel, rootFile}

// signedInstaller is the installer's file, served at InstallerPath.
const (
	signedInstaller = "installer.signed.efi"
	signedKernel    = "kernel.signed.efi"
	rootFile        = "root.erofs"
)

// machineFile is a machine's ID and .json. The ID is the SHA-256 of its TPM's
// endorsement key, in lower-case hex.
var machineFile = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)

// releaseFiles are what's served of each release in the directory of
// releases, under /images/<kernel digest>/, by the name they're served as.
var releaseFiles = map[string]string{
	"installer.efi": signedInstaller,
	signedKernel:    signedKernel,
	rootFile:        rootFile,
	releaseFile:     releaseFile,
}

// Handler serves a release's files under /images/, from the directory the node
// image was built into, and <machines>/<machine ID>.json, each machine's
// signed config (see pkg/machineconfig). Every release in the directory, the
// one at its top too, is also served under /images/<kernel digest>/, so
// nodes can fetch the one they're upgraded to, and a machine be given its
// Machine's (see Releases).
//
// The signature keeps a config from being changed, not from being read. A
// machine's ID is no secret and it doesn't prove yet that it's the one, so
// whoever asks gets the config, unencrypted.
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
		if name == signedInstaller {
			served = InstallerPath
		}
		mux.HandleFunc("GET "+served, func(w http.ResponseWriter, r *http.Request) {
			log.Info("serving", "file", name, "method", r.Method, "to", r.RemoteAddr)
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeFile(w, r, path)
		})
	}
	releases, err := Releases(dir)
	if err != nil {
		return nil, fmt.Errorf("node images: %w", err)
	}
	byKernel := map[string]Release{}
	for _, r := range releases {
		for _, name := range releaseFiles {
			path := filepath.Join(r.Dir, name)
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("release %s: %s is missing", r.Kernel, path)
			}
		}
		byKernel[r.Kernel] = r
	}
	mux.HandleFunc("GET /images/{kernel}/{file}", func(w http.ResponseWriter, r *http.Request) {
		release, ok := byKernel[r.PathValue("kernel")]
		name, known := releaseFiles[r.PathValue("file")]
		if !ok || !known {
			http.NotFound(w, r)
			return
		}
		log.Info("serving", "release", release.Kernel, "file", name, "method", r.Method, "to", r.RemoteAddr)
		if name == releaseFile {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
		http.ServeFile(w, r, filepath.Join(release.Dir, name))
	})
	mux.HandleFunc("GET /machines/{file}", func(w http.ResponseWriter, r *http.Request) {
		file := r.PathValue("file")
		if !machineFile.MatchString(file) {
			http.NotFound(w, r)
			return
		}
		// Before a machine is known, this line is where its ID is found.
		log := log.With("machine", strings.TrimSuffix(file, ".json"), "to", r.RemoteAddr)
		contents, err := os.ReadFile(filepath.Join(machines, file)) //nolint:gosec // machineFile allows no separators
		if err != nil {
			log.Error("no config for this machine", "error", err)
			http.NotFound(w, r)
			return
		}
		log.Info("serving a machine config")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(contents) //nolint:gosec // it's served as JSON, not HTML
	})
	return mux, nil
}
