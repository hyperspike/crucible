package netboot

import (
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
)

// InstallerPath is where Images serves the installer kernel.
const InstallerPath = "/images/installer.efi"

// The files of a release that a machine fetches, by the name `make
// node-image` gives them. Nothing else in the directory is served.
var imageFiles = []string{"installer.efi", "kernel.signed.efi", "root.erofs", "root.verity"}

// Images serves a release's files under /images/, from the directory the
// node image was built into.
func Images(dir string, log *slog.Logger) (http.Handler, error) {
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
		mux.HandleFunc("GET /images/"+name, func(w http.ResponseWriter, r *http.Request) {
			log.Info("serving", "file", name, "method", r.Method, "to", r.RemoteAddr)
			w.Header().Set("Content-Type", "application/octet-stream")
			http.ServeFile(w, r, path)
		})
	}
	return mux, nil
}
