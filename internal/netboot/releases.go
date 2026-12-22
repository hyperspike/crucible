package netboot

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// releaseFile describes a release, as `make node-image` writes it next to
// the image.
const releaseFile = "release.json"

// hex64 is a SHA-256 in lower-case hex: a kernel's digest or a root's hash.
var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Release is one release in the directory of releases: a `make node-image`
// output with its release.json.
type Release struct {
	// Dir has its files.
	Dir string `json:"-"`
	// Version is for people.
	Version string `json:"version"`
	// Kubernetes is its kubelet's and kubeadm's version, without the v.
	Kubernetes string `json:"kubernetes"`
	// Blocks is the root's size, in 4 KiB blocks.
	Blocks int `json:"blocks"`
	// Root is the root's dm-verity hash.
	Root string `json:"root"`
	// Kernel is the signed kernel's Authenticode digest, which names the
	// release: its files are under /images/<kernel>/.
	Kernel string `json:"kernel"`
}

// ReleasePath is where a release's file is served.
func ReleasePath(kernel, name string) string {
	return "/images/" + kernel + "/" + name
}

// Releases reads the directory of releases: the release at its top, which
// blank machines are given, if it has a release.json, and one in each
// subdirectory that has one. A release named twice is refused, as which of
// the two a machine got would be chance.
func Releases(dir string) ([]Release, error) {
	var out []Release
	seen := map[string]string{}
	add := func(d string) error {
		raw, err := os.ReadFile(filepath.Join(d, releaseFile)) //nolint:gosec // the server's own directory
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		r := Release{Dir: d}
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("%s: %w", filepath.Join(d, releaseFile), err)
		}
		if !hex64.MatchString(r.Kernel) || !hex64.MatchString(r.Root) || r.Blocks <= 0 {
			return fmt.Errorf("%s: a release needs its kernel's digest, its root's hash and its blocks",
				filepath.Join(d, releaseFile))
		}
		if other, ok := seen[r.Kernel]; ok {
			return fmt.Errorf("release %s is in both %s and %s", r.Kernel, other, d)
		}
		seen[r.Kernel] = d
		out = append(out, r)
		return nil
	}
	if err := add(dir); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			if err := add(filepath.Join(dir, e.Name())); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// InstallerFor gives the URL of the installer a machine with a network
// card's address is to boot: its Machine's release's, if it names one this
// server has, or the default.
type InstallerFor func(mac net.HardwareAddr) *url.URL

// installers picks a machine's installer. release returns the kernel digest
// its Machine names, or "" for the default.
func installers(base *url.URL, served map[string]bool, release func(net.HardwareAddr) (string, error),
	log func(msg string, args ...any)) InstallerFor {
	return func(mac net.HardwareAddr) *url.URL {
		if release == nil {
			return base
		}
		kernel, err := release(mac)
		switch {
		case err != nil:
			log("can't look up which release this machine is to get, so it gets the default",
				"mac", mac.String(), "error", err)
		case kernel == "":
		case !served[kernel]:
			log("this machine's Machine names a release this server doesn't have, so it gets the default",
				"mac", mac.String(), "release", kernel)
		default:
			u := *base
			u.Path = ReleasePath(kernel, "installer.efi")
			return &u
		}
		return base
	}
}
