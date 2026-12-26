package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
	"hyperspike.io/crucible/internal/netboot"
	"hyperspike.io/crucible/internal/site"
	"hyperspike.io/crucible/pkg/seed"
)

// bootFlags are the boot server's, which netboot and seed site share.
type bootFlags struct {
	server  *netboot.Server
	address string
	attest  attestFlags
	dhcp    dhcpFlags
}

// register adds the boot server's flags to fs. --secrets, --namespace,
// --restore and --seed-key are each command's own.
func (b *bootFlags) register(fs *flag.FlagSet) {
	s, a, d := b.server, &b.attest, &b.dhcp
	fs.StringVar(&s.Interface, "interface", "", "network interface the machines are on (required)")
	fs.StringVar(&s.Images, "images", "dist/node", "directory with the node image and its signed installer")
	fs.StringVar(&s.Machines, "machines", "",
		"directory with each machine's signed config, <machine ID>.json (required). They are served unencrypted to "+
			"anyone who asks, so keep secrets out of them unless you trust everything on the network")
	fs.StringVar(&b.address, "address", "", "address and port to serve on (default the interface's IPv4 address, port 80)")
	fs.StringVar(&a.makers, "tpm-makers", "",
		"root and intermediate certificates of the TPM makers you trust, in PEM. Optional; without them no machine's "+
			"TPM is Verified")
	fs.StringVar(&a.key, "secrets-key", "",
		"this server's P-256 private key, in PEM. Its public half goes in machine configs")
	fs.StringVar(&a.site, "site-key", "", "the public key that machine configs are signed with, in PEM")
	fs.StringVar(&a.certificate, "kernel-certificate", "", "the certificate that the node image is signed with, in PEM")
	fs.StringVar(&a.previous, "previous-kernel", "",
		"the signed kernel of the release before, which nodes may still run during an upgrade")
	fs.StringVar(&d.mode, "dhcp", string(netboot.DHCPProxy),
		"which DHCP to do: proxy answers only the boot part, beside the site's DHCP server; serve is a whole DHCP "+
			"server, for site servers; off is for a site whose DHCP server sends the boot options itself")
	fs.StringVar(&d.pool, "dhcp-range", "",
		"with --dhcp=serve: the addresses for machines without a machine config, as first-last. Two site servers "+
			"each take their own half (required)")
	fs.StringVar(&d.subnet, "dhcp-subnet", "", "with --dhcp=serve: the subnet served (default the interface's)")
	fs.StringVar(&d.router, "dhcp-router", "",
		"with --dhcp=serve: the default route for machines whose config gives none")
	fs.StringVar(&d.dns, "dhcp-dns", "", "with --dhcp=serve: the resolvers machines are given, separated by commas")
	fs.StringVar(&d.domain, "dhcp-domain", "", "with --dhcp=serve: the domain name machines are given")
	fs.DurationVar(&d.leaseTime, "dhcp-lease-time", time.Hour,
		"with --dhcp=serve: how long an address from the range is given for")
	fs.StringVar(&d.leases, "dhcp-leases", "/var/lib/crucible/dhcp-leases.json",
		"with --dhcp=serve: the file that keeps the leases given from the range")
}

// build finishes the server once the flags are parsed. machines, if not
// nil, answers attestation in place of --secrets or --namespace.
func (b *bootFlags) build(machines attest.Machines) error {
	s, a, d := b.server, b.attest, b.dhcp
	if s.Interface == "" || s.Machines == "" {
		return errors.New("the boot server needs --interface and --machines")
	}
	s.DHCP = netboot.DHCPMode(d.mode)
	if s.DHCP == netboot.DHCPServe {
		serve, err := d.server(s.Machines, a.site, s.Log)
		if err != nil {
			return err
		}
		s.Serve = serve
	}
	if b.address != "" {
		parsed, err := netip.ParseAddrPort(b.address)
		if err != nil {
			return fmt.Errorf("--address: %w", err)
		}
		s.Address = &parsed
	}
	// --site-key alone is for DHCP.
	if alone := (attestFlags{site: a.site}); a != alone || machines != nil {
		server, err := a.server(s.Images, s.Log, machines)
		if err != nil {
			return err
		}
		s.Attest = server
	}
	return nil
}

func runNetboot(ctx context.Context, args []string) error {
	b := &bootFlags{server: &netboot.Server{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}}
	s, a := b.server, &b.attest
	fs := flag.NewFlagSet("netboot", flag.ExitOnError)
	b.register(fs)
	fs.StringVar(&a.secrets, "secrets", "",
		"directory with <machine ID>.json, {\"joinToken\": \"...\"}, for each accepted machine. Nodes get them only after "+
			"their TPM proves which machine they are and what they booted. Needs --secrets-key, --site-key and "+
			"--kernel-certificate")
	fs.StringVar(&a.namespace, "namespace", "",
		"instead of --secrets: the namespace of the cluster's Machines. Machines are recorded there when they boot the "+
			"installer, and each accepted one gets a join token of its own. Uses KUBECONFIG, or the pod's ServiceAccount")
	restore := fs.String("restore", "",
		"a snapshot of etcd to restore the cluster from, sealed to this seed by `crucible backup open`. It goes only to "+
			"the machine whose config says \"action\": \"Restore\", with the snapshot's CA. Needs --seed-key and "+
			"--secrets")
	seedKey := fs.String("seed-key", "", "with --restore: the seed's private key, from `crucible keygen`")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := b.build(nil); err != nil {
		return err
	}
	if a.namespace != "" {
		c, err := clusterClient()
		if err != nil {
			return err
		}
		machines := attest.Cluster{Client: c, Namespace: a.namespace}
		s.Release = func(mac net.HardwareAddr) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			return machines.Release(ctx, mac)
		}
	}
	if (*restore == "") != (*seedKey == "") || *restore != "" && s.Attest == nil {
		return errors.New("--restore and --seed-key go together, and need --secrets or --namespace")
	}
	if *restore != "" {
		if err := restoring(s, *restore, *seedKey, a.site); err != nil {
			return err
		}
	}
	return s.Run(ctx)
}

type dhcpFlags struct {
	mode, pool, subnet, router, dns, domain, leases string
	leaseTime                                       time.Duration
}

// server is the DHCP server the flags describe, without the boot server's
// address, which netboot.Server fills in.
func (d dhcpFlags) server(machines, siteKey string, log *slog.Logger) (*netboot.DHCP, error) {
	if siteKey == "" || d.pool == "" {
		return nil, errors.New("--dhcp=serve needs --dhcp-range, and --site-key to check machine configs with")
	}
	key, err := readSiteKey(siteKey)
	if err != nil {
		return nil, err
	}
	leases := &site.Cache{Dir: machines, SiteKey: key, MaxAge: leaseCacheAge}
	server := &netboot.DHCP{
		Domain:    d.domain,
		LeaseTime: d.leaseTime,
		LeaseFile: d.leases,
		Nodes:     leases.Leases,
		Log:       log,
	}
	first, last, ok := strings.Cut(d.pool, "-")
	if server.Range[0], err = netip.ParseAddr(first); err == nil && ok {
		server.Range[1], err = netip.ParseAddr(last)
	}
	if err != nil || !ok {
		return nil, fmt.Errorf("--dhcp-range %q isn't first-last", d.pool)
	}
	if d.subnet != "" {
		if server.Subnet, err = netip.ParsePrefix(d.subnet); err != nil {
			return nil, fmt.Errorf("--dhcp-subnet: %w", err)
		}
	}
	if d.router != "" {
		if server.Router, err = netip.ParseAddr(d.router); err != nil {
			return nil, fmt.Errorf("--dhcp-router: %w", err)
		}
	}
	for a := range strings.SplitSeq(d.dns, ",") {
		if a = strings.TrimSpace(a); a == "" {
			continue
		}
		parsed, err := netip.ParseAddr(a)
		if err != nil {
			return nil, fmt.Errorf("--dhcp-dns: %w", err)
		}
		server.DNS = append(server.DNS, parsed)
	}
	return server, nil
}

// leaseCacheAge is how long a machine config written in place may take to
// count; a new one counts at once.
const leaseCacheAge = 10 * time.Second

// readSiteKey reads the public key that machine configs are signed with.
func readSiteKey(path string) (*ecdsa.PublicKey, error) {
	der, err := readPEM(path, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s isn't an ECDSA key", path)
	}
	return key, nil
}

type attestFlags struct{ secrets, namespace, makers, key, site, certificate, previous string }

// server is the attestation server the flags describe. machines, if not
// nil, are its machines instead of --secrets' or --namespace's.
func (a attestFlags) server(images string, log *slog.Logger, machines attest.Machines) (*attest.Server, error) {
	if machines == nil && (a.secrets == "") == (a.namespace == "") || a.key == "" || a.site == "" || a.certificate == "" {
		return nil, errors.New("--secrets-key, --site-key and --kernel-certificate go together, " +
			"with either --secrets or --namespace")
	}
	keyDER, err := readPEM(a.key, "PRIVATE KEY", "EC PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	key, err := parseECKey(keyDER)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", a.key, err)
	}
	var policy attest.Policy
	if policy.Site, err = readPEM(a.site, "PUBLIC KEY"); err != nil {
		return nil, err
	}
	der, err := readPEM(a.certificate, "CERTIFICATE")
	if err != nil {
		return nil, err
	}
	if policy.Certificate, err = x509.ParseCertificate(der); err != nil {
		return nil, fmt.Errorf("%s: %w", a.certificate, err)
	}
	// Nodes may run any release this server serves, as it's upgraded to it,
	// and the one before.
	releases, err := netboot.Releases(images)
	if err != nil {
		return nil, err
	}
	type kernel struct{ path, want string }
	kernels := []kernel{{path: filepath.Join(images, "kernel.signed.efi")}, {path: a.previous}}
	for _, r := range releases {
		kernels = append(kernels, kernel{path: filepath.Join(r.Dir, "kernel.signed.efi"), want: r.Kernel})
	}
	for _, k := range kernels {
		path, want := k.path, k.want
		if path == "" {
			continue
		}
		kernel, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		digest, err := attest.KernelDigest(kernel)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if want != "" && fmt.Sprintf("%x", digest) != want {
			return nil, fmt.Errorf("%s: its digest is %x, and its release.json says %s", path, digest, want)
		}
		if slices.Contains(policy.Kernels, digest) {
			continue
		}
		policy.Kernels = append(policy.Kernels, digest)
	}
	var makers *attest.Makers
	if a.makers != "" {
		bundle, err := os.ReadFile(a.makers)
		if err != nil {
			return nil, err
		}
		if makers, err = attest.ParseMakers(bundle); err != nil {
			return nil, fmt.Errorf("%s: %w", a.makers, err)
		}
	}
	if machines == nil {
		machines = attest.Dir(a.secrets)
	}
	if a.namespace != "" {
		c, err := clusterClient()
		if err != nil {
			return nil, err
		}
		machines = attest.Cluster{Client: c, Namespace: a.namespace}
	}
	server, err := attest.New(machines, key, policy, makers, log)
	if err != nil {
		return nil, err
	}
	public, err := server.PublicKey()
	if err != nil {
		return nil, err
	}
	log.Info("giving accepted nodes their secrets", "key", public)
	return server, nil
}

func clusterClient() (client.Client, error) {
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(), nil).ClientConfig()
	if err != nil {
		return nil, err
	}
	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		return nil, err
	}
	return client.New(config, client.Options{Scheme: scheme})
}

func parseECKey(der []byte) (*ecdsa.PrivateKey, error) {
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("it isn't an ECDSA key")
	}
	return key, nil
}

// readPEM returns the first block of one of these types.
func readPEM(path string, types ...string) ([]byte, error) {
	rest, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	for {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, fmt.Errorf("%s has no %s in PEM", path, types[0])
		}
		if slices.Contains(types, block.Type) {
			return block.Bytes, nil
		}
	}
}

// restoring has the boot server give the snapshot to the machine that
// restores the cluster.
func restoring(s *netboot.Server, snapshot, seedKey, siteKey string) error {
	raw, err := os.ReadFile(seedKey) //nolint:gosec // the person's own file
	if err != nil {
		return err
	}
	key, err := seed.ParseSeedKey(string(raw))
	if err != nil {
		return fmt.Errorf("%s: %w", seedKey, err)
	}
	signer, err := readSiteKey(siteKey)
	if err != nil {
		return err
	}
	r := &attest.Restore{Snapshot: snapshot, Key: key.HPKE(), Machines: s.Machines, Site: signer, Log: s.Log}
	h, err := r.Check()
	if err != nil {
		return err
	}
	s.Attest.Restoring(r)
	s.Log.Info("restoring a cluster", "cluster", h.Cluster, "snapshot", h.ID, "node", h.Node,
		"revision", h.Revision, "ca", h.CAHash)
	return nil
}
