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
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
	"hyperspike.io/crucible/internal/netboot"
)

func runNetboot(ctx context.Context, args []string) error {
	s := &netboot.Server{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	fs := flag.NewFlagSet("netboot", flag.ExitOnError)
	fs.StringVar(&s.Interface, "interface", "", "network interface the machines are on (required)")
	fs.StringVar(&s.Images, "images", "dist/node", "directory with the node image and its signed installer")
	fs.StringVar(&s.Machines, "machines", "",
		"directory with each machine's signed config, <machine ID>.json (required). They are served unencrypted to "+
			"anyone who asks, so keep secrets out of them unless you trust everything on the network")
	address := fs.String("address", "", "address and port to serve on (default the interface's IPv4 address, port 80)")
	var a attestFlags
	fs.StringVar(&a.secrets, "secrets", "",
		"directory with <machine ID>.json, {\"joinToken\": \"...\"}, for each accepted machine. Nodes get them only after "+
			"their TPM proves which machine they are and what they booted. Needs --secrets-key, --site-key and "+
			"--kernel-certificate")
	fs.StringVar(&a.namespace, "namespace", "",
		"instead of --secrets: the namespace of the cluster's Machines. Machines are recorded there when they boot the "+
			"installer, and each accepted one gets a join token of its own. Uses KUBECONFIG, or the pod's ServiceAccount")
	fs.StringVar(&a.makers, "tpm-makers", "",
		"root and intermediate certificates of the TPM makers you trust, in PEM. Optional; without them no machine's "+
			"TPM is Verified")
	fs.StringVar(&a.key, "secrets-key", "",
		"this server's P-256 private key, in PEM. Its public half goes in machine configs")
	fs.StringVar(&a.site, "site-key", "", "the public key that machine configs are signed with, in PEM")
	fs.StringVar(&a.certificate, "kernel-certificate", "", "the certificate that the node image is signed with, in PEM")
	fs.StringVar(&a.previous, "previous-kernel", "",
		"the signed kernel of the release before, which nodes may still run during an upgrade")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if s.Interface == "" || s.Machines == "" {
		return errors.New("netboot needs --interface and --machines")
	}
	if *address != "" {
		parsed, err := netip.ParseAddrPort(*address)
		if err != nil {
			return fmt.Errorf("--address: %w", err)
		}
		s.Address = &parsed
	}
	if a != (attestFlags{}) {
		server, err := a.server(s.Images, s.Log)
		if err != nil {
			return err
		}
		s.Attest = server
	}
	return s.Run(ctx)
}

type attestFlags struct{ secrets, namespace, makers, key, site, certificate, previous string }

func (a attestFlags) server(images string, log *slog.Logger) (*attest.Server, error) {
	if (a.secrets == "") == (a.namespace == "") || a.key == "" || a.site == "" || a.certificate == "" {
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
	for _, path := range []string{filepath.Join(images, "kernel.signed.efi"), a.previous} {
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
	var machines attest.Machines = attest.Dir(a.secrets)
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
