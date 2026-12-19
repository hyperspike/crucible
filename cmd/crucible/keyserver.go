package main

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"hyperspike.io/crucible/internal/attest"
)

func runKeyServer(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "cluster-file":
			return runClusterFile(args[1:], stdout)
		case "restore":
			return runRestore(args[1:])
		}
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	store := &attest.KeyStore{Log: log}
	fs := flag.NewFlagSet("keyserver", flag.ExitOnError)
	address := fs.String("address", "", "address and port to serve on (required)")
	keyPath := fs.String("key", "",
		"this server's P-256 private key, in PEM (required). Its public half goes in machine configs")
	fs.StringVar(&store.Clusters, "clusters", "",
		"directory with <cluster>.json for each cluster, from `crucible keyserver cluster-file` (required)")
	fs.StringVar(&store.Keys, "keys", "",
		"directory to keep the boot keys in, which only this user may read (required). Back it up: without a machine's "+
			"key only the recovery key opens its disk")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" || *keyPath == "" || store.Clusters == "" || store.Keys == "" {
		return errors.New("keyserver needs --address, --key, --clusters and --keys")
	}
	if err := store.Check(); err != nil {
		return err
	}
	der, err := readPEM(*keyPath, "PRIVATE KEY", "EC PRIVATE KEY")
	if err != nil {
		return err
	}
	key, err := parseECKey(der)
	if err != nil {
		return fmt.Errorf("%s: %w", *keyPath, err)
	}
	server, err := attest.New(store, key, store, nil, log)
	if err != nil {
		return err
	}
	public, err := server.PublicKey()
	if err != nil {
		return err
	}
	listener, err := new(net.ListenConfig).Listen(ctx, "tcp", *address)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	server.RegisterNodes(mux)
	(&attest.Withdrawals{Store: store, Key: key}).Register(mux)
	h := &http.Server{
		Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Minute,
	}
	stop := context.AfterFunc(ctx, func() {
		last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = h.Shutdown(last)
	})
	defer stop()
	log.Info("serving boot keys", "address", listener.Addr().String(), "key", public)
	if err := h.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func runClusterFile(args []string, stdout io.Writer) error {
	var c attest.ClusterFile
	fs := flag.NewFlagSet("keyserver cluster-file", flag.ExitOnError)
	site := fs.String("site-key", "",
		"the public key that the cluster's machine configs are signed with, in PEM (required)")
	certificate := fs.String("kernel-certificate", "",
		"the certificate that the node image is signed with, in PEM (required)")
	fs.Func("kernel", "a signed kernel that nodes may run (required; again for each release)", func(path string) error {
		file, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		digest, err := attest.KernelDigest(file)
		c.Kernels = append(c.Kernels, hex.EncodeToString(digest[:]))
		return err
	})
	fs.Func("machine", "the ID of a machine that the cluster accepted (again for each one)", func(id string) error {
		if raw, err := hex.DecodeString(id); err != nil || len(raw) != 32 || hex.EncodeToString(raw) != id {
			return errors.New("a machine ID is 64 characters of lower-case hex")
		}
		if !slices.Contains(c.Machines, id) {
			c.Machines = append(c.Machines, id)
		}
		return nil
	})
	fs.Func("control-plane", "the ID of a machine that's one of the cluster's control-plane nodes, which a backup "+
		"server takes snapshots of etcd from (again for each one; it's one of --machine too)", func(id string) error {
		if raw, err := hex.DecodeString(id); err != nil || len(raw) != 32 || hex.EncodeToString(raw) != id {
			return errors.New("a machine ID is 64 characters of lower-case hex")
		}
		c.ControlPlane = append(c.ControlPlane, id)
		if !slices.Contains(c.Machines, id) {
			c.Machines = append(c.Machines, id)
		}
		return nil
	})
	withdraw := fs.String("withdraw-key", "",
		"the public key that the cluster's operator signs withdrawals with, in PEM. Without it the cluster can't "+
			"withdraw machines here")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *site == "" || *certificate == "" || len(c.Kernels) == 0 {
		return errors.New("cluster-file needs --site-key, --kernel-certificate and --kernel")
	}
	var err error
	if c.SiteKey, err = readPEM(*site, "PUBLIC KEY"); err != nil {
		return err
	}
	if c.KernelCertificate, err = readPEM(*certificate, "CERTIFICATE"); err != nil {
		return err
	}
	if _, err := x509.ParseCertificate(c.KernelCertificate); err != nil {
		return err
	}
	if *withdraw != "" {
		if c.WithdrawKey, err = readPEM(*withdraw, "PUBLIC KEY"); err != nil {
			return err
		}
	}
	if _, err := c.Policy(); err != nil {
		return err
	}
	out := json.NewEncoder(stdout)
	out.SetIndent("", "  ")
	return out.Encode(c)
}

// runRestore undoes a withdrawal. It's done only here, on the key server, so
// that nobody who takes over a cluster can give a machine its key back.
func runRestore(args []string) error {
	store := &attest.KeyStore{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	fs := flag.NewFlagSet("keyserver restore", flag.ExitOnError)
	fs.StringVar(&store.Keys, "keys", "", "the key server's --keys directory (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if store.Keys == "" || fs.NArg() != 1 {
		return errors.New("usage: crucible keyserver restore --keys <directory> <machine ID>")
	}
	return store.Restore(fs.Arg(0))
}
