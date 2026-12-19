package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"hyperspike.io/crucible/internal/attest"
)

// runBackupServe keeps snapshots of etcd on a site server, from the
// control-plane nodes that attest to it (docs/self-managed.md, "Where it
// goes"). It's a service of its own, apart from the key server, but reads
// the same files of the clusters.
func runBackupServe(ctx context.Context, args []string) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	store := &attest.BackupStore{Log: log}
	fs := flag.NewFlagSet("backup serve", flag.ExitOnError)
	address := fs.String("address", "", "address and port to serve on (required)")
	keyPath := fs.String("key", "",
		"this server's P-256 private key, in PEM (required). Its public half goes in the machine configs' backupServers")
	fs.StringVar(&store.Clusters, "clusters", "",
		"directory with <cluster>.json for each cluster, from `crucible keyserver cluster-file`, with its "+
			"--control-plane machines (required)")
	fs.StringVar(&store.Dir, "dir", "", "directory to keep the snapshots in, one directory for each cluster (required)")
	fs.StringVar(&store.Withdrawn, "withdrawn", "",
		"a key server's --keys directory on this machine, so that a machine withdrawn from it sends no snapshots")
	fs.IntVar(&store.Keep, "keep", attest.DefaultKeep, "how many of each cluster's latest snapshots to keep")
	fs.IntVar(&store.KeepHours, "keep-hours", attest.DefaultKeepHours,
		"for how many hours to keep the first snapshot of each hour as well")
	fs.IntVar(&store.KeepDays, "keep-days", attest.DefaultKeepDays,
		"for how many days to keep the first snapshot of each day as well")
	fs.Int64Var(&store.MaxSize, "max-size", attest.DefaultMaxBackup, "the most a snapshot may be, in bytes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" || *keyPath == "" || store.Clusters == "" || store.Dir == "" {
		return errors.New("backup serve needs --address, --key, --clusters and --dir")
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
	store.Key = key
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
	store.Register(mux)
	h := &http.Server{
		// A large snapshot takes a while to send.
		Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Minute, WriteTimeout: 31 * time.Minute,
	}
	stop := context.AfterFunc(ctx, func() {
		last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = h.Shutdown(last)
	})
	defer stop()
	log.Info("keeping snapshots of etcd", "address", listener.Addr().String(), "key", public)
	if err := h.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
