package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"

	"hyperspike.io/crucible/internal/netboot"
)

func runNetboot(ctx context.Context, args []string) error {
	s := &netboot.Server{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	fs := flag.NewFlagSet("netboot", flag.ExitOnError)
	fs.StringVar(&s.Interface, "interface", "", "network interface the machines are on (required)")
	fs.StringVar(&s.Images, "images", "dist/node", "directory with the node image and its signed installer")
	fs.StringVar(&s.Machines, "machines", "",
		"directory with a <MAC address>/disk.json and machine.json for each machine (required). They are served "+
			"unencrypted to anyone who asks, so keep secrets out of them unless you trust everything on the network")
	address := fs.String("address", "", "address and port to serve on (default the interface's IPv4 address, port 80)")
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
	return s.Run(ctx)
}
