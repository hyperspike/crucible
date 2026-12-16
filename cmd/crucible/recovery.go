package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"hyperspike.io/crucible/internal/recovery"
)

func runRecovery(args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "keygen":
			return runRecoveryKeygen(args[1:])
		case "open":
			return runRecoveryOpen(args[1:])
		}
	}
	return errors.New("usage: crucible recovery keygen|open [flags]")
}

func runRecoveryKeygen(args []string) error {
	fs := flag.NewFlagSet("recovery keygen", flag.ExitOnError)
	out := fs.String("private-key-out", "", "write the private key here (mode 0600). Keep it offline: it opens "+
		"the disk of every node whose machine config has the public key")
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("--private-key-out is required: the private key is never printed")
	}
	key, err := recovery.GenerateKey()
	if err != nil {
		return err
	}
	private, err := key.Private()
	if err != nil {
		return err
	}
	if err := writeSecret(*out, []byte(private+"\n")); err != nil {
		return err
	}
	fmt.Println(key.Public())
	return nil
}

func runRecoveryOpen(args []string) error {
	fs := flag.NewFlagSet("recovery open", flag.ExitOnError)
	partition := fs.String("partition", "", "the node's crucible-var partition, or an image of it (required)")
	private := fs.String("private-key", "", "the site's recovery private key (required)")
	out := fs.String("disk-key-out", "", "write the disk's key here (mode 0600), for cryptsetup (required). "+
		"Use a path in memory, such as /dev/shm")
	_ = fs.Parse(args)
	if *partition == "" || *private == "" || *out == "" {
		return errors.New("recovery open needs --partition, --private-key and --disk-key-out")
	}
	encoded, err := os.ReadFile(*private)
	if err != nil {
		return err
	}
	key, err := recovery.ParseKey(string(encoded))
	if err != nil {
		return fmt.Errorf("%s: %w", *private, err)
	}
	f, err := os.Open(*partition)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	record, err := recovery.ReadRecord(f)
	if err != nil {
		return fmt.Errorf("%s: %w", *partition, err)
	}
	disk, err := record.Open(key)
	if err != nil {
		return fmt.Errorf("%s, of machine %s: %w", *partition, record.Machine, err)
	}
	if err := writeSecret(*out, disk); err != nil {
		return err
	}
	fmt.Printf(`This is /var of machine %s. To read it:

  cryptsetup open --type plain --cipher aes-xts-plain64 --key-size %d --offset %d \
    --readonly --key-file %q %q crucible-recovered
  mount -o ro,noload /dev/mapper/crucible-recovered /mnt

Delete %s when you're done: it opens this disk.
`, record.Machine, recovery.KeySize*8, recovery.DataOffset, *out, *partition, *out)
	return nil
}

// writeSecret writes a new file that only its owner can read.
func writeSecret(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
