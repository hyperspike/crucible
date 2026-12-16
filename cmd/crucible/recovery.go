package main

import (
	"encoding/json"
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
		case "transfer":
			return runRecoveryTransfer(args[1:])
		}
	}
	return errors.New("usage: crucible recovery keygen|open|transfer [flags]")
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
	key, err := readRecoveryKey(*private)
	if err != nil {
		return err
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

// announced is what a transfer needs of a Machine.
type announced struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Status struct {
		Serial         string `json:"serial"`
		EndorsementKey []byte `json:"endorsementKey"`
		AttestationKey []byte `json:"attestationKey"`
		RecoveryRecord []byte `json:"recoveryRecord"`
	} `json:"status"`
}

func runRecoveryTransfer(args []string) error {
	fs := flag.NewFlagSet("recovery transfer", flag.ExitOnError)
	machine := fs.String("machine", "", "the new Machine, from kubectl get machine <ID> -o json (required)")
	to := fs.String("to", "", "the new machine's ID. Read it off the machine's own console: whoever has the machine "+
		"you name here can read the disk (required)")
	private := fs.String("private-key", "", "the site's recovery private key (required)")
	_ = fs.Parse(args)
	if *machine == "" || *to == "" || *private == "" {
		return errors.New("recovery transfer needs --machine, --to and --private-key")
	}
	raw, err := os.ReadFile(*machine)
	if err != nil {
		return err
	}
	var m announced
	if err := json.Unmarshal(raw, &m); err != nil {
		return fmt.Errorf("%s: %w", *machine, err)
	}
	target := recovery.Target{EndorsementKey: m.Status.EndorsementKey, AttestationKey: m.Status.AttestationKey}
	// The name is what the cluster says. The key is what can read the disk.
	if target.Machine() != *to || m.Metadata.Name != *to {
		return fmt.Errorf("%s isn't for machine %s: it's named %q, and its TPM is %s's",
			*machine, *to, m.Metadata.Name, target.Machine())
	}
	if len(m.Status.RecoveryRecord) == 0 {
		return fmt.Errorf("%s has no recovery record: the machine found no disk of another node", *machine)
	}
	key, err := readRecoveryKey(*private)
	if err != nil {
		return err
	}
	record, err := recovery.ParseRecord(m.Status.RecoveryRecord)
	if err != nil {
		return fmt.Errorf("%s: %w", *machine, err)
	}
	blob, err := record.Transfer(key, target)
	if err != nil {
		return fmt.Errorf("the disk of machine %s: %w", record.Machine, err)
	}
	patch, err := json.Marshal(map[string]any{"spec": map[string]any{"varKey": blob}})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Gives the disk of machine %s to machine %s. Save this as patch.json, then:\n"+
		"  kubectl patch machine %s --type merge --patch-file patch.json\n"+
		"Without a cluster, put varKey in %s.json in the boot server's --secrets directory instead.\n"+
		"Once the node has started, remove varKey again: with the machine in hand, it's enough to read the disk.\n",
		record.Machine, *to, *to, *to)
	fmt.Println(string(patch))
	return nil
}

func readRecoveryKey(path string) (*recovery.Key, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := recovery.ParseKey(string(encoded))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return key, nil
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
