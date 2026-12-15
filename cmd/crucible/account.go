package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"hyperspike.io/crucible/pkg/provider/aws"
	"hyperspike.io/crucible/pkg/seed"
)

const accountUsage = `Usage:
  crucible account init aws --region <region> --image <ecr-image> --hub-role <arn> [flags]

Installs the seed function in the workload account your AWS credentials are
for, and prints what the hub needs to launch seeds there. Run it again to
update the function's image or settings; the seed key is kept.
`

func runAccount(ctx context.Context, args []string) error {
	if len(args) < 2 || args[0] != "init" {
		fmt.Fprint(os.Stderr, accountUsage)
		return errors.New("expected: account init <provider>")
	}
	switch strings.ToLower(args[1]) {
	case "aws":
		return accountInitAWS(ctx, args[2:])
	default:
		return fmt.Errorf("account init isn't written for %s yet; "+
			"see the provider's docs for setting up its seed by hand", args[1])
	}
}

func accountInitAWS(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("account init aws", flag.ExitOnError)
	var opts aws.AccountOptions
	fs.StringVar(&opts.Region, "region", "", "the region the seed function runs in")
	fs.StringVar(&opts.AccountID, "account-id", "", "refuse to run unless the credentials are for this account")
	fs.StringVar(&opts.Function, "function", aws.DefaultSeedFunction, "the seed function's name, and its role's")
	fs.StringVar(&opts.Image, "image", "", "the seed image in this account's ECR (make seed-image, then push it)")
	fs.StringVar(&opts.HubRole, "hub-role", "",
		"ARN of the hub's crucible-operator role, the one principal allowed to invoke the function")
	memory := fs.Int("memory", 1024, "the function's memory, in MB")
	_ = fs.Parse(args)
	if opts.Region == "" || opts.Image == "" || opts.HubRole == "" {
		return errors.New("--region, --image and --hub-role are required")
	}
	opts.MemoryMB = int32(*memory)
	res, err := aws.InitAccount(ctx, opts)
	if err != nil {
		return err
	}
	fmt.Printf(`Seed function: %s
Its role:      %s

1. Let the hub's role invoke it. In the hub's account, add this to the
   policy of %s:

%s

2. Name the function and the seed's public key in each Seed for this account:

   spec:
     method: Function
     function: %s
     publicKey: %s
`, res.FunctionARN, res.RoleARN, opts.HubRole, indent(res.HubPolicy, "   "), res.FunctionARN, res.PublicKey)
	return nil
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("private-key-out", "",
		"write the private key here (mode 0600); it goes in the seed's $"+seed.SeedKeyEnv)
	_ = fs.Parse(args)
	if *out == "" {
		return errors.New("--private-key-out is required: the private key is never printed")
	}
	key, err := seed.GenerateSeedKey()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(f, key.String()); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Println(key.PublicKey())
	return nil
}

func indent(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = prefix + l
	}
	return strings.Join(lines, "\n")
}
