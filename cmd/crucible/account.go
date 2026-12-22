package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"hyperspike.io/crucible/pkg/provider/aws"
	"hyperspike.io/crucible/pkg/provider/azure"
	"hyperspike.io/crucible/pkg/provider/gcp"
	"hyperspike.io/crucible/pkg/seed"
)

const accountUsage = `Usage:
  crucible account init aws --region <region> --image <ecr-image> --hub-role <arn> [flags]
  crucible account init aws --method Instance --region <region> --ami <ami> --subnet <subnet> \
      --hub-role <arn> [flags]
  crucible account init gcp --project <id> --region <region> --image <image> --hub-principal <principal> [flags]
  crucible account init azure --subscription <id> --region <region> --cluster-group <group> \
      --image <image> --hub-principal <object-id> [flags]

Installs the seed (a Lambda function, or on AWS with --method Instance what
seed instances need; a Cloud Run job or a Container Apps job) in the
workload account, project or subscription your credentials are
for, and prints what the hub needs to launch seeds there. Run it again to
update the seed's image or settings; the seed key is kept.
`

func runAccount(ctx context.Context, args []string) error {
	if len(args) < 2 || args[0] != "init" {
		fmt.Fprint(os.Stderr, accountUsage)
		return errors.New("expected: account init <provider>")
	}
	switch strings.ToLower(args[1]) {
	case "aws":
		return accountInitAWS(ctx, args[2:])
	case "gcp":
		return accountInitGCP(ctx, args[2:])
	case "azure":
		return accountInitAzure(ctx, args[2:])
	default:
		return fmt.Errorf("account init isn't written for %s yet; "+
			"see the provider's docs for setting up its seed by hand", args[1])
	}
}

func accountInitAWS(ctx context.Context, args []string) error {
	for i, a := range args {
		if a == "--method=Instance" || a == "-method=Instance" ||
			(a == "--method" || a == "-method") && i+1 < len(args) && args[i+1] == "Instance" {
			return accountInitAWSInstance(ctx, args)
		}
	}
	fs := flag.NewFlagSet("account init aws", flag.ExitOnError)
	fs.String("method", "Function", "Function (a Lambda function) or Instance (EC2 instances from a seed AMI)")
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
	// Lambda's limits.
	if *memory < 128 || *memory > 10240 {
		return fmt.Errorf("--memory must be from 128 to 10240, not %d", *memory)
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

func accountInitAWSInstance(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("account init aws --method Instance", flag.ExitOnError)
	fs.String("method", "Instance", "Instance: EC2 instances from a seed AMI")
	var opts aws.InstanceAccountOptions
	var amis stringList
	fs.StringVar(&opts.Region, "region", "", "the region seed instances run in")
	fs.StringVar(&opts.AccountID, "account-id", "", "refuse to run unless the credentials are for this account")
	fs.Var(&amis, "ami", "a seed AMI the hub may launch, in --region; give it again for more")
	fs.StringVar(&opts.Subnet, "subnet", "",
		"the subnet seed instances run in, which must reach the internet (public, or with a NAT gateway)")
	fs.StringVar(&opts.InstanceType, "instance-type", aws.DefaultSeedInstanceType, "the seed instance's type")
	fs.StringVar(&opts.HubRole, "hub-role", "",
		"ARN of the hub's crucible-operator role, the one principal allowed to assume the launcher role")
	_ = fs.Parse(args)
	opts.AMIs = amis
	if opts.Region == "" || len(opts.AMIs) == 0 || opts.Subnet == "" || opts.HubRole == "" {
		return errors.New("--region, --ami, --subnet and --hub-role are required")
	}
	res, err := aws.InitInstanceAccount(ctx, opts)
	if err != nil {
		return err
	}
	fmt.Printf(`Launcher role:      %s
Seed instance role: %s

1. Let the hub's role assume the launcher role. In the hub's account, add
   this to the policy of %s:

%s

2. Name a seed AMI and the seed's public key in each Seed for this account:

   spec:
     method: Instance
     image: %s
     publicKey: %s
`, res.LauncherRoleARN, res.RoleARN, opts.HubRole, indent(res.HubPolicy, "   "), opts.AMIs[0], res.PublicKey)
	return nil
}

func accountInitGCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("account init gcp", flag.ExitOnError)
	var opts gcp.AccountOptions
	fs.StringVar(&opts.Project, "project", "", "the workload project's ID")
	fs.StringVar(&opts.Region, "region", "", "the region the seed job runs in")
	fs.StringVar(&opts.Job, "job", gcp.DefaultSeedJob, "the seed job's name, and its service account's")
	fs.StringVar(&opts.Image, "image", "", "the seed image (make seed-image, then push it to Artifact Registry)")
	fs.StringVar(&opts.HubPrincipal, "hub-principal", "",
		"the hub crucible-operator's Workload Identity principal (principal://...), the one member allowed to run the job")
	fs.StringVar(&opts.InstanceZone, "instance-zone", "",
		"also make the seed instance, for method Instance, in this zone of --region")
	fs.StringVar(&opts.InstanceImage, "instance-image", "",
		"the seed instance's Compute Engine image (projects/<project>/global/images/<image>); required with --instance-zone")
	fs.StringVar(&opts.MachineType, "machine-type", gcp.DefaultSeedMachineType, "the seed instance's machine type")
	_ = fs.Parse(args)
	if opts.Project == "" || opts.Region == "" || opts.Image == "" || opts.HubPrincipal == "" {
		return errors.New("--project, --region, --image and --hub-principal are required")
	}
	res, err := gcp.InitAccount(ctx, opts)
	if err != nil {
		return err
	}
	fmt.Printf(`Seed job:        %s
Service account: %s

The hub can run the job and read its executions, and nothing else here.
Name the job and the seed's public key in each Seed for this project:

   spec:
     method: Function
     function: %s
     publicKey: %s
`, res.Job, res.ServiceAccount, res.Job, res.PublicKey)
	if res.Instance != "" {
		fmt.Printf(`
Seed instance:   %s

The hub can read and start the instance and add a payload for it, and
nothing else. To seed with it instead, name it in the Seed:

   spec:
     method: Instance
     image: %s
     publicKey: %s
`, res.Instance, res.Instance, res.PublicKey)
	}
	return nil
}

func accountInitAzure(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("account init azure", flag.ExitOnError)
	var opts azure.AccountOptions
	var groups string
	fs.StringVar(&opts.SubscriptionID, "subscription", "", "the workload subscription's ID")
	fs.StringVar(&opts.TenantID, "tenant", "", "the tenant to sign in to, if not the default")
	fs.StringVar(&opts.Region, "region", "", "the region the seed job runs in")
	fs.StringVar(&opts.ResourceGroup, "resource-group", azure.DefaultSeedJob,
		"the resource group for the job, its identity and its environment")
	fs.StringVar(&opts.Job, "job", azure.DefaultSeedJob, "the seed job's name, and its managed identity's")
	fs.StringVar(&opts.Environment, "environment", "",
		"an existing Container Apps environment's resource ID; by default one is made in --resource-group")
	fs.StringVar(&groups, "cluster-group", "",
		"comma-separated resource groups the seed creates clusters in; the seed gets crucible-operator's roles on each")
	fs.StringVar(&opts.Image, "image", "", "the seed image (make seed-image, then push it)")
	fs.StringVar(&opts.Registry, "registry", "",
		"the resource ID of the container registry holding --image; the seed's identity pulls from it")
	fs.StringVar(&opts.HubPrincipal, "hub-principal", "",
		"the principal (object) ID of the hub crucible-operator's managed identity, "+
			"the one principal allowed to start the job")
	_ = fs.Parse(args)
	for g := range strings.SplitSeq(groups, ",") {
		if g = strings.TrimSpace(g); g != "" {
			opts.ClusterGroups = append(opts.ClusterGroups, g)
		}
	}
	if opts.SubscriptionID == "" || opts.Region == "" || opts.Image == "" || opts.HubPrincipal == "" ||
		len(opts.ClusterGroups) == 0 {
		return errors.New("--subscription, --region, --cluster-group, --image and --hub-principal are required")
	}
	res, err := azure.InitAccount(ctx, opts)
	if err != nil {
		return err
	}
	fmt.Printf(`Seed job:     %s
Its identity: %s

The hub can read and start the job and read its executions, and nothing
else here. Name the job and the seed's public key in each Seed for this
subscription:

   spec:
     method: Function
     function: %s
     publicKey: %s
`, res.Job, res.Identity, res.Job, res.PublicKey)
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
