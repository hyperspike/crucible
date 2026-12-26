// Command crucible bootstraps clusters and hands them over to themselves.
//
//	crucible bootstrap -f hub/ --cluster hub --operator dist/install.yaml
//	crucible seed --payload payload.json
//	crucible seed site -f site/ --cluster hub --api-server https://10.10.0.11:6443 --admin-key admin.key ...
//	crucible account init aws|gcp|azure [flags]
//	crucible keygen --private-key-out seed.key
//	crucible netboot --interface eth0 --images dist/node --machines machines/
//	crucible node --nodes 10.10.0.11 --ca hub.node-ca.crt --cert hub.node-admin.crt --key admin.key status
//	crucible keyserver --address :8081 --key server.key --clusters clusters/ --keys keys/
//	crucible recovery keygen --private-key-out recovery.key
//	crucible backup serve --address :8445 --key server.key --clusters clusters/ --dir backups/
//
// bootstrap is run once, from outside, to create a hub. seed is the
// entrypoint of a seed instance or function, which a hub launches in a
// workload account to create a workload cluster. account init installs
// the seed function or job in a workload account, project or subscription; keygen makes a seed key for a
// seed installed by hand. netboot installs bare-metal machines that boot from
// the network. node calls the nodes' agents directly, for when Kubernetes
// doesn't work. keyserver keeps the keys that some nodes need to open their
// /var, away from those nodes. recovery makes the offline key that opens a node's /var when its
// TPM is lost, opens one with it, and gives one to a new machine. backup lists
// and opens snapshots of etcd, and keeps them on a site server.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/aws"
	"hyperspike.io/crucible/pkg/provider/digitalocean"
	"hyperspike.io/crucible/pkg/provider/gcp"

	"hyperspike.io/crucible/pkg/bootstrap"
	"hyperspike.io/crucible/pkg/seed"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `crucible bootstraps clusters that then manage themselves.

Usage:
  crucible bootstrap -f <file|dir> --cluster <name> [flags]   create a hub from outside
  crucible seed --payload <file|-> [flags]                    run a seed (inside a seed instance or function)
                                                             (on AWS Lambda, serve the function's invocations;
                                                             in a Cloud Run or Container Apps job, read
                                                             $CRUCIBLE_SEED_PAYLOAD; in a DigitalOcean seed
                                                             Droplet, --droplet reads its user data; in a
                                                             GCP seed instance, --gce-instance reads its
                                                             payload secret)
  crucible seed site -f <file|dir> --cluster <name> [flags]   make a site's first cluster, a hub on bare metal,
                                                             from a host at the site, and serve its boot
  crucible account init <provider> [flags]                    install the seed in a workload account (aws, gcp, azure)
  crucible keygen [flags]                                     make a seed key: the private key for the seed,
                                                             the public key for its Seeds
  crucible netboot --interface <name> [flags]                 install bare-metal machines that boot from the
                                                             network (experimental: machines aren't
                                                             authenticated yet)
  crucible node --nodes <nodes> [flags] <command>             call nodes' agents directly, whether or not
                                                             Kubernetes works: status, services, logs, reboot,
                                                             etcd members and snapshots
  crucible dns --domain <domain> [flags]                      answer for a site's nodes and its API server by
                                                             name, from their machine configs, and forward the
                                                             rest to the site's resolvers
  crucible site routeros [flags]                              write a RouterOS script that gives a first cluster's
                                                             nodes their DHCP leases, boot options and DNS
                                                             records, before its operator can
  crucible keyserver [cluster-file|restore] [flags]           keep the keys that nodes need from the network to
                                                             open their disk, on a machine apart from them, or
                                                             undo a cluster's withdrawal of one
  crucible recovery keygen|open|transfer [flags]              make the site's offline recovery key, and with it
                                                             open the disk of a node whose TPM is lost, or
                                                             give it to a new machine
  crucible backup list|open|serve [flags]                     list a cluster's snapshots of etcd, seal one to a
                                                             seed that restores it, with the recovery key, or
                                                             keep them on a site server
  crucible version

Run "crucible <command> -h" for a command's flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx = logr.NewContext(ctx, zap.New(zap.UseDevMode(true)))

	var err error
	switch os.Args[1] {
	case "bootstrap":
		err = runBootstrap(ctx, os.Args[2:])
	case "seed":
		if len(os.Args) > 2 && os.Args[2] == "site" {
			err = runSiteSeed(ctx, os.Args[3:])
			break
		}
		err = runSeed(ctx, os.Args[2:])
	case "account":
		err = runAccount(ctx, os.Args[2:])
	case "keygen":
		err = runKeygen(os.Args[2:])
	case "netboot":
		err = runNetboot(ctx, os.Args[2:])
	case "node":
		err = runNode(ctx, os.Args[2:], os.Stdout)
	case "dns":
		err = runDNS(ctx, os.Args[2:])
	case "site":
		err = runSite(os.Args[2:], os.Stdout)
	case "keyserver":
		err = runKeyServer(ctx, os.Args[2:], os.Stdout)
	case "recovery":
		err = runRecovery(os.Args[2:])
	case "backup":
		err = runBackup(ctx, os.Args[2:], os.Stdout)
	case "version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// stringList is a repeatable string flag.
type stringList []string

func (s *stringList) String() string     { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error { *s = append(*s, v); return nil }

func runBootstrap(ctx context.Context, args []string) error {
	log := logr.FromContextOrDiscard(ctx)
	fs := flag.NewFlagSet("bootstrap", flag.ExitOnError)
	var files stringList
	fs.Var(&files, "f", "file or directory of crucible resources (repeatable)")
	cluster := fs.String("cluster", "", "name of the Hub Cluster to bootstrap")
	operator := fs.String("operator", "", "crucible-operator install manifests (dist/install.yaml)")
	addonsDir := fs.String("addons", "",
		"directory of add-ons by provider (dist/seed/addons): what a cluster needs before crucible-operator runs, "+
			"such as the CNI on EKS")
	wait := fs.Duration("wait", 15*time.Minute, waitUsage)
	out := fs.String("kubeconfig-out", "", "write the new cluster's kubeconfig here (default <cluster>.kubeconfig)")
	manifestsOut := fs.String("manifests-out", "",
		"write the hub's own resources, ready for git, here (default <cluster>.crucible.yaml)")
	skipInstall := fs.Bool("skip-install", false, "create the cloud resources only; don't install crucible-operator")
	tokenFile := fs.String("cluster-token-file", "",
		"file holding the hub's own API token, for a ProviderConfig that reads one from a Secret (DigitalOcean)")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to wait for each resource to become Ready")
	poll := fs.Duration("poll-interval", 15*time.Second, "how often to check a resource that isn't Ready")
	_ = fs.Parse(args)

	if len(files) == 0 || *cluster == "" {
		return errors.New("-f and --cluster are required")
	}
	data, err := readManifests(files)
	if err != nil {
		return err
	}
	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	opts := bootstrap.Options{Timeout: *timeout, PollInterval: *poll, ClusterToken: token, Log: log}
	if !*skipInstall {
		if *operator == "" {
			return errors.New("--operator is required unless --skip-install is set")
		}
		manifests, err := os.ReadFile(*operator)
		if err != nil {
			return err
		}
		addons, err := loadAddons(*addonsDir)
		if err != nil {
			return err
		}
		opts.Installer = &seed.KubeInstaller{Operator: manifests, Addons: addons, Wait: *wait}
	}
	log.Info("bootstrapping", "cluster", *cluster, "providers", provider.Registered())
	res, err := bootstrap.Hub(ctx, data, *cluster, opts)
	if res == nil {
		return err
	}
	kubeconfig := orDefault(*out, *cluster+".kubeconfig")
	if len(res.Kubeconfig) > 0 {
		if werr := os.WriteFile(kubeconfig, res.Kubeconfig, 0o600); werr != nil {
			return errors.Join(err, werr)
		}
		log.Info("wrote kubeconfig", "path", kubeconfig)
	}
	manifests := orDefault(*manifestsOut, *cluster+".crucible.yaml")
	if len(res.Manifests) > 0 {
		if werr := os.WriteFile(manifests, res.Manifests, 0o600); werr != nil {
			return errors.Join(err, werr)
		}
		log.Info("wrote the hub's resources", "path", manifests)
	}
	if err != nil {
		return err
	}
	if *skipInstall {
		fmt.Printf("\nHub %s's cloud resources are up. crucible-operator was not installed (--skip-install).\n", *cluster)
		return nil
	}
	fmt.Printf(`
Hub %[1]s is up, and its crucible-operator has adopted its cloud resources.

Next:
  1. KUBECONFIG=%[2]s pivot run ...
  2. commit %[3]s to the infra repo, so Argo CD owns the hub's resources from now on.
`, *cluster, kubeconfig, manifests)
	return nil
}

const waitUsage = "how long to wait for the Deployments installed to be Available; 0 doesn't wait"

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

func runSeed(ctx context.Context, args []string) error {
	log := logr.FromContextOrDiscard(ctx)
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	payloadPath := fs.String("payload", "-",
		"seed payload (JSON), or - for stdin; $"+seed.PayloadEnv+", when set, is read instead of stdin")
	operator := fs.String("operator", "/etc/crucible/install.yaml", "crucible-operator install manifests")
	autonomous := fs.String("agent-autonomous", "/etc/crucible/agent-autonomous.yaml",
		"argocd-agent install manifests, for a cluster whose agent mode is Autonomous")
	managed := fs.String("agent-managed", "/etc/crucible/agent-managed.yaml",
		"argocd-agent install manifests, for a cluster whose agent mode is Managed")
	addonsDir := fs.String("addons", "/etc/crucible/addons", "directory of add-ons by provider")
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to wait for each resource to become Ready")
	wait := fs.Duration("wait", 15*time.Minute, waitUsage)
	tokenFile := fs.String("cluster-token-file", "",
		"file holding the new cluster's own API token, for a ProviderConfig that reads one from a Secret (DigitalOcean); "+
			"a payload from a hub carries it instead")
	keyFile := fs.String("seed-key-file", "",
		"file holding the seed's private key, which opens the agent key the hub sealed to it; $"+seed.SeedKeyEnv+" otherwise")
	droplet := fs.Bool("droplet", false,
		"run as a DigitalOcean seed Droplet: read the token and payload from the Droplet's user data, "+
			"and tag the Droplet with the outcome")
	ec2Seed := fs.Bool("ec2", false,
		"run as an AWS seed instance: read the payload from the instance's user data and the seed key from SSM, "+
			"and tag the instance with the outcome")
	keepAccess := fs.Bool("keep-access", false,
		"keep the seed's own access to the cluster's API server after the install; "+
			"by default the seed removes it where the cloud lets it (EKS), and takes it back when it next needs it")
	gceInstance := fs.Bool("gce-instance", false,
		"run as a GCP seed instance: read the payload from the instance's payload secret, "+
			"and label the instance with the outcome")
	_ = fs.Parse(args)

	token, err := readToken(*tokenFile)
	if err != nil {
		return err
	}
	key, err := readSeedKey(*keyFile)
	if err != nil {
		return err
	}
	op, err := os.ReadFile(*operator)
	if err != nil {
		return err
	}
	agents := map[v1alpha1.AgentMode][]byte{}
	for mode, path := range map[v1alpha1.AgentMode]string{
		v1alpha1.AgentAutonomous: *autonomous, v1alpha1.AgentManaged: *managed,
	} {
		if agents[mode], err = os.ReadFile(path); err != nil {
			return err
		}
	}
	addons, err := loadAddons(*addonsDir)
	if err != nil {
		return err
	}
	opts := seed.Options{
		Timeout:       *timeout,
		Log:           log,
		Installer:     &seed.KubeInstaller{Operator: op, Agents: agents, Addons: addons, Wait: *wait},
		ClusterToken:  token,
		SeedKey:       key,
		ReleaseAccess: !*keepAccess,
	}
	if *droplet {
		return (&digitalocean.SeedDroplet{}).Run(ctx, opts)
	}
	if *ec2Seed {
		return (&aws.SeedInstance{}).Run(ctx, opts)
	}
	if *gceInstance {
		return (&gcp.SeedInstance{}).Run(ctx, opts)
	}
	if onLambda() {
		serveLambda(ctx, opts)
		return nil
	}
	var raw []byte
	// A seed job (a Cloud Run job on GCP, a Container Apps job on Azure)
	// gets its payload in the environment; --payload, given explicitly,
	// still wins.
	env, fromEnv := os.LookupEnv(seed.PayloadEnv)
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "payload" {
			fromEnv = false
		}
	})
	switch {
	case fromEnv:
		raw = []byte(env)
	case *payloadPath == "-":
		raw, err = io.ReadAll(os.Stdin)
	default:
		raw, err = os.ReadFile(*payloadPath)
	}
	if err != nil {
		return err
	}
	p, bundle, err := seed.UnmarshalPayload(raw)
	if err != nil {
		return err
	}
	if opts, err = p.RunOptions(opts); err != nil {
		return err
	}
	_, err = seed.Run(ctx, bundle, p.Cluster, opts)
	return err
}

// readSeedKey reads the seed's private key from a file, or else from
// $CRUCIBLE_SEED_KEY. A seed without one can still open a payload whose
// agent key isn't sealed.
func readSeedKey(path string) (*seed.SeedKey, error) {
	raw := os.Getenv(seed.SeedKeyEnv)
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		raw = string(b)
	}
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	return seed.ParseSeedKey(raw)
}

// loadAddons reads a directory of add-ons by provider; "" is none.
func loadAddons(dir string) (map[v1alpha1.ProviderName][]seed.Addon, error) {
	if dir == "" {
		return nil, nil
	}
	return seed.LoadAddons(dir)
}

// readToken reads an API token from a file, or returns "" for no file.
func readToken(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", fmt.Errorf("%s is empty", path)
	}
	return tok, nil
}

// readManifests concatenates files, and the *.yaml/*.yml files of
// directories, into one YAML stream.
func readManifests(paths []string) ([]byte, error) {
	var docs []string
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		files := []string{p}
		if st.IsDir() {
			files = nil
			entries, err := os.ReadDir(p)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				if ext := filepath.Ext(e.Name()); !e.IsDir() && (ext == ".yaml" || ext == ".yml") {
					files = append(files, filepath.Join(p, e.Name()))
				}
			}
			slices.Sort(files)
		}
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			docs = append(docs, string(b))
		}
	}
	return []byte(strings.Join(docs, "\n---\n")), nil
}
