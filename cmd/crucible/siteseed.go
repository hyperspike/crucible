package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/go-logr/logr"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
	"hyperspike.io/crucible/internal/netboot"
	"hyperspike.io/crucible/internal/siteseed"
	"hyperspike.io/crucible/pkg/seed"
)

// runSiteSeed is `crucible seed site`: the seed of a site's first cluster, on
// a host at the site. It serves the boot until it's stopped, as the site's
// boot server: first from --secrets, then, once the cluster is up, from the
// cluster's Machines.
func runSiteSeed(ctx context.Context, args []string) error {
	log := logr.FromContextOrDiscard(ctx)
	b := &bootFlags{server: &netboot.Server{Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}}
	fs := flag.NewFlagSet("seed site", flag.ExitOnError)
	b.register(fs)
	fs.StringVar(&b.attest.secrets, "secrets", "",
		"directory with <machine ID>.json for the first machine, the one whose config says kubeadm init, "+
			"which accepts it (required). It keeps the cluster's CA and the admin's certificate once the machine has "+
			"made the cluster")
	var files stringList
	fs.Var(&files, "f", "file or directory of the cluster's crucible resources (repeatable)")
	cluster := fs.String("cluster", "", "name of the Hub Cluster to bootstrap")
	apiServer := fs.String("api-server", "",
		"the new cluster's API server, such as https://10.10.0.11:6443: the first machine's address, "+
			"which its certificate names (required)")
	adminKey := fs.String("admin-key", "",
		"the private key, in PEM, whose public half is kubeadm's admin in the first machine's config (required)")
	namespace := fs.String("namespace", siteseed.DefaultNamespace, "the namespace of the cluster's Machines")
	operator := fs.String("operator", "", "crucible-operator install manifests (dist/install.yaml)")
	addonsDir := fs.String("addons", "", "directory of add-ons by provider (dist/seed/addons)")
	firstWait := fs.Duration("first-machine-wait", 2*time.Hour,
		"how long to wait for the first machine to be installed and make the cluster")
	wait := fs.Duration("wait", 15*time.Minute, waitUsage)
	timeout := fs.Duration("timeout", 30*time.Minute, "how long to wait for each resource to become Ready")
	out := fs.String("kubeconfig-out", "", "write the new cluster's kubeconfig here (default <cluster>.kubeconfig)")
	manifestsOut := fs.String("manifests-out", "",
		"write the hub's own resources, ready for git, here (default <cluster>.crucible.yaml)")
	exit := fs.Bool("exit", false,
		"stop once the cluster is up, instead of serving the boot from its Machines until stopped. "+
			"Run crucible netboot --namespace somewhere then, or no new machine can join")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(files) == 0 || *cluster == "" || *apiServer == "" || *adminKey == "" || *operator == "" ||
		b.attest.secrets == "" {
		return errors.New("seed site needs -f, --cluster, --api-server, --admin-key, --operator and --secrets")
	}
	key, err := os.ReadFile(*adminKey)
	if err != nil {
		return err
	}
	data, err := readManifests(files)
	if err != nil {
		return err
	}
	bundle, err := seed.Parse(data)
	if err != nil {
		return err
	}
	plan, err := bundle.Plan(*cluster)
	if err != nil {
		return err
	}
	if pc := plan.ProviderConfig.Spec.Provider; pc != v1alpha1.ProviderBareMetal {
		return fmt.Errorf("cluster %s is on %s: seed site is for bare metal; use crucible bootstrap", *cluster, pc)
	}
	if plan.Cluster.Spec.Role != v1alpha1.RoleHub {
		return fmt.Errorf("cluster %s has role %s: a seed at a site makes the site's first cluster, a hub",
			*cluster, plan.Cluster.Spec.Role)
	}
	manifests, err := os.ReadFile(*operator)
	if err != nil {
		return err
	}
	addons, err := loadAddons(*addonsDir)
	if err != nil {
		return err
	}

	dir := attest.Dir(b.attest.secrets)
	machines := siteseed.NewMachines(dir)
	if err := b.build(machines); err != nil {
		return err
	}
	b.server.Release = func(mac net.HardwareAddr) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return machines.Release(ctx, mac)
	}
	// The boot server runs from the start: the first machine boots from it.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- b.server.Run(ctx) }()

	res, err := siteseed.Run(ctx, bundle, *cluster, siteseed.Options{
		Dir: dir, APIServer: *apiServer, AdminKey: key, Namespace: *namespace, Machines: machines,
		Wait: *firstWait,
		Seed: seed.Options{
			Timeout:   *timeout,
			Log:       log,
			Installer: &seed.KubeInstaller{Operator: manifests, Addons: addons, Wait: *wait},
		},
	})
	select {
	case serr := <-served:
		// The boot server stopped first: without it no machine can boot.
		return errors.Join(fmt.Errorf("the boot server stopped: %w", serr), err)
	default:
	}
	if res != nil && res.Result != nil {
		if werr := writeHub(*cluster, res.Result, *out, *manifestsOut, log); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	if res != nil {
		if werr := writeNodeAdmin(*cluster, res.Made, log); werr != nil {
			err = errors.Join(err, werr)
		}
	}
	if err != nil {
		return err
	}
	fmt.Printf(`
Hub %[1]s is up at the site, and its crucible-operator has the cluster's resources.

Next:
  1. Accept the other machines in the hub as they boot:
     kubectl --kubeconfig %[2]s get machines -n %[3]s
  2. KUBECONFIG=%[2]s pivot run ...
  3. commit %[4]s to the infra repo, so Argo CD owns the hub's resources from now on.
  4. keep %[1]s.node-ca.crt and %[1]s.node-admin.crt offline with the admin's key:
     crucible node --ca %[1]s.node-ca.crt --cert %[1]s.node-admin.crt --key <admin key> -n <node> status
`, *cluster, orDefault(*out, *cluster+".kubeconfig"), *namespace, orDefault(*manifestsOut, *cluster+".crucible.yaml"))
	if *exit {
		return nil
	}
	log.Info("serving the boot from the cluster's Machines until stopped")
	if serr := <-served; serr != nil && !errors.Is(serr, context.Canceled) {
		return serr
	}
	return nil
}

// writeNodeAdmin writes what `crucible node` calls the cluster's agents
// with, if the first machine made a machine CA: the CA, and the node admin's
// certificate, for the admin's key. Keep them offline with that key: they're
// for when nothing else works, and they're good for as long as the CA.
func writeNodeAdmin(cluster string, made attest.NewCluster, log logr.Logger) error {
	if made.MachineCA == "" {
		return nil
	}
	for path, content := range map[string]string{
		cluster + ".node-ca.crt": made.MachineCA, cluster + ".node-admin.crt": made.NodeAdmin,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
	}
	log.Info("wrote the node admin's certificate, for crucible node", "ca", cluster+".node-ca.crt",
		"certificate", cluster+".node-admin.crt")
	return nil
}

// writeHub writes what a hub's seed made: its kubeconfig, and its resources
// for git.
func writeHub(cluster string, res *seed.Result, kubeconfigOut, manifestsOut string, log logr.Logger) error {
	if len(res.Kubeconfig) > 0 {
		path := orDefault(kubeconfigOut, cluster+".kubeconfig")
		if err := os.WriteFile(path, res.Kubeconfig, 0o600); err != nil {
			return err
		}
		log.Info("wrote kubeconfig", "path", path)
	}
	if res.Plan == nil {
		return nil
	}
	rendered, err := seed.Render(res.Plan.Objects())
	if err != nil {
		return fmt.Errorf("render manifests: %w", err)
	}
	path := orDefault(manifestsOut, cluster+".crucible.yaml")
	if err := os.WriteFile(path, rendered, 0o600); err != nil {
		return err
	}
	log.Info("wrote the hub's resources", "path", path)
	return nil
}
