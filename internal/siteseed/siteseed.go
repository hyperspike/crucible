// Package siteseed is the seed of a site's first cluster, which runs on a
// host at the site rather than in a cloud (docs/self-managed.md, "Who
// serves the boot").
//
// There's no cloud to ask for a control plane. The seed's boot server
// serves the first machine from a directory of accepted machines, and that
// machine makes the cluster: it runs kubeadm init, and sends back the
// cluster's CA and a certificate for the seed's admin key. From those the
// seed reaches the new cluster, runs the ordinary seed (pkg/seed) with the
// BareMetal provider, records the first machine as a Machine there, and
// hands its boot server over to the cluster. From then on every machine
// that boots is recorded in the cluster, and the cluster issues each one
// that's accepted a join token of its own.
package siteseed

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/baremetal"
	"hyperspike.io/crucible/pkg/seed"
)

// DefaultNamespace is where the cluster's Machines go, beside the operator.
const DefaultNamespace = "crucible-system"

// Machines are the boot server's machines: those in the directory until the
// cluster is installed, then the cluster's. The boot server keeps its key
// through the handover, so the machine configs that name it stay good.
type Machines struct {
	dir     attest.Dir
	mu      sync.RWMutex
	cluster *attest.Cluster
}

// NewMachines starts with the machines in dir.
func NewMachines(dir attest.Dir) *Machines { return &Machines{dir: dir} }

// HandOver has the cluster's Machines answer from now on.
func (m *Machines) HandOver(c attest.Cluster) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cluster = &c
}

// HandedOver reports whether the cluster answers.
func (m *Machines) HandedOver() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cluster != nil
}

func (m *Machines) current() attest.Machines {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cluster != nil {
		return *m.cluster
	}
	return m.dir
}

// Announce implements attest.Machines.
func (m *Machines) Announce(ctx context.Context, id attest.Identity, facts attest.Facts) error {
	return m.current().Announce(ctx, id, facts)
}

// Accepted implements attest.Machines.
func (m *Machines) Accepted(ctx context.Context, id attest.Identity) error {
	return m.current().Accepted(ctx, id)
}

// Orders implements attest.Machines.
func (m *Machines) Orders(ctx context.Context, id attest.Identity) (attest.Orders, error) {
	return m.current().Orders(ctx, id)
}

// Secrets implements attest.Machines. Once the cluster answers, this is
// where a machine gets the join token the cluster issued it.
func (m *Machines) Secrets(ctx context.Context, id attest.Identity, want []attest.Secret) (*attest.Secrets, error) {
	return m.current().Secrets(ctx, id, want)
}

// Made implements attest.Machines. Once the cluster answers, no machine may
// make another.
func (m *Machines) Made(ctx context.Context, id attest.Identity, cluster attest.NewCluster) error {
	return m.current().Made(ctx, id, cluster)
}

// Release is the release a Machine with mac names, once the cluster
// answers; before, every machine gets the default.
func (m *Machines) Release(ctx context.Context, mac net.HardwareAddr) (string, error) {
	m.mu.RLock()
	c := m.cluster
	m.mu.RUnlock()
	if c == nil {
		return "", nil
	}
	return c.Release(ctx, mac)
}

// Options tune Run.
type Options struct {
	// Dir is the boot server's directory of accepted machines, where the
	// first one's CA and admin's certificate are kept once it has made the
	// cluster.
	Dir attest.Dir
	// APIServer is the new cluster's API server, such as
	// https://10.10.0.11:6443. It has to be in the API server's
	// certificate.
	APIServer string
	// AdminKey is the private key, in PEM, whose public half is kubeadm's
	// admin in the first machine's config.
	AdminKey []byte
	// Namespace is the cluster's Machines'. Empty is DefaultNamespace.
	Namespace string
	// Machines, if not nil, is handed over to the cluster once it's
	// installed.
	Machines *Machines
	// Seed is what the seed runs with. Its Provider is set by Run.
	Seed seed.Options
	// Wait bounds the wait for the first machine to make the cluster. 0 is
	// two hours: it has to be installed first.
	Wait time.Duration
	// Poll is how often the directory is looked at. 0 is five seconds.
	Poll time.Duration
}

// Result is what the seed made, and what the first machine sent back.
type Result struct {
	*seed.Result
	// Made has the cluster's CAs, the admin's certificate, and the node
	// admin's, for `crucible node`, if the machine made a machine CA.
	Made attest.NewCluster
}

// Run waits for the first machine to make the cluster called name, then
// seeds it from bundle, records that machine, and hands the boot server
// over. It's idempotent, as the seed is: run again, it finds the cluster
// made, and adopts what it finds.
func Run(ctx context.Context, bundle *seed.Bundle, name string, opts Options) (*Result, error) {
	plan, err := bundle.Plan(name)
	if err != nil {
		return nil, err
	}
	if p := plan.ProviderConfig.Spec.Provider; p != v1alpha1.ProviderBareMetal || plan.Cluster.Spec.SelfManaged == nil {
		return nil, fmt.Errorf("cluster %s is on %s; a seed at a site is for a selfManaged cluster on BareMetal", name, p)
	}
	if opts.APIServer == "" || len(opts.AdminKey) == 0 {
		return nil, errors.New("the seed needs the API server's address and the admin's key")
	}
	if opts.Namespace == "" {
		opts.Namespace = DefaultNamespace
	}
	log := opts.Seed.Log

	log.Info("waiting for the first machine to make the cluster", "cluster", name, "directory", string(opts.Dir))
	machine, made, err := waitMade(ctx, opts)
	if err != nil {
		return nil, err
	}
	kubeconfig, err := Kubeconfig(name, opts.APIServer, made, opts.AdminKey)
	if err != nil {
		return nil, err
	}
	c, err := newClient(kubeconfig)
	if err != nil {
		return nil, err
	}
	log.Info("the first machine made the cluster", "machine", machine)

	seedOpts := opts.Seed
	seedOpts.Provider = func(context.Context, *v1alpha1.ProviderConfig) (provider.Provider, error) {
		return &site{Provider: baremetal.New(c), kubeconfig: kubeconfig}, nil
	}
	seeded, err := seed.Run(ctx, bundle, name, seedOpts)
	res := &Result{Result: seeded, Made: made}
	if err != nil {
		return res, err
	}
	if seedOpts.Installer == nil {
		// Without an install the cluster has no Machine kind yet, and
		// nothing to hand over to.
		return res, nil
	}
	if err := recordMachine(ctx, c, opts.Dir, opts.Namespace, machine); err != nil {
		return res, fmt.Errorf("recording the first machine: %w", err)
	}
	if opts.Machines != nil {
		opts.Machines.HandOver(attest.Cluster{Client: c, Namespace: opts.Namespace})
		log.Info("the boot server now records machines in the cluster, which gives each one accepted a token of its own",
			"namespace", opts.Namespace)
	}
	return res, nil
}

// waitMade waits until one machine in the directory has made a cluster.
func waitMade(ctx context.Context, opts Options) (string, attest.NewCluster, error) {
	wait, poll := opts.Wait, opts.Poll
	if wait == 0 {
		wait = 2 * time.Hour
	}
	if poll == 0 {
		poll = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	tick := time.NewTicker(poll)
	defer tick.Stop()
	for {
		made, err := opts.Dir.Clusters()
		if err != nil {
			return "", attest.NewCluster{}, err
		}
		switch len(made) {
		case 0:
		case 1:
			for id, cluster := range made {
				return id, cluster, nil
			}
		default:
			ids := make([]string, 0, len(made))
			for id := range made {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			return "", attest.NewCluster{}, fmt.Errorf("machines %s each made a cluster: "+
				"only one machine's config may say kubeadm init; remove the others' .ca.crt and .admin.crt",
				strings.Join(ids, ", "))
		}
		select {
		case <-ctx.Done():
			return "", attest.NewCluster{}, fmt.Errorf("no machine made the cluster: %w", ctx.Err())
		case <-tick.C:
		}
	}
}

// Kubeconfig reaches the cluster at server as its admin: with the CA and
// the admin's certificate the first machine sent back, and adminKey, which
// has to be the certificate's.
func Kubeconfig(name, server string, made attest.NewCluster, adminKey []byte) ([]byte, error) {
	block, _ := pem.Decode([]byte(made.Admin))
	if block == nil {
		return nil, errors.New("the admin's certificate isn't in PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("the admin's certificate: %w", err)
	}
	key, err := parseKey(adminKey)
	if err != nil {
		return nil, fmt.Errorf("the admin's key: %w", err)
	}
	if public, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || !public.Equal(&key.PublicKey) {
		return nil, errors.New("the admin's certificate isn't for the admin's key: " +
			"the first machine's config has another admin")
	}
	user := name + "-admin"
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[name] = &clientcmdapi.Cluster{Server: server, CertificateAuthorityData: []byte(made.CA)}
	cfg.AuthInfos[user] = &clientcmdapi.AuthInfo{ClientCertificateData: []byte(made.Admin), ClientKeyData: adminKey}
	cfg.Contexts[name] = &clientcmdapi.Context{Cluster: name, AuthInfo: user}
	cfg.CurrentContext = name
	return clientcmd.Write(*cfg)
}

func parseKey(data []byte) (*ecdsa.PrivateKey, error) {
	for rest := data; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, errors.New("no private key in PEM")
		}
		switch block.Type {
		case "EC PRIVATE KEY":
			return x509.ParseECPrivateKey(block.Bytes)
		case "PRIVATE KEY":
			parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, err
			}
			key, ok := parsed.(*ecdsa.PrivateKey)
			if !ok {
				return nil, errors.New("it isn't an ECDSA key")
			}
			return key, nil
		}
	}
}

func newClient(kubeconfig []byte) (client.Client, error) {
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	if err != nil {
		return nil, err
	}
	scheme := runtime.NewScheme()
	if err := errors.Join(corev1.AddToScheme(scheme), v1alpha1.AddToScheme(scheme)); err != nil {
		return nil, err
	}
	// Not cached: whether a machine is accepted has to be true now.
	return client.New(cfg, client.Options{Scheme: scheme})
}

// recordMachine gives the cluster a Machine for the machine that made it,
// accepted, with what it announced of itself. It had none: there was no
// cluster to record it in. Without it, the operator wouldn't repair its
// node, nor could the machine be retired.
func recordMachine(ctx context.Context, c client.Client, dir attest.Dir, namespace, id string) error {
	ns := &corev1.Namespace{Name: namespace}
	if err := c.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
		return err
	}
	announced, err := dir.Announced(id)
	if err != nil {
		return err
	}
	m := &v1alpha1.Machine{Namespace: namespace, Name: id}
	// Whoever put its file in the directory accepted it, and vouched for it
	// whatever its TPM's certificate said. The cluster asks for more, so
	// without acceptWithoutCertificate it would refuse the machine the next
	// time it attested, as after a reinstall.
	m.Spec.Accepted = true
	m.Spec.AcceptWithoutCertificate = announced == nil || announced.Status.Certificate != v1alpha1.TPMVerified
	err = c.Create(ctx, m)
	if apierrors.IsAlreadyExists(err) || announced == nil {
		// Already recorded, by an earlier run or by the machine announcing
		// itself to the cluster since. The cluster's record is newer.
		return client.IgnoreAlreadyExists(err)
	}
	if err != nil {
		return err
	}
	m.Status = announced.Status
	return c.Status().Update(ctx, m)
}

// site is the BareMetal provider as the seed sees it, before the cluster's
// add-ons are installed: no node can be Ready without Cilium, which comes
// after. So a Cluster is Ready once its API server answers, and a NodePool
// at once: its machines join after the handover, when someone accepts them.
type site struct {
	provider.Provider
	kubeconfig []byte
}

func (s *site) Clusters() provider.ExternalClient[*v1alpha1.Cluster] {
	return answers[*v1alpha1.Cluster]{s.Provider.Clusters(), "the API server answers"}
}

func (s *site) NodePools() provider.ExternalClient[*v1alpha1.NodePool] {
	return answers[*v1alpha1.NodePool]{s.Provider.NodePools(), "its machines join once they're accepted"}
}

// Kubeconfig is the admin's, from the first machine.
func (s *site) Kubeconfig(context.Context, *v1alpha1.Cluster) ([]byte, error) {
	return bytes.Clone(s.kubeconfig), nil
}

// answers is Ready when Observe is answered at all.
type answers[T v1alpha1.Managed] struct {
	provider.ExternalClient[T]
	why string
}

func (a answers[T]) Observe(ctx context.Context, obj T) (provider.Observation, error) {
	obs, err := a.ExternalClient.Observe(ctx, obj)
	if err != nil {
		return obs, err
	}
	if !obs.Ready {
		obs.Ready, obs.Message = true, a.why+" ("+obs.Message+")"
	}
	return obs, nil
}

var _ attest.Machines = (*Machines)(nil)
