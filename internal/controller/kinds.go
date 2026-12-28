package controller

import (
	"context"
	"time"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/nodeorders"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

// FieldOwner is the server-side apply field manager crucible-operator
// writes as.
const FieldOwner = "crucible-operator"

// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=networks;clusters;nodepools;identities,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=networks/status;clusters/status;nodepools/status;identities/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=networks/finalizers;clusters/finalizers;nodepools/finalizers;identities/finalizers,verbs=update
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=providerconfigs,verbs=get;list;watch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=providerconfigs/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=secrets,verbs=get
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;patch

// NetworkReconciler returns the Network reconciler.
func NetworkReconciler(c client.Client, p *Providers) *ManagedReconciler[*v1alpha1.Network] {
	return &ManagedReconciler[*v1alpha1.Network]{
		Client: c, Providers: p, Kind: "network",
		New:      func() *v1alpha1.Network { return &v1alpha1.Network{} },
		External: func(p provider.Provider) provider.ExternalClient[*v1alpha1.Network] { return p.Networks() },
	}
}

// ClusterReconciler returns the Cluster reconciler. A Cluster waits for
// its Network.
func ClusterReconciler(c client.Client, p *Providers) *ManagedReconciler[*v1alpha1.Cluster] {
	return &ManagedReconciler[*v1alpha1.Cluster]{
		Client: c, Providers: p, Kind: "cluster",
		New:      func() *v1alpha1.Cluster { return &v1alpha1.Cluster{} },
		External: func(p provider.Provider) provider.ExternalClient[*v1alpha1.Cluster] { return p.Clusters() },
		Dependencies: func(ctx context.Context, c client.Client, obj *v1alpha1.Cluster) error {
			if obj.Spec.NetworkRef.Name == "" {
				// A bare metal cluster has no Network; validation
				// requires one of every other Cluster.
				return nil
			}
			return requireReady(ctx, c, &v1alpha1.Network{}, obj.Namespace, obj.Spec.NetworkRef.Name)
		},
	}
}

// NodePoolReconciler returns the NodePool reconciler. A NodePool waits
// for its Cluster.
func NodePoolReconciler(c client.Client, p *Providers) *ManagedReconciler[*v1alpha1.NodePool] {
	return &ManagedReconciler[*v1alpha1.NodePool]{
		Client: c, Providers: p, Kind: "nodepool",
		New:      func() *v1alpha1.NodePool { return &v1alpha1.NodePool{} },
		External: func(p provider.Provider) provider.ExternalClient[*v1alpha1.NodePool] { return p.NodePools() },
		Dependencies: func(ctx context.Context, c client.Client, obj *v1alpha1.NodePool) error {
			return requireReady(ctx, c, &v1alpha1.Cluster{}, obj.Namespace, obj.Spec.ClusterRef.Name)
		},
	}
}

// IdentityReconciler returns the Identity reconciler. An Identity waits
// for its Cluster, whose OIDC issuer or Pod Identity agent it binds to.
// Once the cloud identity exists, its ServiceAccount gets the annotations
// the provider asks for, if any (Azure's client ID).
func IdentityReconciler(c client.Client, p *Providers) *ManagedReconciler[*v1alpha1.Identity] {
	return &ManagedReconciler[*v1alpha1.Identity]{
		Client: c, Providers: p, Kind: "identity",
		New:      func() *v1alpha1.Identity { return &v1alpha1.Identity{} },
		External: func(p provider.Provider) provider.ExternalClient[*v1alpha1.Identity] { return p.Identities() },
		Dependencies: func(ctx context.Context, c client.Client, obj *v1alpha1.Identity) error {
			return requireReady(ctx, c, &v1alpha1.Cluster{}, obj.Namespace, obj.Spec.ClusterRef.Name)
		},
		AfterEnsure: func(ctx context.Context, c client.Client, obj *v1alpha1.Identity) error {
			return seed.AnnotateServiceAccount(ctx, c, obj, FieldOwner)
		},
	}
}

// ProviderConfigReconciler reports whether a ProviderConfig's credentials
// resolve and its provider is built in.
type ProviderConfigReconciler struct {
	client.Client
	Providers *Providers
}

// Reconcile sets the ProviderConfig's Ready condition.
func (r *ProviderConfigReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	cfg := &v1alpha1.ProviderConfig{}
	if err := r.Get(ctx, types.NamespacedName{Name: req.Name}, cfg); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	cond := metav1.Condition{
		Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue,
		Reason: ReasonAvailable, ObservedGeneration: cfg.Generation,
	}
	if _, _, err := r.Providers.Resolve(ctx, req.Name); err != nil {
		logf.FromContext(ctx).Info("ProviderConfig not usable", "error", err.Error())
		cond.Status, cond.Reason, cond.Message = metav1.ConditionFalse, ReasonProviderError, err.Error()
	}
	if !meta.SetStatusCondition(&cfg.Status.Conditions, cond) {
		return ctrl.Result{RequeueAfter: DefaultResyncInterval}, nil
	}
	return ctrl.Result{RequeueAfter: DefaultResyncInterval}, client.IgnoreNotFound(r.Status().Update(ctx, cfg))
}

// SetupWithManager registers the reconciler.
func (r *ProviderConfigReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(&v1alpha1.ProviderConfig{}).
		Named("providerconfig").
		Complete(r)
}

// DefaultAgentCA is where a hub keeps its argocd-agent CA: the Secret
// `argocd-agentctl pki init` makes.
var DefaultAgentCA = types.NamespacedName{Namespace: "argocd", Name: "argocd-agent-ca"}

// Options tune Setup.
type Options struct {
	// Poll is how soon a resource that isn't Ready is looked at again; 0
	// means DefaultPollInterval.
	Poll time.Duration
	// AgentCA is the hub's argocd-agent CA; empty means DefaultAgentCA.
	AgentCA types.NamespacedName
	// RenewBefore is how long before a workload agent's certificate
	// expires the hub renews it; 0 means DefaultRenewBefore.
	RenewBefore time.Duration
	// RenewRetry is how soon a failed renewal is tried again; 0 means
	// DefaultRenewRetry.
	RenewRetry time.Duration
	// Repair is what's done about broken bare metal nodes.
	Repair RepairOptions
	// NetworkDevices runs the NetworkDevice controller.
	NetworkDevices bool
	// Backup takes snapshots of etcd for self-managed Clusters that ask
	// for them.
	Backup bool
	// Certificates has self-managed Clusters' control-plane nodes renew
	// kubeadm's certificates before they run out.
	Certificates bool
	// Upgrades rolls self-managed Clusters' releases out over their nodes.
	Upgrades bool
	// Storage applies the storage network, and with rook the CephCluster,
	// of self-managed Clusters that have a storageNetwork.
	Storage bool
	// LoadBalancer gives Services of self-managed Clusters with a
	// loadBalancer their addresses.
	LoadBalancer bool
	// NodeOrders hands the orders written on self-managed nodes' Nodes to
	// their agents too, through the agents' API. It does nothing on a
	// cluster without self-managed nodes.
	NodeOrders bool
	// KeyServers names the Secret with the site's key servers and the
	// cluster's withdraw key. Without it retired machines aren't withdrawn
	// from the key servers.
	KeyServers types.NamespacedName
}

// Setup registers every crucible controller with mgr.
func Setup(mgr ctrl.Manager, opts Options) error {
	poll := opts.Poll
	agentCA := opts.AgentCA
	if agentCA.Name == "" {
		agentCA = DefaultAgentCA
	}
	c := mgr.GetClient()
	p := &Providers{Client: c, Reader: mgr.GetAPIReader()}
	if err := (&ProviderConfigReconciler{Client: c, Providers: p}).SetupWithManager(mgr); err != nil {
		return err
	}
	if err := withPoll(NetworkReconciler(c, p), poll).SetupWithManager(mgr); err != nil {
		return err
	}
	if err := withPoll(ClusterReconciler(c, p), poll).SetupWithManager(mgr); err != nil {
		return err
	}
	if err := withPoll(NodePoolReconciler(c, p), poll).SetupWithManager(mgr); err != nil {
		return err
	}
	if err := withPoll(IdentityReconciler(c, p), poll).SetupWithManager(mgr); err != nil {
		return err
	}
	var orders NodeOrders
	if opts.NodeOrders {
		d := &nodeorders.Deliverer{Client: c, Reader: mgr.GetAPIReader()}
		if err := mgr.Add(d); err != nil {
			return err
		}
		orders = d
	}
	if opts.Repair.Mode != RepairOff && opts.Repair.Mode != "" {
		r := &RepairReconciler{Client: c, Reader: mgr.GetAPIReader(), Options: opts.Repair, Orders: orders}
		if err := r.SetupWithManager(mgr); err != nil {
			return err
		}
		if err := (&BMCReconciler{Client: c, Reader: mgr.GetAPIReader()}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.NetworkDevices {
		if err := (&NetworkDeviceReconciler{Client: c, Reader: mgr.GetAPIReader()}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.Backup {
		if err := (&BackupReconciler{Client: c, Reader: mgr.GetAPIReader(), Orders: orders}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.Certificates {
		if err := (&CertificatesReconciler{Client: c, Reader: mgr.GetAPIReader(), Orders: orders}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.Upgrades {
		if err := (&UpgradeReconciler{Client: c, Reader: mgr.GetAPIReader(), Orders: orders}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.Storage {
		if err := (&StorageReconciler{Client: c, Reader: mgr.GetAPIReader()}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.LoadBalancer {
		if err := (&LoadBalancerReconciler{Client: c}).SetupWithManager(mgr); err != nil {
			return err
		}
	}
	if opts.KeyServers.Name != "" {
		r := &WithdrawReconciler{Client: c, Reader: mgr.GetAPIReader(), Config: opts.KeyServers}
		if err := r.SetupWithManager(mgr); err != nil {
			return err
		}
	}
	return (&SeedReconciler{
		Client: c, Providers: p, PollInterval: poll, AgentCA: agentCA,
		RenewBefore: opts.RenewBefore, RenewRetry: opts.RenewRetry,
	}).SetupWithManager(mgr)
}

func withPoll[T v1alpha1.Managed](r *ManagedReconciler[T], poll time.Duration) *ManagedReconciler[T] {
	r.PollInterval = poll
	return r
}
