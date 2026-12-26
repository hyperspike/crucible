package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/storage"
)

// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;create;patch
// +kubebuilder:rbac:groups=k8s.cni.cncf.io,resources=network-attachment-definitions,verbs=get;create;patch
// +kubebuilder:rbac:groups=ceph.rook.io,resources=cephclusters;cephblockpools;cephfilesystems,verbs=get;create;patch
// +kubebuilder:rbac:groups=storage.k8s.io,resources=storageclasses,verbs=get;create
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=machines,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch

const (
	// StorageFieldOwner is the field manager the operator applies the
	// storage network's definition, and the CephCluster's nodes, as.
	StorageFieldOwner = "crucible-storage"

	// storageRetry is how soon a Cluster whose storage is waiting, such as
	// for Rook's CRDs, is looked at again: CRDs have no watch here.
	storageRetry = time.Minute

	reasonStorageApplied    = "Applied"
	reasonWaitingForMultus  = "WaitingForMultus"
	reasonWaitingForRook    = "WaitingForRook"
	reasonStorageApplyError = "ApplyError"
)

// StorageReconciler gives a self-managed Cluster the storage its spec asks
// for (docs/on-prem.md): the NetworkAttachmentDefinition that puts Ceph's
// pods on the storage network, and with rook a CephCluster on the Machines'
// storageDisks. The CephCluster, its pool, filesystem and StorageClasses are
// created once, as a starting point that git takes over; after that only the
// CephCluster's spec.storage.nodes is kept, so a Machine accepted later gets
// its OSDs without anyone editing the CephCluster.
type StorageReconciler struct {
	Client client.Client
	// Reader doesn't cache. Rook's kinds may not exist yet, and a cached
	// read of a kind the API server doesn't serve fails until the operator
	// restarts.
	Reader client.Reader
}

// Reconcile applies one Cluster's storage, and says how that went in its
// StorageReady condition.
func (r *StorageReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	c := &v1alpha1.Cluster{}
	if err := r.Client.Get(ctx, req.NamespacedName, c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	before := c.DeepCopy()
	var cond metav1.Condition
	if c.Spec.SelfManaged == nil || c.Spec.SelfManaged.StorageNetwork == nil {
		// Taking storageNetwork out leaves what was applied: Ceph's data
		// may be on it.
		meta.RemoveStatusCondition(&c.Status.Conditions, v1alpha1.ConditionStorageReady)
	} else {
		cond = r.apply(ctx, c)
		cond.Type, cond.ObservedGeneration = v1alpha1.ConditionStorageReady, c.Generation
		meta.SetStatusCondition(&c.Status.Conditions, cond)
	}
	if !equality.Semantic.DeepEqual(before.Status, c.Status) {
		if err := r.Client.Status().Update(ctx, c); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	if cond.Type != "" && cond.Status != metav1.ConditionTrue {
		return ctrl.Result{RequeueAfter: storageRetry}, nil
	}
	return ctrl.Result{}, nil
}

// apply applies the Cluster's storage, and returns what to say of it.
func (r *StorageReconciler) apply(ctx context.Context, c *v1alpha1.Cluster) metav1.Condition {
	sm := c.Spec.SelfManaged
	failed := func(reason string, err error) metav1.Condition {
		return metav1.Condition{Status: metav1.ConditionFalse, Reason: reason, Message: err.Error()}
	}

	ns := &unstructured.Unstructured{}
	ns.SetAPIVersion("v1")
	ns.SetKind("Namespace")
	ns.SetName(storage.Namespace)
	// OSDs open the host's disks and the CSI node plugins mount volumes for
	// kubelet, as the Rook add-on's namespace says too.
	ns.SetLabels(map[string]string{"pod-security.kubernetes.io/enforce": "privileged"})
	if err := r.applyObject(ctx, ns); err != nil {
		return failed(reasonStorageApplyError, fmt.Errorf("namespace %s: %w", storage.Namespace, err))
	}
	nad, err := storage.NetworkDefinition(sm.StorageNetwork)
	if err != nil {
		return failed(reasonStorageApplyError, err)
	}
	if err := r.applyObject(ctx, nad); err != nil {
		if meta.IsNoMatchError(err) {
			return failed(reasonWaitingForMultus, errors.New("no NetworkAttachmentDefinition kind is served yet: install Multus"))
		}
		return failed(reasonStorageApplyError, fmt.Errorf("NetworkAttachmentDefinition %s/%s: %w", storage.Namespace, storage.NetworkName, err))
	}
	if sm.Rook == nil {
		return metav1.Condition{Status: metav1.ConditionTrue, Reason: reasonStorageApplied,
			Message: "the storage network's definition is applied"}
	}

	machines := &v1alpha1.MachineList{}
	if err := r.Client.List(ctx, machines); err != nil {
		return failed(reasonStorageApplyError, fmt.Errorf("machines: %w", err))
	}
	kubeNodes := &corev1.NodeList{}
	if err := r.Client.List(ctx, kubeNodes); err != nil {
		return failed(reasonStorageApplyError, fmt.Errorf("nodes: %w", err))
	}
	nodes := storage.Nodes(machines.Items, kubeNodes.Items)
	if err := r.applyCeph(ctx, sm.StorageNetwork, nodes); err != nil {
		if meta.IsNoMatchError(err) {
			return failed(reasonWaitingForRook, errors.New("no CephCluster kind is served yet: install the Rook operator"))
		}
		return failed(reasonStorageApplyError, err)
	}
	return metav1.Condition{Status: metav1.ConditionTrue, Reason: reasonStorageApplied,
		Message: fmt.Sprintf("the storage network and the CephCluster are applied, with %d nodes for OSDs", len(nodes))}
}

// applyCeph creates the CephCluster and the rest if there's no CephCluster,
// and otherwise applies only its nodes.
func (r *StorageReconciler) applyCeph(ctx context.Context, sn *v1alpha1.StorageNetwork, nodes []storage.Node) error {
	existing := &unstructured.Unstructured{}
	existing.SetGroupVersionKind(storage.CephClusterGVK)
	err := r.Reader.Get(ctx, client.ObjectKey{Namespace: storage.Namespace, Name: storage.CephClusterName}, existing)
	switch {
	case err == nil:
		part, err := storage.CephStorageNodes(nodes)
		if err != nil {
			return err
		}
		if err := r.applyObject(ctx, part); err != nil {
			return fmt.Errorf("CephCluster %s/%s: %w", storage.Namespace, storage.CephClusterName, err)
		}
		return nil
	case !apierrors.IsNotFound(err):
		return err
	}

	objs, err := storage.Ceph(sn, nodes)
	if err != nil {
		return err
	}
	// The CephCluster comes first, and the rest are created only once it
	// has been: should one of the others be missing later, it's because
	// someone removed it from git, and it stays removed.
	for _, o := range objs {
		err := r.Client.Create(ctx, o, client.FieldOwner(StorageFieldOwner))
		if err != nil && !apierrors.IsAlreadyExists(err) {
			return fmt.Errorf("%s %s: %w", o.GetKind(), o.GetName(), err)
		}
	}
	return nil
}

func (r *StorageReconciler) applyObject(ctx context.Context, u *unstructured.Unstructured) error {
	return r.Client.Apply(ctx, client.ApplyConfigurationFromUnstructured(u),
		client.FieldOwner(StorageFieldOwner), client.ForceOwnership)
}

// SetupWithManager registers the reconciler. A Machine's change, and a node
// that says which machine it runs on, such as one that just joined, wake
// every Cluster with rook: a site's Machines are all its one cluster's.
func (r *StorageReconciler) SetupWithManager(mgr ctrl.Manager) error {
	wake := func(ctx context.Context, o client.Object) []reconcile.Request {
		if _, isNode := o.(*corev1.Node); isNode && o.GetAnnotations()[v1alpha1.AnnotationMachine] == "" {
			return nil
		}
		clusters := &v1alpha1.ClusterList{}
		if err := r.Client.List(ctx, clusters); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for _, c := range clusters.Items {
			if c.Spec.SelfManaged != nil && c.Spec.SelfManaged.Rook != nil {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&c)})
			}
		}
		return reqs
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("storage").
		For(&v1alpha1.Cluster{}).
		Watches(&v1alpha1.Machine{}, handler.EnqueueRequestsFromMapFunc(wake)).
		Watches(&corev1.Node{}, handler.EnqueueRequestsFromMapFunc(wake)).
		Complete(r)
}
