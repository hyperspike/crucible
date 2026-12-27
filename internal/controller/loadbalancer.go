package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

// +kubebuilder:rbac:groups=cilium.io,resources=ciliumloadbalancerippools;ciliumbgpadvertisements,verbs=get;create;patch

const (
	// LoadBalancerFieldOwner is the field manager the operator applies the
	// pool of Services' addresses, and their announcement, as.
	LoadBalancerFieldOwner = "crucible-load-balancer"

	// LoadBalancerName names the pool and the announcement.
	LoadBalancerName = "services"
	// LabelAnnounce is on the BGP advertisements the site's peering sends:
	// the API server's address (config/addons/baremetal/api-address.yaml)
	// and the Services'.
	LabelAnnounce = "crucible.hyperspike.io/announce"
	// labelAPIAddress marks the API server's Service, whose address has a
	// pool of its own.
	labelAPIAddress = "crucible.hyperspike.io/api-address"

	// loadBalancerRetry is how soon a Cluster waiting for Cilium's CRDs is
	// looked at again: CRDs have no watch here.
	loadBalancerRetry = time.Minute

	reasonLoadBalancerApplied = "Applied"
	reasonWaitingForCilium    = "WaitingForCilium"
	reasonLoadBalancerError   = "ApplyError"
)

// LoadBalancerReconciler gives a self-managed Cluster's Services of type
// LoadBalancer addresses from spec.selfManaged.loadBalancer: a Cilium pool
// of them, and an advertisement that the control-plane nodes' BGP peering
// with the site's router sends.
type LoadBalancerReconciler struct {
	Client client.Client
}

// Reconcile applies one Cluster's pool, and says how that went in its
// LoadBalancerReady condition.
func (r *LoadBalancerReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	c := &v1alpha1.Cluster{}
	if err := r.Client.Get(ctx, req.NamespacedName, c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	before := c.DeepCopy()
	var cond metav1.Condition
	if c.Spec.SelfManaged == nil || c.Spec.SelfManaged.LoadBalancer == nil {
		// Taking loadBalancer out leaves the pool: Services keep the
		// addresses people and DNS already know them by.
		meta.RemoveStatusCondition(&c.Status.Conditions, v1alpha1.ConditionLoadBalancerReady)
	} else {
		cond = r.apply(ctx, c.Spec.SelfManaged.LoadBalancer)
		cond.Type, cond.ObservedGeneration = v1alpha1.ConditionLoadBalancerReady, c.Generation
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
		return ctrl.Result{RequeueAfter: loadBalancerRetry}, nil
	}
	return ctrl.Result{}, nil
}

func (r *LoadBalancerReconciler) apply(ctx context.Context, lb *v1alpha1.SelfManagedLoadBalancer) metav1.Condition {
	for _, o := range LoadBalancerObjects(lb) {
		err := r.Client.Apply(ctx, client.ApplyConfigurationFromUnstructured(o),
			client.FieldOwner(LoadBalancerFieldOwner), client.ForceOwnership)
		if meta.IsNoMatchError(err) {
			return metav1.Condition{Status: metav1.ConditionFalse, Reason: reasonWaitingForCilium,
				Message: errors.New("no " + o.GetKind() + " kind is served yet: install Cilium").Error()}
		}
		if err != nil {
			return metav1.Condition{Status: metav1.ConditionFalse, Reason: reasonLoadBalancerError,
				Message: fmt.Sprintf("%s %s: %v", o.GetKind(), o.GetName(), err)}
		}
	}
	return metav1.Condition{Status: metav1.ConditionTrue, Reason: reasonLoadBalancerApplied,
		Message: fmt.Sprintf("Services get addresses from %v", lb.Addresses)}
}

// LoadBalancerObjects are the pool of every Service's address but the API
// server's, and its announcement over BGP.
func LoadBalancerObjects(lb *v1alpha1.SelfManagedLoadBalancer) []*unstructured.Unstructured {
	// Cilium's way to select every Service: an empty selector selects none.
	notAPI := map[string]any{"matchExpressions": []any{map[string]any{
		"key": labelAPIAddress, "operator": "NotIn", "values": []any{"true"},
	}}}
	blocks := make([]any, 0, len(lb.Addresses))
	for _, a := range slices.Sorted(slices.Values(lb.Addresses)) {
		blocks = append(blocks, map[string]any{"cidr": a})
	}
	pool := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumLoadBalancerIPPool",
		"metadata": map[string]any{"name": LoadBalancerName},
		// Not a range's network or broadcast address, which Cilium gives
		// out otherwise, and some clients and routers treat apart.
		"spec": map[string]any{"blocks": blocks, "serviceSelector": notAPI, "allowFirstLastIPs": "No"},
	}}
	advertisement := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cilium.io/v2", "kind": "CiliumBGPAdvertisement",
		"metadata": map[string]any{"name": LoadBalancerName, "labels": map[string]any{LabelAnnounce: LoadBalancerName}},
		"spec": map[string]any{"advertisements": []any{map[string]any{
			"advertisementType": "Service",
			"service":           map[string]any{"addresses": []any{"LoadBalancerIP"}},
			"selector":          notAPI,
		}}},
	}}
	return []*unstructured.Unstructured{pool, advertisement}
}

// SetupWithManager registers the reconciler.
func (r *LoadBalancerReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("load-balancer").
		For(&v1alpha1.Cluster{}).
		Complete(r)
}
