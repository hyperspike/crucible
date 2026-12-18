// Package controller holds crucible-operator's reconcilers.
//
// Network, Cluster, NodePool and Identity share one generic reconciler,
// ManagedReconciler: resolve the ProviderConfig, wait for dependencies,
// then provider.Ensure. Each kind only supplies its ExternalClient and its
// dependencies.
package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Condition reasons.
const (
	ReasonAvailable       = "Available"
	ReasonProvisioning    = "Provisioning"
	ReasonWaiting         = "WaitingForDependency"
	ReasonProviderError   = "ProviderConfigError"
	ReasonReconcileError  = "ReconcileError"
	ReasonReconcileOK     = "ReconcileSuccess"
	ReasonDeleting        = "Deleting"
	ReasonUnsupportedKind = "Unsupported"
)

const (
	// DefaultPollInterval is how soon a resource that isn't Ready yet is
	// looked at again. Clouds have no watch, so this is polling.
	DefaultPollInterval = 15 * time.Second
	// DefaultResyncInterval is how often a Ready resource is compared with
	// the cloud, to catch drift made outside crucible.
	DefaultResyncInterval = 10 * time.Minute
)

// errWaiting says a dependency isn't Ready yet. It is not a failure.
type errWaiting struct{ msg string }

func (e errWaiting) Error() string { return e.msg }

// ManagedReconciler reconciles one managed kind.
type ManagedReconciler[T v1alpha1.Managed] struct {
	client.Client
	Providers *Providers
	// Kind names the controller, such as "network".
	Kind string
	// New returns an empty object of the kind.
	New func() T
	// External picks the kind's client from a Provider.
	External func(provider.Provider) provider.ExternalClient[T]
	// Dependencies returns an errWaiting while an object this one needs,
	// such as a Cluster's Network, isn't Ready. nil means none.
	Dependencies func(ctx context.Context, c client.Client, obj T) error
	// AfterEnsure does what the cluster needs once the cloud resource
	// exists, such as annotating an Identity's ServiceAccount. nil means
	// nothing.
	AfterEnsure func(ctx context.Context, c client.Client, obj T) error

	PollInterval   time.Duration
	ResyncInterval time.Duration
}

// Reconcile drives one object towards its spec.
func (r *ManagedReconciler[T]) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)
	obj := r.New()
	if err := r.Get(ctx, req.NamespacedName, obj); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	spec := obj.Managed()
	if spec.ProviderConfigRef.Name == "" {
		// A self-managed Cluster on bare metal: nothing of it is in a
		// cloud, and other controllers act on its settings.
		return ctrl.Result{}, nil
	}
	_, prov, provErr := r.Providers.Resolve(ctx, spec.ProviderConfigRef.Name)

	if !obj.GetDeletionTimestamp().IsZero() {
		return r.finalize(ctx, obj, prov, provErr)
	}

	if provErr != nil {
		r.mark(obj, metav1.ConditionFalse, ReasonProviderError, provErr.Error(), false, "")
		return r.finish(ctx, obj, false)
	}

	if !controllerutil.ContainsFinalizer(obj, v1alpha1.Finalizer) {
		controllerutil.AddFinalizer(obj, v1alpha1.Finalizer)
		if err := r.Update(ctx, obj); err != nil {
			return ctrl.Result{}, err
		}
	}

	if r.Dependencies != nil {
		if err := r.Dependencies(ctx, r.Client, obj); err != nil {
			var w errWaiting
			if !errors.As(err, &w) {
				return ctrl.Result{}, err
			}
			r.mark(obj, metav1.ConditionTrue, ReasonReconcileOK, "", false, w.msg)
			meta.SetStatusCondition(&obj.ManagedStatus().Conditions, metav1.Condition{
				Type: v1alpha1.ConditionReady, Status: metav1.ConditionFalse,
				Reason: ReasonWaiting, Message: w.msg, ObservedGeneration: obj.GetGeneration(),
			})
			return r.finish(ctx, obj, false)
		}
	}

	obs, err := provider.Ensure(ctx, r.External(prov), obj)
	if err != nil {
		reason := ReasonReconcileError
		if errors.Is(err, provider.ErrUnsupported) {
			reason = ReasonUnsupportedKind
		}
		log.Error(err, "reconcile failed", "kind", r.Kind)
		r.mark(obj, metav1.ConditionFalse, reason, err.Error(), false, "")
		return r.finish(ctx, obj, false)
	}
	if r.AfterEnsure != nil && obs.Exists {
		if err := r.AfterEnsure(ctx, r.Client, obj); err != nil {
			log.Error(err, "reconcile failed", "kind", r.Kind)
			r.mark(obj, metav1.ConditionFalse, ReasonReconcileError, err.Error(), false, "")
			return r.finish(ctx, obj, false)
		}
	}
	r.mark(obj, metav1.ConditionTrue, ReasonReconcileOK, "", obs.Ready, obs.Message)
	return r.finish(ctx, obj, obs.Ready)
}

// finalize carries out the DeletionPolicy, then drops the finalizer.
func (r *ManagedReconciler[T]) finalize(ctx context.Context, obj T, prov provider.Provider, provErr error) (ctrl.Result, error) {
	if !controllerutil.ContainsFinalizer(obj, v1alpha1.Finalizer) {
		return ctrl.Result{}, nil
	}
	if obj.Managed().DeletionPolicy == v1alpha1.DeletionDelete {
		if provErr != nil {
			// Without the provider the cloud resource can't be deleted, and
			// dropping the finalizer would leak it silently.
			r.mark(obj, metav1.ConditionFalse, ReasonProviderError, provErr.Error(), false, "")
			return r.finish(ctx, obj, false)
		}
		ext := r.External(prov)
		obs, err := ext.Observe(ctx, obj)
		if err != nil {
			return ctrl.Result{}, fmt.Errorf("observe before delete: %w", err)
		}
		if obs.Exists {
			if err := ext.Delete(ctx, obj); err != nil {
				return ctrl.Result{}, fmt.Errorf("delete: %w", err)
			}
			// Deleting takes the cloud a while; look again until it's gone.
			obs, err = ext.Observe(ctx, obj)
			if err != nil {
				return ctrl.Result{}, fmt.Errorf("observe after delete: %w", err)
			}
			if obs.Exists {
				r.mark(obj, metav1.ConditionTrue, ReasonReconcileOK, "", false, "deleting")
				return r.finish(ctx, obj, false)
			}
		}
	}
	controllerutil.RemoveFinalizer(obj, v1alpha1.Finalizer)
	return ctrl.Result{}, client.IgnoreNotFound(r.Update(ctx, obj))
}

// mark sets Synced and Ready in memory; finish writes them.
func (r *ManagedReconciler[T]) mark(obj T, synced metav1.ConditionStatus, syncReason, syncMsg string, ready bool, readyMsg string) {
	st := obj.ManagedStatus()
	gen := obj.GetGeneration()
	meta.SetStatusCondition(&st.Conditions, metav1.Condition{
		Type: v1alpha1.ConditionSynced, Status: synced, Reason: syncReason,
		Message: syncMsg, ObservedGeneration: gen,
	})
	cond := metav1.Condition{
		Type: v1alpha1.ConditionReady, Status: metav1.ConditionFalse,
		Reason: ReasonProvisioning, Message: readyMsg, ObservedGeneration: gen,
	}
	if ready {
		cond.Status, cond.Reason = metav1.ConditionTrue, ReasonAvailable
	}
	if synced != metav1.ConditionTrue {
		cond.Reason, cond.Message = syncReason, "see the Synced condition"
	}
	if !obj.GetDeletionTimestamp().IsZero() {
		cond.Reason = ReasonDeleting
	}
	meta.SetStatusCondition(&st.Conditions, cond)
	st.ObservedGeneration = gen
}

// finish writes the status once, and schedules the next look: soon while
// the resource isn't Ready, rarely once it is.
func (r *ManagedReconciler[T]) finish(ctx context.Context, obj T, ready bool) (ctrl.Result, error) {
	if err := r.Status().Update(ctx, obj); err != nil {
		if apierrors.IsConflict(err) {
			return ctrl.Result{RequeueAfter: time.Second}, nil
		}
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if ready {
		return ctrl.Result{RequeueAfter: orDefault(r.ResyncInterval, DefaultResyncInterval)}, nil
	}
	return ctrl.Result{RequeueAfter: orDefault(r.PollInterval, DefaultPollInterval)}, nil
}

// SetupWithManager registers the reconciler.
func (r *ManagedReconciler[T]) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		For(r.New()).
		Named(r.Kind).
		Complete(r)
}

func orDefault(d, def time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return def
}

// requireReady returns errWaiting unless the named object is Ready.
func requireReady(ctx context.Context, c client.Client, obj v1alpha1.Managed, namespace, name string) error {
	kind := fmt.Sprintf("%T", obj)[len("*v1alpha1."):]
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, obj); err != nil {
		if apierrors.IsNotFound(err) {
			return errWaiting{fmt.Sprintf("%s %s does not exist", kind, name)}
		}
		return err
	}
	if !meta.IsStatusConditionTrue(obj.ManagedStatus().Conditions, v1alpha1.ConditionReady) {
		return errWaiting{fmt.Sprintf("%s %s is not Ready", kind, name)}
	}
	return nil
}
