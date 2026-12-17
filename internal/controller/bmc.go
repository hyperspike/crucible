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
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/redfish"
)

const (
	// BMCs have no watch, so they're asked now and then.
	bmcPoll  = time.Hour
	bmcRetry = 5 * time.Minute

	reasonUsable   = "Usable"
	reasonUnusable = "Unusable"
)

// BMCReconciler remembers the certificate of each Machine's BMC, and finds out
// whether the BMC can be used before that's needed. It changes nothing on it.
type BMCReconciler struct {
	Client client.Client
	// Reader doesn't cache, as the operator can't list Secrets.
	Reader client.Reader
}

// Reconcile asks the BMC of one Machine.
func (r *BMCReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	m := &v1alpha1.Machine{}
	if err := r.Reader.Get(ctx, req.NamespacedName, m); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	before := m.DeepCopy()
	var result ctrl.Result
	if bmc := m.Spec.BMC; bmc == nil {
		m.Status.BMC = nil
		meta.RemoveStatusCondition(&m.Status.Conditions, v1alpha1.ConditionPowerControl)
	} else {
		condition := metav1.Condition{
			Type: v1alpha1.ConditionPowerControl, Status: metav1.ConditionTrue, Reason: reasonUsable,
			Message: "the BMC is this machine's, and takes the password", ObservedGeneration: m.Generation,
		}
		result.RequeueAfter = bmcPoll
		if err := r.check(ctx, m); err != nil {
			condition.Status, condition.Reason, condition.Message = metav1.ConditionFalse, reasonUnusable, err.Error()
			result.RequeueAfter = bmcRetry
		}
		meta.SetStatusCondition(&m.Status.Conditions, condition)
	}
	if equality.Semantic.DeepEqual(before.Status, m.Status) {
		return result, nil
	}
	// The conditions are written whole, and one of them is the RepairReconciler's.
	patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
	err := r.Client.Status().Patch(ctx, m, patch)
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return result, client.IgnoreNotFound(err)
}

func (r *BMCReconciler) check(ctx context.Context, m *v1alpha1.Machine) error {
	if s := m.Status.BMC; s == nil || s.Address != m.Spec.BMC.Address {
		m.Status.BMC = nil
		certificate, err := redfish.Fingerprint(ctx, m.Spec.BMC.Address)
		if err != nil {
			return err
		}
		m.Status.BMC = &v1alpha1.BMCStatus{Address: m.Spec.BMC.Address, CertificateSHA256: certificate}
	}
	_, err := bmcSystem(ctx, r.Reader, m)
	return err
}

// bmcSystem finds a Machine through its BMC.
func bmcSystem(ctx context.Context, c client.Reader, m *v1alpha1.Machine) (*redfish.System, error) {
	bmc := m.Spec.BMC
	certificate := bmc.CertificateSHA256
	if certificate == "" {
		if m.Status.BMC == nil || m.Status.BMC.Address != bmc.Address {
			return nil, errors.New("it was never reached")
		}
		certificate = m.Status.BMC.CertificateSHA256
	}
	secret := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: m.Namespace, Name: bmc.CredentialsSecretRef.Name}, secret); err != nil {
		return nil, err
	}
	// Whoever may write Machines says where the password is sent. So it can't be
	// any Secret that happens to be there.
	if secret.Type != corev1.SecretTypeBasicAuth {
		return nil, fmt.Errorf("the Secret %s isn't of the type %s", secret.Name, corev1.SecretTypeBasicAuth)
	}
	username, password := string(secret.Data[corev1.BasicAuthUsernameKey]), string(secret.Data[corev1.BasicAuthPasswordKey])
	if username == "" || password == "" {
		return nil, fmt.Errorf("the Secret %s has no username or no password", secret.Name)
	}
	api, err := redfish.New(bmc.Address, username, password, certificate)
	if err != nil {
		return nil, err
	}
	serial := bmc.Serial
	if serial == "" {
		serial = m.Status.Serial
	}
	return api.System(ctx, serial)
}

// SetupWithManager registers the reconciler.
func (r *BMCReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("bmc").
		// Not on a new status: it writes one itself.
		For(&v1alpha1.Machine{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		// Some may take long to say nothing.
		WithOptions(controller.Options{MaxConcurrentReconciles: 8}).
		Complete(r)
}
