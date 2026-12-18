package controller

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/attest"
)

const (
	// The keys of the Secret that --key-servers names.
	KeyServersKey  = "key-servers.json"
	WithdrawKeyKey = "withdraw.key"

	// A key server that's away is asked again this often.
	withdrawRetry   = time.Minute
	withdrawTimeout = 10 * time.Second

	reasonWithdrawn   = "Withdrawn"
	reasonWithdrawing = "Withdrawing"
)

var withdrawing = prometheus.NewGauge(prometheus.GaugeOpts{
	Name: "crucible_machines_withdrawing",
	Help: "Retired machines that some key server may still give a boot key to.",
})

func init() { metrics.Registry.MustRegister(withdrawing) }

// KeyServers is what the operator knows of the site's key servers, in
// key-servers.json.
type KeyServers struct {
	// Cluster is the name of this cluster's file on them, without .json.
	Cluster string `json:"cluster"`
	// Servers are as in the nodes' machine configs.
	Servers []KeyServer `json:"servers"`
}

// KeyServer is one of them.
type KeyServer struct {
	URL string `json:"url"`
	// Key is the server's public key, in base64 DER.
	Key string `json:"key"`
}

// WithdrawReconciler has the key servers withdraw retired machines, so that
// they get no boot key at their next boot. A key server keeps that until a
// person there undoes it, so nothing is done when a machine is no longer
// retired.
type WithdrawReconciler struct {
	Client client.Client
	// Reader doesn't cache, as the operator can't list Secrets.
	Reader client.Reader
	// Config names the Secret with KeyServersKey and WithdrawKeyKey.
	Config types.NamespacedName
	HTTP   *http.Client
	Now    func() time.Time

	// pending are the machines being withdrawn, for the gauge.
	pending map[types.NamespacedName]bool
}

// Reconcile withdraws one Machine, if it's retired.
func (r *WithdrawReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	m := &v1alpha1.Machine{}
	if err := r.Client.Get(ctx, req.NamespacedName, m); err != nil {
		r.setPending(req.NamespacedName, false)
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	was := meta.FindStatusCondition(m.Status.Conditions, v1alpha1.ConditionWithdrawn)
	// Once more if the spec changed, such as retired set again after a person
	// restored the machine on a key server. Saying it again changes nothing.
	done := was != nil && was.Status == metav1.ConditionTrue && was.ObservedGeneration == m.Generation
	if !m.Spec.Retired || done {
		r.setPending(req.NamespacedName, false)
		return ctrl.Result{}, nil
	}
	r.setPending(req.NamespacedName, true)
	before := m.DeepCopy()
	condition := metav1.Condition{
		Type: v1alpha1.ConditionWithdrawn, Status: metav1.ConditionTrue, Reason: reasonWithdrawn,
		ObservedGeneration: m.Generation,
	}
	var result ctrl.Result
	if n, of, err := r.withdraw(ctx, m.Name); err != nil {
		condition.Status, condition.Reason = metav1.ConditionFalse, reasonWithdrawing
		condition.Message = fmt.Sprintf("withdrawn on %d of %d key servers: %v", n, of, err)
		result.RequeueAfter = withdrawRetry
	} else {
		condition.Message = fmt.Sprintf("withdrawn on all %d key servers", of)
		r.setPending(req.NamespacedName, false)
		logf.FromContext(ctx).Info("withdrew a retired machine from the key servers", "machine", m.Name, "servers", of)
	}
	meta.SetStatusCondition(&m.Status.Conditions, condition)
	if equality.Semantic.DeepEqual(before.Status, m.Status) {
		return result, nil
	}
	// The conditions are written whole, and others are other reconcilers'.
	patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
	err := r.Client.Status().Patch(ctx, m, patch)
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return result, client.IgnoreNotFound(err)
}

// withdraw tells every key server, and returns how many have it.
func (r *WithdrawReconciler) withdraw(ctx context.Context, machine string) (int, int, error) {
	servers, key, err := r.config(ctx)
	if err != nil {
		return 0, 0, err
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	req, err := attest.SignWithdrawal(key, attest.Withdrawal{
		Cluster: servers.Cluster, Machine: machine, Time: now().Unix(),
	})
	if err != nil {
		return 0, len(servers.Servers), err
	}
	httpClient := r.HTTP
	if httpClient == nil {
		httpClient = &http.Client{}
	}
	n := 0
	var errs []error
	for _, s := range servers.Servers {
		one, cancel := context.WithTimeout(ctx, withdrawTimeout)
		err := attest.Withdraw(one, httpClient, s.URL, s.Key, req)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.URL, err))
			continue
		}
		n++
	}
	return n, len(servers.Servers), errors.Join(errs...)
}

func (r *WithdrawReconciler) config(ctx context.Context) (*KeyServers, crypto.Signer, error) {
	secret := &corev1.Secret{}
	if err := r.Reader.Get(ctx, r.Config, secret); err != nil {
		return nil, nil, fmt.Errorf("the key servers' Secret %s: %w", r.Config, err)
	}
	servers := &KeyServers{}
	if err := json.Unmarshal(secret.Data[KeyServersKey], servers); err != nil {
		return nil, nil, fmt.Errorf("%s in %s: %w", KeyServersKey, r.Config, err)
	}
	if servers.Cluster == "" || len(servers.Servers) == 0 {
		return nil, nil, fmt.Errorf("%s in %s names no cluster, or no key servers", KeyServersKey, r.Config)
	}
	key, err := parseWithdrawKey(secret.Data[WithdrawKeyKey])
	if err != nil {
		return nil, nil, fmt.Errorf("%s in %s: %w", WithdrawKeyKey, r.Config, err)
	}
	return servers, key, nil
}

func parseWithdrawKey(raw []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(raw)
	if block == nil || !strings.HasSuffix(block.Type, "PRIVATE KEY") {
		return nil, errors.New("it isn't a private key in PEM")
	}
	var key any
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		if key, err = x509.ParseECPrivateKey(block.Bytes); err != nil {
			return nil, err
		}
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("it isn't an ECDSA P-256 key")
	}
	return ec, nil
}

func (r *WithdrawReconciler) setPending(m types.NamespacedName, pending bool) {
	if r.pending == nil {
		r.pending = map[types.NamespacedName]bool{}
	}
	if pending {
		r.pending[m] = true
	} else {
		delete(r.pending, m)
	}
	withdrawing.Set(float64(len(r.pending)))
}

// SetupWithManager registers the reconciler.
func (r *WithdrawReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("withdraw").
		// Not on a new status: it writes one itself.
		For(&v1alpha1.Machine{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Complete(r)
}
