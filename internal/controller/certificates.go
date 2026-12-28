package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/nodeorders"
)

const (
	// renewLasts is how long a node has to renew its certificates and
	// restart the control plane's pods.
	renewLasts = 15 * time.Minute
	// renewRetry is how soon a renewal that failed or ran out is ordered
	// again.
	renewRetry = time.Hour
	// renewPoll is how often an order is looked at while it's under way.
	renewPoll = 15 * time.Second

	reasonCertificatesValid = "Valid"
	reasonExpiresSoon       = "ExpiresSoon"
	reasonNotReported       = "NotReported"
)

var earliestCertificate = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "crucible_certificates_earliest_expiry_timestamp_seconds",
	Help: "When the earliest certificate on any of a self-managed cluster's nodes runs out.",
}, clusterMetricLabels)

func init() { metrics.Registry.MustRegister(earliestCertificate) }

// CertificatesReconciler has a self-managed Cluster's control-plane nodes
// renew kubeadm's certificates before they run out (docs/self-managed.md,
// "Certificate renewal"). Only those nodes hold the CA keys that kubeadm
// signs with, so the operator orders them, one at a time, as it orders
// snapshots: renewing restarts the control plane's pods, and two nodes at
// once could take the API server or etcd's quorum away.
type CertificatesReconciler struct {
	Client client.Client
	// Reader doesn't cache, as for backups.
	Reader client.Reader
	Now    func() time.Time
	// Orders hands the orders to the nodes' agents too.
	Orders NodeOrders
}

func (r *CertificatesReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// nodeExpiry is what one node said of its certificates.
type nodeExpiry struct {
	node *corev1.Node
	time time.Time
	file string
}

// Reconcile looks at when one Cluster's certificates run out, follows an
// open renewal, and orders the next if one is due.
func (r *CertificatesReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	c := &v1alpha1.Cluster{}
	if err := r.Client.Get(ctx, req.NamespacedName, c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if c.Spec.SelfManaged == nil {
		earliestCertificate.DeleteLabelValues(c.Namespace, c.Name)
		return ctrl.Result{}, nil
	}
	renewBefore := c.Spec.SelfManaged.Certificates.RenewBeforeOrDefault()
	before := c.DeepCopy()
	if c.Status.Certificates == nil {
		c.Status.Certificates = &v1alpha1.CertificatesStatus{}
	}
	st := c.Status.Certificates
	now := r.now()

	nodes := &corev1.NodeList{}
	if err := r.Reader.List(ctx, nodes); err != nil {
		return ctrl.Result{}, err
	}
	if st.Ordered != nil {
		if err := r.follow(ctx, st, nodes.Items, now); err != nil {
			return ctrl.Result{}, err
		}
	}
	expiries := reported(nodes.Items, st.LastRenewed)
	st.Expires = nil
	if e := earliest(expiries); e != nil {
		st.Expires = &v1alpha1.CertificateExpiry{Node: e.node.Name, Time: metav1.NewTime(e.time), File: e.file}
	}
	if st.Ordered == nil && !now.Before(renewalDue(st)) {
		if next := dueForRenewal(expiries, renewBefore, now); next != nil {
			if err := r.order(ctx, st, next.node, now); err != nil {
				return ctrl.Result{}, err
			}
		}
	}
	condition := certificatesValid(st, renewBefore, now)
	condition.ObservedGeneration = c.Generation
	meta.SetStatusCondition(&c.Status.Conditions, condition)
	if st.Expires != nil {
		earliestCertificate.WithLabelValues(c.Namespace, c.Name).Set(float64(st.Expires.Time.Unix()))
	}

	if !equality.Semantic.DeepEqual(before.Status, c.Status) {
		if err := r.Client.Status().Update(ctx, c); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	return ctrl.Result{RequeueAfter: renewalNext(st, expiries, renewBefore, now)}, nil
}

// reported reads each node's report of its earliest certificate. A node that
// renewed may not have reported again yet, so its answer counts too.
func reported(nodes []corev1.Node, renewed *v1alpha1.CertificateRenewal) []nodeExpiry {
	var out []nodeExpiry
	for i := range nodes {
		n := &nodes[i]
		raw, ok := n.Annotations[v1alpha1.AnnotationCertificatesExpire]
		if !ok {
			continue
		}
		var e v1alpha1.CertificatesExpiry
		if json.Unmarshal([]byte(raw), &e) != nil {
			continue
		}
		t, err := time.Parse(time.RFC3339, e.Time)
		if err != nil {
			continue
		}
		file := e.File
		if renewed != nil && renewed.Node == n.Name && renewed.Expires != nil && renewed.Expires.After(t) {
			t, file = renewed.Expires.Time, ""
		}
		out = append(out, nodeExpiry{node: n, time: t, file: file})
	}
	return out
}

func earliest(expiries []nodeExpiry) *nodeExpiry {
	var e *nodeExpiry
	for i := range expiries {
		if e == nil || expiries[i].time.Before(e.time) {
			e = &expiries[i]
		}
	}
	return e
}

// dueForRenewal is the control-plane node to renew next: the one whose
// certificates run out first, if that's within renewBefore. None is while
// any control-plane node isn't Ready: restarting etcd on another could leave
// it without a quorum. Workers renew by themselves, through kubelet.
func dueForRenewal(expiries []nodeExpiry, renewBefore time.Duration, now time.Time) *nodeExpiry {
	var due []nodeExpiry
	for _, e := range expiries {
		_, controlPlane := e.node.Labels[controlPlaneLabel]
		if !controlPlane || !e.node.DeletionTimestamp.IsZero() {
			continue
		}
		if ready, _ := readiness(e.node); !ready {
			return nil
		}
		if e.time.Sub(now) <= renewBefore {
			due = append(due, e)
		}
	}
	return earliest(due)
}

// renewalDue is the earliest an order may be made: an hour after one that
// failed or ran out.
func renewalDue(st *v1alpha1.CertificatesStatus) time.Time {
	if st.LastFailure != "" && st.LastOrdered != nil {
		return st.LastOrdered.Add(renewRetry)
	}
	return time.Time{}
}

// renewalNext is when to look again: soon while an order is open, and
// otherwise when the next node is due, or the condition changes.
func renewalNext(st *v1alpha1.CertificatesStatus, expiries []nodeExpiry, renewBefore time.Duration,
	now time.Time) time.Duration {
	if st.Ordered != nil {
		return renewPoll
	}
	wait := DefaultResyncInterval
	soonest := func(at time.Time) {
		if d := at.Sub(now); d > 0 && d < wait {
			wait = d
		}
	}
	soonest(renewalDue(st))
	for _, e := range expiries {
		soonest(e.time.Add(-renewBefore))
		soonest(e.time.Add(-renewBefore / 2))
	}
	return max(wait, time.Second)
}

func certificatesValid(st *v1alpha1.CertificatesStatus, renewBefore time.Duration, now time.Time) metav1.Condition {
	c := metav1.Condition{Type: v1alpha1.ConditionCertificatesValid, Status: metav1.ConditionFalse}
	why := ""
	if st.LastFailure != "" {
		why = " The last renewal: " + st.LastFailure
	}
	e := st.Expires
	switch {
	case e == nil:
		c.Reason, c.Message = reasonNotReported, "No node has said when its certificates run out."
	case e.Time.Sub(now) <= renewBefore/2:
		c.Reason = reasonExpiresSoon
		c.Message = fmt.Sprintf("A certificate on node %s%s runs out at %s.%s", e.Node, inFile(e.File),
			e.Time.UTC().Format(time.RFC3339), why)
	default:
		c.Status, c.Reason = metav1.ConditionTrue, reasonCertificatesValid
		c.Message = fmt.Sprintf("The earliest certificate, on node %s%s, runs out at %s.", e.Node, inFile(e.File),
			e.Time.UTC().Format(time.RFC3339))
	}
	return c
}

func inFile(file string) string {
	if file == "" {
		return ""
	}
	return " (" + file + ")"
}

// follow reads the answer to the open order, or lets it run out.
func (r *CertificatesReconciler) follow(ctx context.Context, st *v1alpha1.CertificatesStatus, nodes []corev1.Node,
	now time.Time) error {
	o := st.Ordered
	var n *corev1.Node
	for i := range nodes {
		if nodes[i].Name == o.Node {
			n = &nodes[i]
		}
	}
	if n == nil {
		st.Ordered, st.LastFailure = nil, fmt.Sprintf("node %s is gone", o.Node)
		return nil
	}
	var report v1alpha1.CertificateRenewalReport
	if raw, ok := n.Annotations[v1alpha1.AnnotationRenewedCertificates]; ok {
		if err := json.Unmarshal([]byte(raw), &report); err != nil {
			report = v1alpha1.CertificateRenewalReport{}
		}
	}
	log := logf.FromContext(ctx)
	switch {
	case report.ID == o.ID && report.Error != "":
		st.Ordered = nil
		st.LastFailure = fmt.Sprintf("node %s: %s", o.Node, report.Error)
		log.Info("renewing certificates failed", "node", o.Node, "id", o.ID, "reason", report.Error)
	case report.ID == o.ID:
		st.Ordered = nil
		renewed := &v1alpha1.CertificateRenewal{Node: o.Node, Time: metav1.NewTime(now)}
		if t, err := time.Parse(time.RFC3339, report.Expires); err == nil {
			renewed.Expires = &metav1.Time{Time: t}
		}
		st.LastRenewed, st.LastFailure = renewed, ""
		log.Info("renewed certificates", "node", o.Node, "id", o.ID, "expires", report.Expires)
	case !now.Before(o.Before.Time):
		st.Ordered = nil
		st.LastFailure = fmt.Sprintf("node %s didn't renew its certificates in %s", o.Node, renewLasts)
	default:
		return nil
	}
	if _, ok := n.Annotations[v1alpha1.AnnotationRenewCertificates]; ok {
		patch := client.MergeFrom(n.DeepCopy())
		delete(n.Annotations, v1alpha1.AnnotationRenewCertificates)
		return client.IgnoreNotFound(r.Client.Patch(ctx, n, patch))
	}
	return nil
}

func (r *CertificatesReconciler) order(ctx context.Context, st *v1alpha1.CertificatesStatus, n *corev1.Node,
	now time.Time) error {
	id := now.UTC().Format("20060102T150405Z")
	before := now.Add(renewLasts)
	raw, err := json.Marshal(v1alpha1.CertificateRenewalOrder{ID: id, Before: before.Unix()})
	if err != nil {
		return err
	}
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	n.Annotations[v1alpha1.AnnotationRenewCertificates] = string(raw)
	if err := r.Client.Patch(ctx, n, patch); err != nil {
		return err
	}
	deliver(ctx, r.Orders, n, nodeorders.RenewCertificates, string(raw))
	st.Ordered = &v1alpha1.CertificateRenewalOrdered{ID: id, Node: n.Name, Before: metav1.NewTime(before)}
	st.LastOrdered = &metav1.Time{Time: now}
	logf.FromContext(ctx).Info("ordered a renewal of certificates", "node", n.Name, "id", id)
	return nil
}

// SetupWithManager registers the reconciler. A node's report or answer
// wakes every self-managed Cluster.
func (r *CertificatesReconciler) SetupWithManager(mgr ctrl.Manager) error {
	reports := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		a := o.GetAnnotations()
		_, expiry := a[v1alpha1.AnnotationCertificatesExpire]
		_, answer := a[v1alpha1.AnnotationRenewedCertificates]
		if !expiry && !answer {
			return nil
		}
		clusters := &v1alpha1.ClusterList{}
		if err := r.Client.List(ctx, clusters); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for _, c := range clusters.Items {
			if c.Spec.SelfManaged != nil {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&c)})
			}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("certificates").
		For(&v1alpha1.Cluster{}).
		Watches(&corev1.Node{}, reports).
		Complete(r)
}
