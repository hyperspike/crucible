package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/backup"
	"hyperspike.io/crucible/internal/nodeorders"
)

const (
	// backupLasts is how long a node has to take a snapshot and send it,
	// and how long its upload URLs work.
	backupLasts = 30 * time.Minute
	// backupRetry is how soon a snapshot that failed is ordered again.
	backupRetry = 5 * time.Minute
	// backupPoll is how often an order is looked at while it's under way.
	backupPoll = 15 * time.Second

	// The keys of an S3 target's Secret.
	s3AccessKeyID     = "accessKeyID"
	s3SecretAccessKey = "secretAccessKey"
	s3SessionToken    = "sessionToken"

	// siteServers names the site servers in an order, before the node
	// reports where each one keeps it.
	siteServers = "siteServers"

	reasonBackedUp     = "BackedUp"
	reasonNoSnapshot   = "NoSnapshot"
	reasonTooOld       = "TooOld"
	reasonBackupPaused = "Paused"
)

var lastBackup = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "crucible_etcd_backup_last_success_timestamp_seconds",
	Help: "When the latest snapshot of etcd that reached every target was ordered.",
}, clusterMetricLabels)

// clusterMetricLabels are the labels of a metric about one Cluster.
var clusterMetricLabels = []string{"namespace", "cluster"}

func init() { metrics.Registry.MustRegister(lastBackup) }

// BackupReconciler takes snapshots of etcd on a self-managed Cluster's
// schedule (docs/self-managed.md, "Backup and restore"). The operator holds
// no certificate for etcd, so it orders a control-plane node to take each
// one, as it orders an etcd member removed. It holds the buckets'
// credentials, and gives the node only an upload URL for each.
type BackupReconciler struct {
	Client client.Client
	// Reader doesn't cache, as the operator can't list Secrets.
	Reader client.Reader
	Now    func() time.Time
	// Orders hands the orders to the nodes' agents too.
	Orders NodeOrders
}

func (r *BackupReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// Reconcile looks at one Cluster's snapshots, and orders the next if it's
// time.
func (r *BackupReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	c := &v1alpha1.Cluster{}
	if err := r.Client.Get(ctx, req.NamespacedName, c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if c.Spec.SelfManaged == nil || c.Spec.SelfManaged.Backup == nil {
		lastBackup.DeleteLabelValues(c.Namespace, c.Name)
		return ctrl.Result{}, nil
	}
	spec := c.Spec.SelfManaged.Backup
	before := c.DeepCopy()
	if c.Status.Backup == nil {
		c.Status.Backup = &v1alpha1.EtcdBackupStatus{}
	}
	st := c.Status.Backup
	now := r.now()
	log := logf.FromContext(ctx)

	if st.Ordered != nil {
		if err := r.follow(ctx, c, now); err != nil {
			return ctrl.Result{}, err
		}
	}
	every := spec.EveryOrDefault()
	if st.Ordered == nil && every > 0 && !now.Before(r.due(st, every)) {
		if err := r.order(ctx, c, now); err != nil {
			log.Info("can't order a snapshot of etcd", "reason", err.Error())
			st.LastFailure = err.Error()
			st.LastOrdered = &metav1.Time{Time: now}
		}
	}
	condition := backedUp(st, every, now)
	condition.ObservedGeneration = c.Generation
	meta.SetStatusCondition(&c.Status.Conditions, condition)
	if st.Latest != nil {
		lastBackup.WithLabelValues(c.Namespace, c.Name).Set(float64(st.Latest.Time.Unix()))
	}

	if !equality.Semantic.DeepEqual(before.Status, c.Status) {
		if err := r.Client.Status().Update(ctx, c); err != nil {
			if apierrors.IsConflict(err) {
				return ctrl.Result{RequeueAfter: time.Second}, nil
			}
			return ctrl.Result{}, client.IgnoreNotFound(err)
		}
	}
	return ctrl.Result{RequeueAfter: r.next(st, every, now)}, nil
}

// due is when the next snapshot is to be ordered: one period after the
// latest that worked, but not sooner than backupRetry after the last try.
func (r *BackupReconciler) due(st *v1alpha1.EtcdBackupStatus, every time.Duration) time.Time {
	var due time.Time
	if st.Latest != nil {
		due = st.Latest.Time.Add(every)
	}
	if st.LastOrdered != nil && st.LastFailure != "" {
		if retry := st.LastOrdered.Add(backupRetry); retry.After(due) {
			due = retry
		}
	}
	return due
}

// next is when to look again: soon while an order is under way, and
// otherwise when the next one is due or the condition would change.
func (r *BackupReconciler) next(st *v1alpha1.EtcdBackupStatus, every time.Duration, now time.Time) time.Duration {
	if st.Ordered != nil {
		return backupPoll
	}
	if every <= 0 {
		return DefaultResyncInterval
	}
	wait := r.due(st, every).Sub(now)
	if st.Latest != nil {
		if old := st.Latest.Time.Add(2 * every).Sub(now); old > 0 && old < wait {
			wait = old
		}
	}
	return max(wait, time.Second)
}

// backedUp is the BackedUp condition: whether the latest snapshot that
// reached every target is recent enough to restore from.
func backedUp(st *v1alpha1.EtcdBackupStatus, every time.Duration, now time.Time) metav1.Condition {
	c := metav1.Condition{Type: v1alpha1.ConditionBackedUp, Status: metav1.ConditionFalse}
	why := ""
	if st.LastFailure != "" {
		why = " The last try: " + st.LastFailure
	}
	switch {
	case every <= 0:
		c.Reason, c.Message = reasonBackupPaused, "spec.selfManaged.backup.every is 0, so no snapshots are taken."
	case st.Latest == nil:
		c.Reason, c.Message = reasonNoSnapshot, "No snapshot has reached every target yet."+why
	case now.Sub(st.Latest.Time.Time) > 2*every:
		c.Reason = reasonTooOld
		c.Message = fmt.Sprintf("The latest snapshot that reached every target is from %s.%s",
			st.Latest.Time.UTC().Format(time.RFC3339), why)
	default:
		c.Status, c.Reason = metav1.ConditionTrue, reasonBackedUp
		c.Message = fmt.Sprintf("The latest snapshot is from %s, at revision %d.",
			st.Latest.Time.UTC().Format(time.RFC3339), st.Latest.Revision)
	}
	return c
}

// follow reads the answer to the order under way, and takes the order off
// the node once there is one or it has run out.
func (r *BackupReconciler) follow(ctx context.Context, c *v1alpha1.Cluster, now time.Time) error {
	st := c.Status.Backup
	o := st.Ordered
	n := &corev1.Node{}
	err := r.Reader.Get(ctx, types.NamespacedName{Name: o.Node}, n)
	if apierrors.IsNotFound(err) {
		st.Ordered, st.LastFailure = nil, fmt.Sprintf("node %s is gone", o.Node)
		return nil
	}
	if err != nil {
		return err
	}
	var report v1alpha1.BackupReport
	if raw, ok := n.Annotations[v1alpha1.AnnotationBackedUp]; ok {
		if err := json.Unmarshal([]byte(raw), &report); err != nil {
			report = v1alpha1.BackupReport{}
		}
	}
	switch {
	case report.ID == o.ID:
		st.Ordered = nil
		if failure := failed(report); failure != "" {
			st.LastFailure = fmt.Sprintf("node %s: %s", o.Node, failure)
			logf.FromContext(ctx).Info("a snapshot of etcd failed", "node", o.Node, "id", o.ID, "reason", failure)
			break
		}
		locations := make([]string, 0, len(report.Targets))
		for l := range report.Targets {
			locations = append(locations, l)
		}
		slices.Sort(locations)
		st.Latest = &v1alpha1.EtcdSnapshot{
			ID: o.ID, Time: o.Time, Node: o.Node, Revision: report.Revision, Size: report.Size, Locations: locations,
		}
		st.LastFailure = ""
		logf.FromContext(ctx).Info("took a snapshot of etcd", "node", o.Node, "id", o.ID, "size", report.Size)
	case !now.Before(o.Before.Time):
		st.Ordered = nil
		st.LastFailure = fmt.Sprintf("node %s didn't take the snapshot in %s", o.Node, backupLasts)
	default:
		return nil
	}
	// The order is done with. A node that comes back late finds it gone.
	if _, ok := n.Annotations[v1alpha1.AnnotationBackup]; ok {
		patch := client.MergeFrom(n.DeepCopy())
		delete(n.Annotations, v1alpha1.AnnotationBackup)
		return client.IgnoreNotFound(r.Client.Patch(ctx, n, patch))
	}
	return nil
}

// failed says what went wrong, or "" if every target has the snapshot.
func failed(report v1alpha1.BackupReport) string {
	if report.Error != "" {
		return report.Error
	}
	if len(report.Targets) == 0 {
		return "it went to no target"
	}
	var errs []string
	for location, err := range report.Targets {
		if err != "" {
			errs = append(errs, location+": "+err)
		}
	}
	slices.Sort(errs)
	return strings.Join(errs, "; ")
}

// order picks a control-plane node, and puts an order on it with an upload
// URL for each target.
func (r *BackupReconciler) order(ctx context.Context, c *v1alpha1.Cluster, now time.Time) error {
	nodes := &corev1.NodeList{}
	if err := r.Reader.List(ctx, nodes, client.HasLabels{controlPlaneLabel}); err != nil {
		return err
	}
	var n *corev1.Node
	for i := range nodes.Items {
		if ready, _ := readiness(&nodes.Items[i]); ready && nodes.Items[i].DeletionTimestamp.IsZero() {
			n = &nodes.Items[i]
			break
		}
	}
	if n == nil {
		return errors.New("no control-plane node is Ready")
	}
	id := now.UTC().Format("20060102T150405Z")
	before := now.Add(backupLasts)
	o := v1alpha1.BackupOrder{ID: id, Cluster: c.Name, Time: now.UTC().Format(time.RFC3339), Before: before.Unix()}
	for _, t := range c.Spec.SelfManaged.Backup.Targets {
		if t.SiteServers != nil {
			// The node knows the servers from its own machine config, and
			// reports each one.
			o.Targets = append(o.Targets, v1alpha1.BackupOrderTarget{Location: siteServers, SiteServers: true})
			continue
		}
		if t.S3 == nil {
			continue
		}
		b, err := r.bucket(ctx, c.Namespace, t.S3)
		if err != nil {
			return err
		}
		key := b.Key(id)
		url, err := b.PresignPut(ctx, key, backupLasts)
		if err != nil {
			return fmt.Errorf("presign an upload to %s: %w", b.Location(key), err)
		}
		o.Targets = append(o.Targets, v1alpha1.BackupOrderTarget{
			Location: b.Location(key), URL: url, CABundle: t.S3.CABundle,
		})
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	n.Annotations[v1alpha1.AnnotationBackup] = string(raw)
	if err := r.Client.Patch(ctx, n, patch); err != nil {
		return err
	}
	deliver(ctx, r.Orders, n, nodeorders.Backup, string(raw))
	st := c.Status.Backup
	st.Ordered = &v1alpha1.EtcdSnapshotOrder{
		ID: id, Time: metav1.Time{Time: now}, Node: n.Name, Before: metav1.Time{Time: before},
	}
	st.LastOrdered = &metav1.Time{Time: now}
	logf.FromContext(ctx).Info("ordered a snapshot of etcd", "node", n.Name, "id", id)
	return nil
}

func (r *BackupReconciler) bucket(ctx context.Context, namespace string, t *v1alpha1.S3BackupTarget) (*backup.Bucket, error) {
	s := &corev1.Secret{}
	name := types.NamespacedName{Namespace: namespace, Name: t.CredentialsSecretRef.Name}
	if err := r.Reader.Get(ctx, name, s); err != nil {
		return nil, fmt.Errorf("secret %s: %w", name, err)
	}
	id, secret := string(s.Data[s3AccessKeyID]), string(s.Data[s3SecretAccessKey])
	if id == "" || secret == "" {
		return nil, fmt.Errorf("secret %s needs %s and %s", name, s3AccessKeyID, s3SecretAccessKey)
	}
	return &backup.Bucket{
		Endpoint: t.Endpoint, Region: t.Region, Name: t.Bucket, Prefix: t.Prefix, CABundle: []byte(t.CABundle),
		Credentials: aws.Credentials{
			AccessKeyID: id, SecretAccessKey: secret, SessionToken: string(s.Data[s3SessionToken]),
		},
	}, nil
}

// SetupWithManager registers the reconciler. A node's answer brings its
// cluster's order to be looked at at once.
func (r *BackupReconciler) SetupWithManager(mgr ctrl.Manager) error {
	answered := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		if _, ok := o.GetAnnotations()[v1alpha1.AnnotationBackedUp]; !ok {
			return nil
		}
		clusters := &v1alpha1.ClusterList{}
		if err := r.Client.List(ctx, clusters); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for _, c := range clusters.Items {
			if c.Status.Backup != nil && c.Status.Backup.Ordered != nil && c.Status.Backup.Ordered.Node == o.GetName() {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&c)})
			}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("backup").
		For(&v1alpha1.Cluster{}).
		Watches(&corev1.Node{}, answered).
		Complete(r)
}
