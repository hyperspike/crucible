package controller

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/nodeorders"
)

// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch;patch;update
// +kubebuilder:rbac:groups="",resources=pods,verbs=get;list
// +kubebuilder:rbac:groups="",resources=pods/eviction,verbs=create
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=machines,verbs=get;list;watch;patch

const (
	// upgradePoll is how often a rollout is looked at while a node is
	// taking the release: a node coming back changes no object of its own
	// that's watched until its agent reports.
	upgradePoll = 15 * time.Second
	// upgradeWait is how often a rollout that waits for something is
	// looked at again.
	upgradeWait = 30 * time.Second

	// annotationUpgradingUntil is on a node while it takes a release, by
	// either method, until when it has to be back. Repair leaves it alone
	// until then. Only the operator reads it.
	annotationUpgradingUntil = "crucible.hyperspike.io/upgrading-until"
	// annotationCordoned says the operator cordoned the node for an upgrade,
	// so it's the one to uncordon it. A node a person cordoned stays so.
	annotationCordoned = "crucible.hyperspike.io/cordoned-for-upgrade"
	cordonedByUs       = "true"
	// mirrorPod marks a static pod's mirror, which can't be evicted.
	mirrorPod = "kubernetes.io/config.mirror"

	// orderIDFormat makes an order's ID of a time.
	orderIDFormat = "20060102T150405Z"

	kubeadmApply = "apply"
	kubeadmNode  = "node"

	// What follow says of an order but a failure.
	outcomeDone     = "done"
	outcomeDraining = "draining"

	reasonUpToDate       = "UpToDate"
	reasonRollingOut     = "RollingOut"
	reasonSkipsMinor     = "SkipsMinor"
	reasonWrongVersion   = "VersionMismatch"
	reasonNodeFailed     = "NodeFailed"
	reasonUpgradeWaiting = "Waiting"
)

// UpgradeReconciler rolls a self-managed Cluster's release out over its
// nodes (docs/self-managed.md, "Upgrades"), one at a time, control-plane
// nodes first. It knows where the rollout is from what each node's agent
// says it runs, never from its own status alone, which a restore can bring
// back from before.
type UpgradeReconciler struct {
	Client client.Client
	// Reader doesn't cache, so a rollout isn't decided on an old picture.
	Reader client.Reader
	Now    func() time.Time
	// Orders hands the orders to the nodes' agents too.
	Orders NodeOrders
}

func (r *UpgradeReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// nodeState is one node, as the rollout sees it.
type nodeState struct {
	node   *corev1.Node
	report *v1alpha1.ReleaseReport
	// on says whether it runs the release.
	on bool
}

func (s nodeState) controlPlane() bool { return isControlPlane(s.node) }

func (s nodeState) ready() bool {
	ready, _ := readiness(s.node)
	return ready
}

// Reconcile looks at one Cluster's rollout and moves it on.
func (r *UpgradeReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	c := &v1alpha1.Cluster{}
	if err := r.Client.Get(ctx, req.NamespacedName, c); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if c.Spec.SelfManaged == nil || c.Spec.SelfManaged.Release == nil {
		return ctrl.Result{}, nil
	}
	before := c.DeepCopy()
	now := r.now()
	rel := c.Spec.SelfManaged.Release
	if c.Status.Release == nil {
		c.Status.Release = &v1alpha1.ReleaseStatus{}
	}
	st := c.Status.Release
	if st.Kernel != rel.Kernel {
		// A new release, or the one before again: a rollout of its own.
		st.Kernel, st.Started, st.LastFailure, st.Upgrading = rel.Kernel, &metav1.Time{Time: now}, "", nil
	}

	var list corev1.NodeList
	if err := r.Reader.List(ctx, &list); err != nil {
		return ctrl.Result{}, err
	}
	nodes := states(list.Items, rel)
	st.Nodes = map[string]string{}
	for _, s := range nodes {
		if s.report != nil {
			st.Nodes[s.node.Name] = s.report.Kernel
		}
	}

	condition, wait, err := r.roll(ctx, c, nodes, now)
	condition.Type, condition.ObservedGeneration = v1alpha1.ConditionUpgraded, c.Generation
	meta.SetStatusCondition(&c.Status.Conditions, condition)
	if !equality.Semantic.DeepEqual(before.Status, c.Status) {
		if uerr := r.Client.Status().Update(ctx, c); uerr != nil {
			if apierrors.IsConflict(uerr) {
				return ctrl.Result{RequeueAfter: time.Second}, err
			}
			return ctrl.Result{}, errors.Join(err, client.IgnoreNotFound(uerr))
		}
	}
	return ctrl.Result{RequeueAfter: wait}, err
}

// roll follows the open orders and gives the next ones. It returns the
// condition, and when to look again.
func (r *UpgradeReconciler) roll(ctx context.Context, c *v1alpha1.Cluster, nodes []nodeState,
	now time.Time) (metav1.Condition, time.Duration, error) {
	st, rel, up := c.Status.Release, c.Spec.SelfManaged.Release, c.Spec.SelfManaged.Upgrade
	log := logf.FromContext(ctx)
	byName := map[string]nodeState{}
	for _, s := range nodes {
		byName[s.node.Name] = s
	}

	if why := skew(c.Spec.Version, rel.Kubernetes, nodes); why != nil {
		return *why, DefaultResyncInterval, nil
	}

	// The orders under way.
	var open []v1alpha1.NodeUpgradeOrder
	var errs []error
	for _, o := range st.Upgrading {
		s, ok := byName[o.Node]
		if !ok {
			st.LastFailure = fmt.Sprintf("node %s is gone", o.Node)
			continue
		}
		switch outcome := follow(o, s, rel, now); {
		case outcome == outcomeDone:
			errs = append(errs, r.finish(ctx, s.node))
			log.Info("a node runs the release", "node", o.Node, "release", rel.Kernel)
		case outcome == outcomeDraining:
			drained, err := r.drain(ctx, s.node)
			errs = append(errs, err)
			if drained {
				o.ID, err = r.order(ctx, c, s, nodes, o.Before.Time, now)
				errs = append(errs, err)
			}
			open = append(open, o)
		case outcome != "":
			st.LastFailure = fmt.Sprintf("node %s: %s", o.Node, outcome)
			log.Info("the rollout stopped", "node", o.Node, "reason", outcome)
			errs = append(errs, r.cancel(ctx, s.node))
		default:
			open = append(open, o)
		}
	}
	st.Upgrading = open
	err := errors.Join(errs...)
	if st.LastFailure != "" {
		return metav1.Condition{Status: metav1.ConditionFalse, Reason: reasonNodeFailed,
				Message: "The rollout stopped: " + st.LastFailure + ". Set the release again, or the one before, to go on."},
			DefaultResyncInterval, err
	}

	busy := map[string]bool{}
	for _, o := range st.Upgrading {
		busy[o.Node] = true
	}
	pending, perr := r.pending(ctx, nodes, rel, busy)
	err = errors.Join(err, perr)
	if len(pending) == 0 && len(st.Upgrading) == 0 {
		return metav1.Condition{Status: metav1.ConditionTrue, Reason: reasonUpToDate,
			Message: fmt.Sprintf("Every node runs release %s.", releaseName(rel))}, DefaultResyncInterval, err
	}
	rolling := func(msg string) metav1.Condition {
		return metav1.Condition{Status: metav1.ConditionFalse, Reason: reasonRollingOut, Message: msg}
	}
	waiting := func(msg string) (metav1.Condition, time.Duration, error) {
		return metav1.Condition{Status: metav1.ConditionFalse, Reason: reasonUpgradeWaiting, Message: msg}, upgradeWait, err
	}
	next, why := choose(pending, st.Upgrading, busy, up.MaxUnavailableOrDefault())
	if why != "" {
		return waiting(why)
	}
	if len(next) == 0 {
		return rolling(fmt.Sprintf("%d nodes are taking release %s.", len(st.Upgrading), releaseName(rel))),
			upgradePoll, err
	}
	if next[0].controlPlane() {
		if c.Spec.SelfManaged.Backup != nil && !backedUpSince(c, st.Started.Time) {
			return waiting("Waiting for a snapshot of etcd newer than the rollout's start before upgrading a control-plane node.")
		}
	}
	for _, s := range next {
		// A node renewing its certificates isn't upgraded until it's done.
		if _, ok := s.node.Annotations[v1alpha1.AnnotationRenewCertificates]; ok {
			return waiting(fmt.Sprintf("Waiting for node %s to renew its certificates.", s.node.Name))
		}
	}
	for _, s := range next {
		why, perr := r.pullFirst(ctx, c, s, now)
		if why != "" || perr != nil {
			err = errors.Join(err, perr)
			return waiting(why)
		}
	}
	deadline := now.Add(up.NodeDeadlineOrDefault())
	for _, s := range next {
		if err := r.start(ctx, s.node, deadline); err != nil {
			return rolling("Starting on node " + s.node.Name), upgradePoll, errors.Join(errs...)
		}
		st.Upgrading = append(st.Upgrading, v1alpha1.NodeUpgradeOrder{
			Node: s.node.Name, Method: method(up, s), Before: metav1.NewTime(deadline),
		})
		log.Info("upgrading a node", "node", s.node.Name, "release", rel.Kernel)
	}
	names := make([]string, 0, len(st.Upgrading))
	for _, o := range st.Upgrading {
		names = append(names, o.Node)
	}
	return rolling(fmt.Sprintf("Draining and upgrading %s to release %s.", strings.Join(names, ", "), releaseName(rel))),
		upgradePoll, nil
}

// pending lists the nodes that don't run the release yet, and uncordons one
// that does, which a rollout that stopped at it left cordoned: it came back
// on the release before, and that's set again.
func (r *UpgradeReconciler) pending(ctx context.Context, nodes []nodeState, rel *v1alpha1.NodeRelease,
	busy map[string]bool) ([]nodeState, error) {
	var out []nodeState
	var errs []error
	for _, s := range nodes {
		if !s.on || !s.ready() || kubelet(s.node) != rel.Kubernetes {
			out = append(out, s)
			continue
		}
		if !busy[s.node.Name] && s.node.Annotations[annotationCordoned] == cordonedByUs {
			errs = append(errs, r.finish(ctx, s.node))
			logf.FromContext(ctx).Info("uncordoned a node that runs the release", "node", s.node.Name)
		}
	}
	return out, errors.Join(errs...)
}

func releaseName(rel *v1alpha1.NodeRelease) string {
	if rel.Version != "" {
		return rel.Version
	}
	return rel.Kernel[:12]
}

// states reads what each node says it runs.
func states(list []corev1.Node, rel *v1alpha1.NodeRelease) []nodeState {
	out := make([]nodeState, 0, len(list))
	for i := range list {
		s := nodeState{node: &list[i]}
		if raw, ok := list[i].Annotations[v1alpha1.AnnotationRelease]; ok {
			var report v1alpha1.ReleaseReport
			if json.Unmarshal([]byte(raw), &report) == nil && report.Kernel != "" {
				s.report = &report
				s.on = report.Kernel == rel.Kernel && report.Root == rel.Root
			}
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b nodeState) int { return cmp.Compare(a.node.Name, b.node.Name) })
	return out
}

// kubelet is a node's kubelet's version, without the v.
func kubelet(n *corev1.Node) string {
	return strings.TrimPrefix(n.Status.NodeInfo.KubeletVersion, "v")
}

// minor is a version's minor, such as 1.37 of 1.37.4 or v1.37.4.
func minor(version string) (major, minor int, ok bool) {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	a, errA := strconv.Atoi(parts[0])
	b, errB := strconv.Atoi(parts[1])
	return a, b, errA == nil && errB == nil
}

// skew refuses a release whose Kubernetes minor isn't spec.version's, or
// that's more than one minor ahead of a node's kubelet, as Kubernetes' skew
// policy and kubeadm require. It returns nil when the release may go out.
func skew(version, kubernetes string, nodes []nodeState) *metav1.Condition {
	refuse := func(reason, msg string) *metav1.Condition {
		return &metav1.Condition{Status: metav1.ConditionFalse, Reason: reason, Message: msg}
	}
	wantMajor, wantMinor, ok := minor(version)
	major, relMinor, relOK := minor(kubernetes)
	if !ok || !relOK || major != wantMajor || relMinor != wantMinor {
		return refuse(reasonWrongVersion, fmt.Sprintf(
			"The release's Kubernetes %s isn't of spec.version %s; set both, one minor at a time.", kubernetes, version))
	}
	for _, s := range nodes {
		m, n, ok := minor(kubelet(s.node))
		if ok && (m != major || relMinor > n+1) {
			return refuse(reasonSkipsMinor, fmt.Sprintf(
				"Node %s's kubelet is %s, and Kubernetes %s would skip a minor version: go one at a time.",
				s.node.Name, kubelet(s.node), kubernetes))
		}
	}
	return nil
}

// choose picks the nodes to start on: control-plane nodes one at a time and
// before any worker, then workers up to max at once. It says why none, if
// it's waiting rather than busy.
func choose(pending []nodeState, upgrading []v1alpha1.NodeUpgradeOrder, busy map[string]bool,
	maxWorkers int) ([]nodeState, string) {
	var planes, workers []nodeState
	for _, s := range pending {
		if busy[s.node.Name] {
			continue
		}
		if s.controlPlane() {
			planes = append(planes, s)
		} else {
			workers = append(workers, s)
		}
	}
	controlPlaneBusy := false
	for _, s := range pending {
		if busy[s.node.Name] && s.controlPlane() {
			controlPlaneBusy = true
		}
	}
	candidates := workers
	limit := maxWorkers - len(upgrading)
	if len(planes) > 0 || controlPlaneBusy {
		candidates, limit = planes, 1-len(upgrading)
	}
	if limit <= 0 || len(candidates) == 0 {
		return nil, ""
	}
	// Every other control-plane node has to be Ready before one changes: one
	// more down could take etcd's quorum. One that's down already, as a
	// node a bad release left is, can go first: taking it changes nothing
	// for the others. That's how a person goes back from a bad release.
	for _, s := range pending {
		if s.controlPlane() && !s.ready() && !busy[s.node.Name] {
			if s.report == nil || controlPlaneBusy || len(upgrading) > 0 {
				return nil, fmt.Sprintf("Waiting for control-plane node %s to be Ready.", s.node.Name)
			}
			return []nodeState{s}, ""
		}
	}
	var next []nodeState
	for _, s := range candidates {
		if len(next) == limit {
			break
		}
		if s.report == nil {
			return nil, fmt.Sprintf("Node %s doesn't say which release it runs, so it can't be upgraded.", s.node.Name)
		}
		if !s.ready() {
			return nil, fmt.Sprintf("Waiting for node %s to be Ready before it's upgraded.", s.node.Name)
		}
		next = append(next, s)
	}
	return next, ""
}

// method is how a node takes the release: by reinstalling where it has one
// slot or can't set the firmware's variables.
func method(up *v1alpha1.NodeUpgrade, s nodeState) v1alpha1.UpgradeMethod {
	m := up.MethodOrDefault()
	if s.report == nil || s.report.Slots < 2 || !s.report.EFI {
		return v1alpha1.UpgradeReinstall
	}
	return m
}

// kubeadmAction is what kubeadm does on a node that takes the release:
// apply on the first control-plane node to take a new Kubernetes version,
// node on the others, nothing if the version doesn't change.
func kubeadmAction(s nodeState, kubernetes string, nodes []nodeState) string {
	if kubelet(s.node) == kubernetes {
		return ""
	}
	if !s.controlPlane() {
		return kubeadmNode
	}
	for _, o := range nodes {
		if o.node.Name != s.node.Name && o.controlPlane() && kubelet(o.node) == kubernetes {
			return kubeadmNode
		}
	}
	return kubeadmApply
}

// follow says how an order stands: "done", "draining" before it's ordered,
// "" while it's under way, or why it failed.
func follow(o v1alpha1.NodeUpgradeOrder, s nodeState, rel *v1alpha1.NodeRelease, now time.Time) string {
	kubeadmDue := awaitsKubeadm(o, s)
	if s.on && s.ready() && kubelet(s.node) == rel.Kubernetes && o.ID != "" && !kubeadmDue {
		return outcomeDone
	}
	if o.ID != "" {
		if raw, ok := s.node.Annotations[v1alpha1.AnnotationUpgraded]; ok {
			var report v1alpha1.UpgradeReport
			if json.Unmarshal([]byte(raw), &report) == nil && report.ID == o.ID && report.Error != "" {
				return "it refused the release: " + report.Error
			}
		}
	}
	if !now.Before(o.Before.Time) {
		switch {
		case o.ID == "":
			return "it couldn't be drained by its deadline"
		case s.report != nil && !s.on:
			return "it didn't come back on the release by its deadline, and runs " + s.report.Kernel
		case !s.ready():
			return "it isn't Ready on the release by its deadline"
		case kubeadmDue && kubelet(s.node) == rel.Kubernetes:
			return "it didn't say by its deadline that kubeadm upgraded it, after it was reinstalled"
		default:
			return fmt.Sprintf("its kubelet is %s, not %s, by its deadline", kubelet(s.node), rel.Kubernetes)
		}
	}
	if o.ID == "" {
		return outcomeDraining
	}
	return ""
}

// pullFirst has a control-plane node that's to take a new Kubernetes version
// pull that version's images while it still runs pods, so that a slow
// registry holds the rollout up, not a cordoned node. It says why to wait, or
// "" once the node has answered or the order has run out: kubeadm pulls what's
// missing itself, after the drain. Workers' kubeadm runs no control plane,
// so they aren't asked. A node that's reinstalled is: it keeps its /var, and
// so the images, for the kubeadm it runs once it's back. Nor is one that
// isn't Ready, as one a bad release left: it runs no pods that
// cordoning it would stop, and its agent may never answer.
func (r *UpgradeReconciler) pullFirst(ctx context.Context, c *v1alpha1.Cluster, s nodeState,
	now time.Time) (string, error) {
	rel, up := c.Spec.SelfManaged.Release, c.Spec.SelfManaged.Upgrade
	if !s.controlPlane() || !s.ready() || kubelet(s.node) == rel.Kubernetes {
		return "", nil
	}
	// One order a rollout: the same version again, later, is pulled again.
	id := "pull-" + rel.Kubernetes
	if started := c.Status.Release.Started; started != nil {
		id += "-" + started.UTC().Format(orderIDFormat)
	}
	log := logf.FromContext(ctx).WithValues("node", s.node.Name, "kubernetes", rel.Kubernetes)
	why := fmt.Sprintf("Waiting for node %s to pull the images of Kubernetes %s before it's drained.",
		s.node.Name, rel.Kubernetes)
	var order v1alpha1.ImagePullOrder
	if json.Unmarshal([]byte(s.node.Annotations[v1alpha1.AnnotationPullImages]), &order) != nil || order.ID != id {
		raw, err := json.Marshal(v1alpha1.ImagePullOrder{
			ID: id, Before: now.Add(up.NodeDeadlineOrDefault()).Unix(), Kubernetes: rel.Kubernetes,
		})
		if err != nil {
			return why, err
		}
		n := s.node
		patch := client.MergeFrom(n.DeepCopy())
		if n.Annotations == nil {
			n.Annotations = map[string]string{}
		}
		n.Annotations[v1alpha1.AnnotationPullImages] = string(raw)
		if err := r.Client.Patch(ctx, n, patch); err != nil {
			return why, fmt.Errorf("order %s to pull images: %w", n.Name, err)
		}
		deliver(ctx, r.Orders, n, nodeorders.PullImages, string(raw))
		log.Info("ordered a node to pull the images of its next Kubernetes version", "id", id)
		return why, nil
	}
	var answer v1alpha1.ImagePullReport
	if json.Unmarshal([]byte(s.node.Annotations[v1alpha1.AnnotationPulledImages]), &answer) == nil && answer.ID == id {
		if answer.Error != "" {
			log.Info("a node couldn't pull its images first; kubeadm pulls them after the drain", "error", answer.Error)
		}
		return "", nil
	}
	if now.Unix() >= order.Before {
		log.Info("a node didn't pull its images in time; kubeadm pulls them after the drain")
		return "", nil
	}
	return why, nil
}

// awaitsKubeadm says whether a node reinstalled with a new Kubernetes version
// has yet to say that it ran kubeadm. Its kubelet is the new one as soon as
// it's back, but its static pods aren't until kubeadm has run.
func awaitsKubeadm(o v1alpha1.NodeUpgradeOrder, s nodeState) bool {
	if o.Method != v1alpha1.UpgradeReinstall || o.ID == "" {
		return false
	}
	var order v1alpha1.UpgradeOrder
	if json.Unmarshal([]byte(s.node.Annotations[v1alpha1.AnnotationUpgrade]), &order) != nil ||
		order.ID != o.ID || order.Kubeadm == "" {
		return false
	}
	var answer v1alpha1.UpgradeReport
	answered := json.Unmarshal([]byte(s.node.Annotations[v1alpha1.AnnotationUpgraded]), &answer) == nil &&
		answer.ID == o.ID && answer.Error == ""
	return !answered
}

// backedUpSince says whether a snapshot newer than t reached every target.
func backedUpSince(c *v1alpha1.Cluster, t time.Time) bool {
	b := c.Status.Backup
	return b != nil && b.Latest != nil && b.Latest.Time.After(t)
}

// start cordons a node, and marks it as being upgraded so repair leaves it
// alone until its deadline.
func (r *UpgradeReconciler) start(ctx context.Context, n *corev1.Node, deadline time.Time) error {
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	if !n.Spec.Unschedulable {
		n.Spec.Unschedulable = true
		n.Annotations[annotationCordoned] = cordonedByUs
	}
	n.Annotations[annotationUpgradingUntil] = fmt.Sprint(deadline.Unix())
	return r.Client.Patch(ctx, n, patch)
}

// drain evicts the node's pods, as `kubectl drain` does without --force:
// a PodDisruptionBudget can hold it up, and the next look tries again. It
// says whether nothing is left to evict.
func (r *UpgradeReconciler) drain(ctx context.Context, n *corev1.Node) (bool, error) {
	var pods corev1.PodList
	if err := r.Reader.List(ctx, &pods, client.MatchingFieldsSelector{
		Selector: fields.OneTermEqualSelector("spec.nodeName", n.Name),
	}); err != nil {
		return false, err
	}
	left := 0
	var errs []error
	for i := range pods.Items {
		p := &pods.Items[i]
		if !evictable(p) {
			continue
		}
		if !p.DeletionTimestamp.IsZero() {
			// A kubelet that's down can't finish deleting it, and doesn't
			// run it either.
			if ready, _ := readiness(n); ready {
				left++
			}
			continue
		}
		left++
		eviction := &policyv1.Eviction{}
		eviction.Name, eviction.Namespace = p.Name, p.Namespace
		err := r.Client.SubResource("eviction").Create(ctx, p, eviction)
		switch {
		case err == nil, apierrors.IsNotFound(err):
		case apierrors.IsTooManyRequests(err):
			// A PodDisruptionBudget says not now.
		default:
			errs = append(errs, fmt.Errorf("evict %s/%s: %w", p.Namespace, p.Name, err))
		}
	}
	return left == 0, errors.Join(errs...)
}

// evictable says whether a pod has to go before its node is upgraded.
// DaemonSets' pods come back on the node at once, and a static pod's mirror
// can't be evicted.
func evictable(p *corev1.Pod) bool {
	if _, mirror := p.Annotations[mirrorPod]; mirror {
		return false
	}
	if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
		return false
	}
	for _, o := range p.OwnerReferences {
		if o.Kind == "DaemonSet" {
			return false
		}
	}
	return true
}

// order tells a drained node to take the release: through its agent if it
// has two slots, or by reinstalling through the boot server. It returns the
// order's ID.
func (r *UpgradeReconciler) order(ctx context.Context, c *v1alpha1.Cluster, s nodeState, nodes []nodeState,
	before, now time.Time) (string, error) {
	rel, up := c.Spec.SelfManaged.Release, c.Spec.SelfManaged.Upgrade
	n := s.node
	// Ordered already, by a reconcile whose status this one doesn't see yet.
	// Another ID would leave the Cluster's status with one and the node with
	// the other, and the answer to the node's would never count.
	var given v1alpha1.UpgradeOrder
	if json.Unmarshal([]byte(n.Annotations[v1alpha1.AnnotationUpgrade]), &given) == nil && given.ID != "" &&
		given.Before == before.Unix() && given.Release.Kernel == rel.Kernel {
		return given.ID, nil
	}
	id := now.UTC().Format(orderIDFormat)
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations == nil {
		n.Annotations = map[string]string{}
	}
	m := method(up, s)
	// The Machine names the release whichever way it's taken, so a repair
	// that reinstalls the node later gives it this one.
	reinstall := ""
	if m == v1alpha1.UpgradeReinstall {
		reinstall = "upgrade-" + id
	}
	if err := r.reinstallWith(ctx, n, rel.Kernel, reinstall); err != nil {
		return "", err
	}
	if m == v1alpha1.UpgradeReinstall {
		// As repair orders it: for this boot, into the installer.
		n.Annotations[v1alpha1.AnnotationReboot] = n.Annotations[v1alpha1.AnnotationBoot]
		n.Annotations[v1alpha1.AnnotationRebootBefore] = fmt.Sprint(before.Unix())
		n.Annotations[v1alpha1.AnnotationRebootTo] = v1alpha1.RebootToInstaller
	}
	// A node that's reinstalled gets it too: once it's back on the release,
	// its agent runs the new root's kubeadm, which nothing else does.
	raw, err := json.Marshal(v1alpha1.UpgradeOrder{
		ID: id, Before: before.Unix(), Method: m, Kubeadm: kubeadmAction(s, rel.Kubernetes, nodes),
		Kubernetes: rel.Kubernetes,
		Release:    v1alpha1.UpgradeRelease{Blocks: rel.Blocks, Root: rel.Root, Kernel: rel.Kernel},
	})
	if err != nil {
		return "", err
	}
	n.Annotations[v1alpha1.AnnotationUpgrade] = string(raw)
	if err := r.Client.Patch(ctx, n, patch); err != nil {
		return "", fmt.Errorf("order %s to take the release: %w", n.Name, err)
	}
	// The upgrade first: the agent does nothing with one that reinstalls
	// until it's back on the release.
	deliver(ctx, r.Orders, n, nodeorders.Upgrade, string(raw))
	if m == v1alpha1.UpgradeReinstall {
		order := nodeorders.RebootOrder(n.Annotations[v1alpha1.AnnotationReboot], true)
		deliver(ctx, r.Orders, n, nodeorders.Reboot, order)
	}
	logf.FromContext(ctx).Info("ordered a node to take the release", "node", n.Name, "id", id, "method", m)
	return id, nil
}

// reinstallWith has the boot server's installer write the release onto the
// node's machine the next time it boots the installer, and with reinstall,
// has it reinstalled then. Only a reinstall needs the Machine.
func (r *UpgradeReconciler) reinstallWith(ctx context.Context, n *corev1.Node, kernel, reinstall string) error {
	name := n.Annotations[v1alpha1.AnnotationMachine]
	if name == "" && reinstall == "" {
		return nil
	}
	if name == "" {
		return fmt.Errorf("node %s doesn't say which machine it runs on", n.Name)
	}
	var machines v1alpha1.MachineList
	if err := r.Reader.List(ctx, &machines); err != nil {
		return err
	}
	for i := range machines.Items {
		m := &machines.Items[i]
		if m.Name != name {
			continue
		}
		patch := client.MergeFrom(m.DeepCopy())
		m.Spec.Release = kernel
		if reinstall != "" {
			m.Spec.Reinstall = reinstall
		}
		return r.Client.Patch(ctx, m, patch)
	}
	if reinstall == "" {
		return nil
	}
	return fmt.Errorf("no Machine %s for node %s", name, n.Name)
}

// finish uncordons a node that runs the release, if the operator cordoned
// it, and takes the order off.
func (r *UpgradeReconciler) finish(ctx context.Context, n *corev1.Node) error {
	patch := client.MergeFrom(n.DeepCopy())
	if n.Annotations[annotationCordoned] == cordonedByUs {
		n.Spec.Unschedulable = false
	}
	for _, a := range []string{annotationCordoned, annotationUpgradingUntil, v1alpha1.AnnotationUpgrade,
		v1alpha1.AnnotationPullImages, v1alpha1.AnnotationPulledImages} {
		delete(n.Annotations, a)
	}
	return client.IgnoreNotFound(r.Client.Patch(ctx, n, patch))
}

// cancel takes a failed order off and leaves the node cordoned, for a
// person to look at. Repair may have it once its deadline has passed.
func (r *UpgradeReconciler) cancel(ctx context.Context, n *corev1.Node) error {
	patch := client.MergeFrom(n.DeepCopy())
	for _, a := range []string{v1alpha1.AnnotationUpgrade, annotationUpgradingUntil,
		v1alpha1.AnnotationPullImages, v1alpha1.AnnotationPulledImages} {
		delete(n.Annotations, a)
	}
	return client.IgnoreNotFound(r.Client.Patch(ctx, n, patch))
}

// upgrading says whether a node is taking a release and still has time to,
// so repair leaves it alone.
func upgrading(n *corev1.Node, now time.Time) bool {
	until, err := strconv.ParseInt(n.Annotations[annotationUpgradingUntil], 10, 64)
	return err == nil && now.Unix() < until
}

// SetupWithManager registers the reconciler. A node's report wakes every
// self-managed Cluster with a release.
func (r *UpgradeReconciler) SetupWithManager(mgr ctrl.Manager) error {
	reports := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
		a := o.GetAnnotations()
		_, report := a[v1alpha1.AnnotationRelease]
		_, answer := a[v1alpha1.AnnotationUpgraded]
		if !report && !answer {
			return nil
		}
		clusters := &v1alpha1.ClusterList{}
		if err := r.Client.List(ctx, clusters); err != nil {
			return nil
		}
		var reqs []reconcile.Request
		for _, c := range clusters.Items {
			if c.Spec.SelfManaged != nil && c.Spec.SelfManaged.Release != nil {
				reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&c)})
			}
		}
		return reqs
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("upgrade").
		For(&v1alpha1.Cluster{}).
		Watches(&corev1.Node{}, reports).
		Complete(r)
}
