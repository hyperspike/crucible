package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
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

// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch;patch;delete
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=machines,verbs=get;list;watch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=machines/status,verbs=get;update;patch

// RepairMode is what the operator does about broken bare metal nodes.
type RepairMode string

const (
	// RepairOff leaves Machines alone.
	RepairOff RepairMode = "Off"
	// RepairObserve only says what it would do.
	RepairObserve RepairMode = "Observe"
	// RepairAutomatic repairs nodes.
	RepairAutomatic RepairMode = "Automatic"
)

// Set implements flag.Value.
func (m *RepairMode) Set(s string) error {
	mode := RepairMode(s)
	if !slices.Contains([]RepairMode{RepairOff, RepairObserve, RepairAutomatic}, mode) {
		return errors.New("it's Off, Observe or Automatic")
	}
	*m = mode
	return nil
}

func (m *RepairMode) String() string { return string(*m) }

// RepairOptions are the limits of repair (docs/node-trust.md, "Repair"). 0
// means the default.
type RepairOptions struct {
	// Mode is RepairOff if it's empty.
	Mode RepairMode
	// NotReadyFor is how long a node is broken before anything is done.
	NotReadyFor time.Duration
	// Wait is how long a step has to make the node Ready.
	Wait time.Duration
	// Patience is how long to do nothing after the operator or the API server
	// starts, because the nodes may only now be coming back too.
	Patience time.Duration
}

// Defaults of RepairOptions.
const (
	DefaultRepairNotReadyFor = 5 * time.Minute
	DefaultRepairWait        = 15 * time.Minute
	DefaultRepairPatience    = 10 * time.Minute

	// healthyAfter is how long a node has to be Ready for its repairs to be
	// forgotten. Until then, breaking again takes the next step.
	healthyAfter = 24 * time.Hour
	// repairPoll is how often broken nodes are looked at: nothing happens on
	// the API when time runs out.
	repairPoll = 15 * time.Second

	// powerTimeout is how long a BMC may take. It holds up the other nodes.
	powerTimeout = time.Minute

	controlPlaneLabel = "node-role.kubernetes.io/control-plane"
)

// Reasons of a Machine's Healthy condition.
const (
	reasonReady          = "Ready"
	reasonNoNode         = "NoNode"
	reasonTwoNodes       = "TwoNodes"
	reasonPaused         = "Paused"
	reasonNotReady       = "NotReady"
	reasonPatience       = "JustStarted"
	reasonTooMany        = "TooManyBroken"
	reasonNoMajority     = "NoMajority"
	reasonQueued         = "Queued"
	reasonWouldReboot    = "WouldReboot"
	reasonWouldReinstall = "WouldReinstall"
	reasonWouldWipe      = "WouldWipe"
	reasonWouldSetAside  = "WouldSetAside"
	reasonRebooting      = "Rebooting"
	reasonReinstalling   = "Reinstalling"
	reasonWiping         = "Wiping"
	reasonSetAside       = "SetAside"
	reasonRetired        = "Retired"
	reasonStillReady     = "RetiredButReady"
	reasonRetiring       = "Retiring"
	reasonUpgrading      = "Upgrading"
)

var brokenMachines = prometheus.NewGaugeVec(prometheus.GaugeOpts{
	Name: "crucible_machines_broken",
	Help: "Machines whose node isn't healthy, by the reason in their Healthy condition.",
}, []string{"reason"})

func init() { metrics.Registry.MustRegister(brokenMachines) }

// RepairReconciler brings broken bare metal nodes back. It looks at the whole
// cluster at once, because most of its limits are about more than one node.
type RepairReconciler struct {
	Client client.Client
	// Reader doesn't cache. An API server that's away is then noticed, and
	// nothing is decided on an old picture.
	Reader  client.Reader
	Options RepairOptions
	// Orders hands the orders to the nodes' agents too, which reaches a node
	// that can't read its Node.
	Orders NodeOrders

	mu sync.Mutex
	// since is when the API server was last found to be there.
	since time.Time
	now   func() time.Time
}

// verdict is what was decided about one machine.
type verdict struct {
	machine *v1alpha1.Machine
	node    string
	repair  *v1alpha1.MachineRepair
	reason  string
	message string
	// reboot is the node to order a reboot of, for the step in repair.
	reboot *corev1.Node
	// power says when to use the machine's BMC for that step.
	power powerUse
	// removeMember is a control-plane node to order to remove the etcd member of
	// this one, which is retired.
	removeMember *corev1.Node
	// remove is this node, to delete because its machine is retired.
	remove *corev1.Node
}

// powerUse is when to use a BMC.
type powerUse int

const (
	powerNever powerUse = iota
	// powerIfOff turns the machine on. The node may still be rebooting, or
	// about to.
	powerIfOff
	// powerAnyway restarts it as well, since the node isn't following orders.
	powerAnyway
)

// Reconcile looks at every node and Machine.
func (r *RepairReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now
	if r.now != nil {
		now = r.now
	}
	var nodes corev1.NodeList
	var machines v1alpha1.MachineList
	if err := errors.Join(r.Reader.List(ctx, &nodes), r.Reader.List(ctx, &machines)); err != nil {
		r.since = time.Time{}
		return ctrl.Result{}, err
	}
	if r.since.IsZero() {
		r.since = now()
	}
	var errs []error
	brokenMachines.Reset()
	poll := time.Hour
	for _, v := range r.Options.decide(now(), r.since, nodes.Items, machines.Items) {
		if v.reason != reasonReady && v.reason != reasonNoNode && v.reason != reasonRetired {
			brokenMachines.WithLabelValues(v.reason).Inc()
			poll = repairPoll
		}
		err := r.carryOut(ctx, now(), v)
		if apierrors.IsConflict(err) {
			// Something else wrote to it just now, which starts this again.
			poll, err = time.Second, nil
		}
		errs = append(errs, err)
	}
	errs = append(errs, r.cancelRemovals(ctx, nodes.Items, machines.Items))
	return ctrl.Result{RequeueAfter: poll}, errors.Join(errs...)
}

// retire carries out what was decided about a retired machine's node.
func (r *RepairReconciler) retire(ctx context.Context, now time.Time, v *verdict) error {
	if n := v.removeMember; n != nil {
		before := n.DeepCopy()
		if n.Annotations == nil {
			n.Annotations = map[string]string{}
		}
		n.Annotations[v1alpha1.AnnotationRemoveMember] = v.node
		n.Annotations[v1alpha1.AnnotationRemoveMemberBefore] = fmt.Sprint(now.Add(r.Options.wait()).Unix())
		if err := r.Client.Patch(ctx, n, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("order %s to remove the etcd member of %s: %w", n.Name, v.node, err)
		}
		deliver(ctx, r.Orders, n, nodeorders.RemoveEtcdMember, nodeorders.RemoveEtcdMemberOrder(v.node))
		logf.FromContext(ctx).Info("ordered the etcd member of a retired node removed", "node", v.node, "by", n.Name)
	}
	if n := v.remove; n != nil {
		// Not one that's been made again since.
		uid := n.UID
		err := r.Client.Delete(ctx, n, client.Preconditions{UID: &uid})
		if client.IgnoreNotFound(err) != nil {
			return fmt.Errorf("remove the node %s: %w", n.Name, err)
		}
		logf.FromContext(ctx).Info("removed the node of a retired machine", "node", n.Name, "machine", v.machine.Name)
		v.node, v.reason, v.message = "", reasonRetired, "the machine is retired, and its node was removed"
	}
	return nil
}

// cancelRemovals takes orders to remove an etcd member off the nodes once
// they're done or no longer wanted, so that none outlives the reason for it. A
// node that comes back with the same name keeps its member.
func (r *RepairReconciler) cancelRemovals(ctx context.Context, nodes []corev1.Node, machines []v1alpha1.Machine) error {
	retiring := retiringNodes(nodes, machines)
	var errs []error
	for i := range nodes {
		n := &nodes[i]
		target, ordered := n.Annotations[v1alpha1.AnnotationRemoveMember]
		_, answered := n.Annotations[v1alpha1.AnnotationRemovedMember]
		if (ordered || answered) && !retiring[target] {
			before := n.DeepCopy()
			delete(n.Annotations, v1alpha1.AnnotationRemoveMember)
			delete(n.Annotations, v1alpha1.AnnotationRemoveMemberBefore)
			delete(n.Annotations, v1alpha1.AnnotationRemovedMember)
			errs = append(errs, client.IgnoreNotFound(r.Client.Patch(ctx, n, client.MergeFrom(before))))
		}
	}
	return errors.Join(errs...)
}

// retiringNodes are the nodes of retired machines, by name.
func retiringNodes(nodes []corev1.Node, machines []v1alpha1.Machine) map[string]bool {
	retired := map[string]bool{}
	for _, m := range machines {
		if m.Spec.Retired {
			retired[m.Name] = true
		}
	}
	out := map[string]bool{}
	for _, n := range nodes {
		if id := n.Annotations[v1alpha1.AnnotationMachine]; id != "" && retired[id] {
			out[n.Name] = true
		}
	}
	return out
}

func (r *RepairReconciler) carryOut(ctx context.Context, now time.Time, v verdict) error {
	// The order first: if recording it fails, it's given again, and a node
	// follows it only once. One whose installer asks before it's recorded is told
	// to start itself, and is repaired again later.
	if v.reboot != nil {
		before := v.reboot.DeepCopy()
		v.reboot.Annotations[v1alpha1.AnnotationReboot] = v.reboot.Annotations[v1alpha1.AnnotationBoot]
		v.reboot.Annotations[v1alpha1.AnnotationRebootBefore] = fmt.Sprint(now.Add(r.Options.wait()).Unix())
		delete(v.reboot.Annotations, v1alpha1.AnnotationRebootTo)
		if toInstaller(v.repair.Step) {
			v.reboot.Annotations[v1alpha1.AnnotationRebootTo] = v1alpha1.RebootToInstaller
		}
		if err := r.Client.Patch(ctx, v.reboot, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("order a reboot of %s: %w", v.reboot.Name, err)
		}
		order := nodeorders.RebootOrder(v.reboot.Annotations[v1alpha1.AnnotationReboot], toInstaller(v.repair.Step))
		deliver(ctx, r.Orders, v.reboot, nodeorders.Reboot, order)
	}
	if err := r.retire(ctx, now, &v); err != nil {
		return err
	}
	if v.power != powerNever {
		did, err := r.usePower(ctx, now, v)
		switch {
		case err != nil:
			v.message += "; its BMC can't help: " + err.Error()
		case did:
			v.message += ", and its BMC started it"
		}
	} else if isStep(v.reason) && v.repair.Power != nil {
		v.message += ", and its BMC started it"
	}
	return r.record(ctx, v)
}

// record writes what was decided to the Machine's status.
func (r *RepairReconciler) record(ctx context.Context, v verdict) error {
	before := v.machine.DeepCopy()
	m := v.machine
	m.Status.NodeName, m.Status.Repair = v.node, v.repair
	condition := metav1.Condition{
		Type: v1alpha1.ConditionHealthy, Status: metav1.ConditionFalse, Reason: v.reason, Message: v.message,
		ObservedGeneration: m.Generation,
	}
	switch v.reason {
	case reasonReady:
		condition.Status = metav1.ConditionTrue
	case reasonNoNode, reasonRetired:
		condition.Status = metav1.ConditionUnknown
	}
	meta.SetStatusCondition(&m.Status.Conditions, condition)
	if equality.Semantic.DeepEqual(before.Status, m.Status) {
		return nil
	}
	if was := meta.FindStatusCondition(before.Status.Conditions, v1alpha1.ConditionHealthy); was == nil || was.Reason != v.reason {
		logf.FromContext(ctx).Info("machine", "machine", m.Name, "node", v.node, "reason", v.reason, "message", v.message)
	}
	// The boot server writes the rest of the status, so only what changed. The
	// conditions are written whole, and one of them is the BMCReconciler's.
	patch := client.MergeFromWithOptions(before, client.MergeFromWithOptimisticLock{})
	return client.IgnoreNotFound(r.Client.Status().Patch(ctx, m, patch))
}

// usePower has the machine's BMC start it if that's needed, and returns whether
// it did.
func (r *RepairReconciler) usePower(ctx context.Context, now time.Time, v verdict) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, powerTimeout)
	defer cancel()
	system, err := bmcSystem(ctx, r.Reader, v.machine)
	if err != nil {
		return false, err
	}
	if !system.Off && v.power != powerAnyway {
		return false, nil
	}
	// Recorded first, so that it's done once. If the operator stops in between,
	// the next step follows.
	v.repair.Power = &metav1.Time{Time: now}
	if err := r.record(ctx, v); err != nil {
		v.repair.Power = nil
		return false, fmt.Errorf("record that it's used: %w", err)
	}
	if err := system.Start(ctx, toInstaller(v.repair.Step)); err != nil {
		v.repair.Power = nil
		return false, err
	}
	logf.FromContext(ctx).Info("started a machine through its BMC", "machine", v.machine.Name, "node", v.node,
		"step", v.repair.Step, "wasOff", system.Off)
	return true, nil
}

func (o RepairOptions) wait() time.Duration { return cmp.Or(o.Wait, DefaultRepairWait) }

// decide says what to do about each machine, given since when the API server
// has been there.
func (o RepairOptions) decide(now, since time.Time, nodes []corev1.Node, machines []v1alpha1.Machine) []verdict {
	claims := map[string][]*corev1.Node{}
	for i := range nodes {
		n := &nodes[i]
		if id := n.Annotations[v1alpha1.AnnotationMachine]; id != "" {
			claims[id] = append(claims[id], n)
		}
	}
	slices.SortFunc(machines, func(a, b v1alpha1.Machine) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Namespace, b.Namespace))
	})

	busy := o.busy(now, claims, machines)
	verdicts := make([]verdict, 0, len(machines))
	for i := range machines {
		v := verdict{machine: &machines[i], repair: machines[i].Status.Repair.DeepCopy()}
		say := func(reason, message string) { v.reason, v.message = reason, message }
		found := claims[v.machine.Name]
		switch len(found) {
		case 1:
			v.node = found[0].Name
		case 0:
			say(reasonNoNode, "no node says that it runs on this machine")
		default:
			// Only one can be right, and repairing the other would be wrong.
			say(reasonTwoNodes, fmt.Sprintf("%s and %s both say that they run on this machine", found[0].Name, found[1].Name))
		}
		if v.machine.Spec.Retired && len(found) < 2 {
			v.repair = nil
			o.retire(now, &v, found, nodes)
			verdicts = append(verdicts, v)
			continue
		}
		if v.node == "" {
			verdicts = append(verdicts, v)
			continue
		}
		node := found[0]
		ready, changed := readiness(node)
		dead := v.repair != nil && v.repair.Power != nil && unanswered(node)
		if v.machine.Spec.Paused {
			v.repair = nil
		}
		switch {
		case ready:
			if now.Sub(changed) >= healthyAfter {
				v.repair = nil
			}
			say(reasonReady, "the node is Ready")
		case v.machine.Spec.Paused:
			say(reasonPaused, "the node isn't Ready, and repairs are paused")
		case upgrading(node, now):
			// It's down on purpose; a rollout that goes wrong stops at
			// the deadline, and then repair may have it.
			say(reasonUpgrading, "the node is taking a new release, and has until its deadline")
		case v.repair != nil && v.repair.Step == v1alpha1.RepairSetAside:
			say(underWay(v.repair.Step))
		case o.isUnderWay(now, v.machine):
			say(underWay(v.repair.Step))
		case now.Sub(changed) < cmp.Or(o.NotReadyFor, DefaultRepairNotReadyFor):
			say(reasonNotReady, "the node isn't Ready, and may still come back")
		case now.Sub(since) < cmp.Or(o.Patience, DefaultRepairPatience):
			say(reasonPatience, "the operator or the API server has only just started")
		case tooManyBroken(nodes):
			say(reasonTooMany, "too many nodes aren't Ready at once; it's more likely the network or the power")
		case isControlPlane(node) && !hasMajority(nodes):
			say(reasonNoMajority, "etcd has no majority without this node")
		default:
			step := nextStep(v.repair, mayWipe(node))
			switch {
			case step != v1alpha1.RepairSetAside && busy:
				say(reasonQueued, "another node is being repaired")
			case o.Mode != RepairAutomatic:
				say(would(step))
			default:
				v.repair = &v1alpha1.MachineRepair{Step: step, Since: metav1.NewTime(now)}
				say(underWay(step))
				if step != v1alpha1.RepairSetAside {
					busy = true
					v.reboot = node
				}
			}
		}
		v.power = o.power(now, node, v, dead)
		verdicts = append(verdicts, v)
	}
	return verdicts
}

// retire decides what to do about the node of a retired machine. It's what a
// person asked for, so it's done in Observe mode too. A worker's node is removed
// at once. A control-plane node's etcd member has to be removed first, or a
// replacement can't join, and only control-plane nodes can reach etcd: one of
// them is ordered to, and says when it has. Members are removed one at a time,
// as etcd takes them.
func (o RepairOptions) retire(now time.Time, v *verdict, found []*corev1.Node, nodes []corev1.Node) {
	say := func(reason, message string) { v.reason, v.message = reason, message }
	if len(found) == 0 {
		say(reasonRetired, "the machine is retired, and has no node")
		return
	}
	node := found[0]
	if ready, _ := readiness(node); ready {
		say(reasonStillReady, "the machine is retired, but its node is still Ready; turn the machine off")
		return
	}
	if !isControlPlane(node) {
		v.remove = node
		say(reasonRetiring, "the machine is retired, so its node is removed")
		return
	}
	if !hasMajority(nodes) {
		say(reasonNoMajority, "the machine is retired, but etcd has no majority to remove its member with")
		return
	}
	var others []*corev1.Node
	for i := range nodes {
		n := &nodes[i]
		if ready, _ := readiness(n); ready && isControlPlane(n) && n.Name != node.Name {
			others = append(others, n)
		}
	}
	slices.SortFunc(others, func(a, b *corev1.Node) int { return cmp.Compare(a.Name, b.Name) })
	for _, n := range others {
		if n.Annotations[v1alpha1.AnnotationRemoveMember] == node.Name &&
			n.Annotations[v1alpha1.AnnotationRemovedMember] == node.Name {
			v.remove = node
			say(reasonRetiring, fmt.Sprintf("the machine is retired, and %s removed its etcd member, so its node is removed", n.Name))
			return
		}
	}
	for _, n := range others {
		if n.Annotations[v1alpha1.AnnotationRemoveMember] == node.Name && !runOut(n, now) {
			say(reasonRetiring, fmt.Sprintf("the machine is retired, and %s was told to remove its etcd member", n.Name))
			return
		}
	}
	for _, n := range others {
		if other := n.Annotations[v1alpha1.AnnotationRemoveMember]; other != "" && other != node.Name && !runOut(n, now) {
			say(reasonQueued, fmt.Sprintf("the machine is retired, and %s is removing another etcd member", n.Name))
			return
		}
	}
	if len(others) == 0 {
		say(reasonNoMajority, "the machine is retired, but no other control-plane node is Ready to remove its etcd member")
		return
	}
	v.removeMember = others[0]
	say(reasonRetiring, fmt.Sprintf("the machine is retired, and %s was told to remove its etcd member", others[0].Name))
}

// runOut says whether a node's order to remove an etcd member has run out.
func runOut(n *corev1.Node, now time.Time) bool {
	before, err := strconv.ParseInt(n.Annotations[v1alpha1.AnnotationRemoveMemberBefore], 10, 64)
	return err != nil || now.Unix() >= before
}

// busy says whether a node is being repaired. It's one node at a time, the one
// being repaired already included.
func (o RepairOptions) busy(now time.Time, claims map[string][]*corev1.Node, machines []v1alpha1.Machine) bool {
	for _, m := range machines {
		if n := claims[m.Name]; len(n) == 1 && !m.Spec.Retired && o.isUnderWay(now, &m) {
			if ready, _ := readiness(n[0]); !ready {
				return true
			}
		}
	}
	return false
}

// power says when to use the BMC for a step that's under way. A node is dead if
// it didn't answer after the last step used it.
func (o RepairOptions) power(now time.Time, node *corev1.Node, v verdict, dead bool) powerUse {
	if o.Mode != RepairAutomatic || v.machine.Spec.BMC == nil || !isStep(v.reason) || v.repair.Power != nil {
		return powerNever
	}
	// A node takes up to a minute to see its order, and then minutes to shut
	// down and through its firmware.
	if dead || unanswered(node) && now.Sub(v.repair.Since.Time) >= o.wait()/3 {
		return powerAnyway
	}
	return powerIfOff
}

// isStep says whether a repair is under way.
func isStep(reason string) bool {
	return reason == reasonRebooting || reason == reasonReinstalling || reason == reasonWiping
}

// toInstaller says whether a step takes the installer.
func toInstaller(step v1alpha1.RepairStep) bool {
	return step == v1alpha1.RepairReinstall || step == v1alpha1.RepairWipe
}

// mayWipe says whether it's worth ordering a wipe. The installer decides.
func mayWipe(n *corev1.Node) bool {
	return n.Annotations[v1alpha1.AnnotationMayWipe] == "true" && !isControlPlane(n)
}

// unanswered says whether the node is still in the boot that it was ordered to
// end, as far as it has said.
func unanswered(n *corev1.Node) bool {
	order := n.Annotations[v1alpha1.AnnotationReboot]
	return order != "" && order == n.Annotations[v1alpha1.AnnotationBoot]
}

// nextStep is what to try after the last step, which didn't help for long.
func nextStep(last *v1alpha1.MachineRepair, mayWipe bool) v1alpha1.RepairStep {
	switch {
	case last == nil:
		return v1alpha1.RepairReboot
	case last.Step == v1alpha1.RepairReboot:
		return v1alpha1.RepairReinstall
	case last.Step == v1alpha1.RepairReinstall && mayWipe:
		return v1alpha1.RepairWipe
	default:
		return v1alpha1.RepairSetAside
	}
}

func underWay(step v1alpha1.RepairStep) (reason, message string) {
	switch step {
	case v1alpha1.RepairReboot:
		return reasonRebooting, "the node was told to reboot"
	case v1alpha1.RepairReinstall:
		return reasonReinstalling, "a reboot didn't help for long, so the node was told to start the installer"
	case v1alpha1.RepairWipe:
		return reasonWiping, "reinstalling didn't help for long, so the node was told to start the installer, and gets a new /var"
	default:
		return reasonSetAside, "repairing it didn't help; someone has to look at it"
	}
}

func would(step v1alpha1.RepairStep) (reason, message string) {
	switch step {
	case v1alpha1.RepairReboot:
		return reasonWouldReboot, "it would be rebooted, but the operator only observes"
	case v1alpha1.RepairReinstall:
		return reasonWouldReinstall, "it would be reinstalled, but the operator only observes"
	case v1alpha1.RepairWipe:
		return reasonWouldWipe, "it would be wiped, but the operator only observes"
	default:
		return reasonWouldSetAside, "it would be set aside: repairing it didn't help for long"
	}
}

// isUnderWay says whether the last step still has time to help.
func (o RepairOptions) isUnderWay(now time.Time, m *v1alpha1.Machine) bool {
	r := m.Status.Repair
	if r == nil || r.Step == v1alpha1.RepairSetAside {
		return false
	}
	since := r.Since
	if r.Power != nil {
		since = *r.Power
	}
	return now.Sub(since.Time) < o.wait()
}

func tooManyBroken(nodes []corev1.Node) bool {
	broken := 0
	for i := range nodes {
		if ready, _ := readiness(&nodes[i]); !ready {
			broken++
		}
	}
	return broken >= 2 && broken*3 > len(nodes)
}

// hasMajority says whether the control-plane nodes that are Ready are more than
// half of them. Each has an etcd member.
func hasMajority(nodes []corev1.Node) bool {
	all, up := 0, 0
	for i := range nodes {
		if !isControlPlane(&nodes[i]) {
			continue
		}
		all++
		if ready, _ := readiness(&nodes[i]); ready {
			up++
		}
	}
	return up*2 > all
}

func isControlPlane(n *corev1.Node) bool {
	_, ok := n.Labels[controlPlaneLabel]
	return ok
}

// readiness returns whether a node is Ready, and since when.
func readiness(n *corev1.Node) (bool, time.Time) {
	for _, c := range n.Status.Conditions {
		if c.Type == corev1.NodeReady {
			return c.Status == corev1.ConditionTrue, c.LastTransitionTime.Time
		}
	}
	return false, n.CreationTimestamp.Time
}

// SetupWithManager registers the reconciler.
func (r *RepairReconciler) SetupWithManager(mgr ctrl.Manager) error {
	all := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{Name: "all"}}
	})
	return ctrl.NewControllerManagedBy(mgr).
		Named("repair").
		Watches(&corev1.Node{}, all).
		Watches(&v1alpha1.Machine{}, all).
		Complete(r)
}
