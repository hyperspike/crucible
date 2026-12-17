package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"hyperspike.io/crucible/api/v1alpha1"
)

// +kubebuilder:rbac:groups="",resources=nodes,verbs=get;list;watch;patch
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
	reasonWouldSetAside  = "WouldSetAside"
	reasonRebooting      = "Rebooting"
	reasonReinstalling   = "Reinstalling"
	reasonSetAside       = "SetAside"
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
}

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
		if v.reason != reasonReady && v.reason != reasonNoNode {
			brokenMachines.WithLabelValues(v.reason).Inc()
			poll = repairPoll
		}
		errs = append(errs, r.carryOut(ctx, now(), v))
	}
	return ctrl.Result{RequeueAfter: poll}, errors.Join(errs...)
}

func (r *RepairReconciler) carryOut(ctx context.Context, now time.Time, v verdict) error {
	// The order first: if recording it fails, it's given again, and a node
	// follows it only once. One that asks for a reinstall before it's recorded
	// is told to start itself, and is repaired again later.
	if v.reboot != nil {
		before := v.reboot.DeepCopy()
		v.reboot.Annotations[v1alpha1.AnnotationReboot] = v.reboot.Annotations[v1alpha1.AnnotationBoot]
		v.reboot.Annotations[v1alpha1.AnnotationRebootBefore] = fmt.Sprint(now.Add(r.Options.wait()).Unix())
		delete(v.reboot.Annotations, v1alpha1.AnnotationRebootTo)
		if v.repair.Step == v1alpha1.RepairReinstall {
			v.reboot.Annotations[v1alpha1.AnnotationRebootTo] = v1alpha1.RebootToInstaller
		}
		if err := r.Client.Patch(ctx, v.reboot, client.MergeFrom(before)); err != nil {
			return fmt.Errorf("order a reboot of %s: %w", v.reboot.Name, err)
		}
	}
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
	case reasonNoNode:
		condition.Status = metav1.ConditionUnknown
	}
	meta.SetStatusCondition(&m.Status.Conditions, condition)
	if equality.Semantic.DeepEqual(before.Status, m.Status) {
		return nil
	}
	if was := meta.FindStatusCondition(before.Status.Conditions, v1alpha1.ConditionHealthy); was == nil || was.Reason != v.reason {
		logf.FromContext(ctx).Info("machine", "machine", m.Name, "node", v.node, "reason", v.reason, "message", v.message)
	}
	// The boot server writes the rest of the status, so only what changed.
	return client.IgnoreNotFound(r.Client.Status().Patch(ctx, m, client.MergeFrom(before)))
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

	// One node at a time, the one being repaired already included.
	busy := false
	for _, m := range machines {
		if n := claims[m.Name]; len(n) == 1 && o.isUnderWay(now, &m) {
			ready, _ := readiness(n[0])
			busy = busy || !ready
		}
	}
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
		if v.node == "" {
			verdicts = append(verdicts, v)
			continue
		}
		node := found[0]
		ready, changed := readiness(node)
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
			step := nextStep(v.repair)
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
		verdicts = append(verdicts, v)
	}
	return verdicts
}

// nextStep is what to try after the last step, which didn't help for long.
func nextStep(last *v1alpha1.MachineRepair) v1alpha1.RepairStep {
	switch {
	case last == nil:
		return v1alpha1.RepairReboot
	case last.Step == v1alpha1.RepairReboot:
		return v1alpha1.RepairReinstall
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
	default:
		return reasonWouldSetAside, "it would be set aside: repairing it didn't help for long"
	}
}

// isUnderWay says whether the last step still has time to help.
func (o RepairOptions) isUnderWay(now time.Time, m *v1alpha1.Machine) bool {
	r := m.Status.Repair
	return r != nil && r.Step != v1alpha1.RepairSetAside && now.Sub(r.Since.Time) < o.wait()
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
