package controller

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

var repairNow = time.Unix(1_800_000_000, 0)

// IDs of boots.
const thisBoot, nextBoot = "boot-1", "boot-2"

// handed records the orders handed to agents, as nodeorders.Deliverer would
// hand them.
type handed struct {
	mu    sync.Mutex
	given []string
}

func (h *handed) Deliver(_ context.Context, n *corev1.Node, kind, order string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.given = append(h.given, n.Name+" "+kind+" "+order)
}

func (h *handed) orders() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.given...)
}

// site is a cluster of bare metal nodes, n1 and so on, each on a machine.
type site struct {
	nodes    []corev1.Node
	machines []v1alpha1.Machine
}

func newSite(controlPlanes, workers int) *site {
	s := &site{}
	for i := range controlPlanes + workers {
		id := fmt.Sprintf("m%d", i+1)
		n := corev1.Node{Name: fmt.Sprintf("n%d", i+1), Labels: map[string]string{}, Annotations: map[string]string{
			v1alpha1.AnnotationMachine: id, v1alpha1.AnnotationBoot: thisBoot,
		}}
		if i < controlPlanes {
			n.Labels[controlPlaneLabel] = ""
		}
		s.nodes = append(s.nodes, n)
		s.machines = append(s.machines, v1alpha1.Machine{Name: id})
		s.ready(i+1, true, time.Hour)
	}
	return s
}

func (s *site) ready(n int, ready bool, since time.Duration) {
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	s.nodes[n-1].Status.Conditions = []corev1.NodeCondition{{
		Type: corev1.NodeReady, Status: status, LastTransitionTime: metav1.NewTime(repairNow.Add(-since)),
	}}
}

func (s *site) repaired(n int, step v1alpha1.RepairStep, ago time.Duration) {
	s.machines[n-1].Status.Repair = &v1alpha1.MachineRepair{Step: step, Since: metav1.NewTime(repairNow.Add(-ago))}
}

// n5Reinstalled is the fifth node told to start the installer.
const n5Reinstalled = "n5 into the installer"

func (s *site) mayWipe(n int) {
	s.nodes[n-1].Annotations[v1alpha1.AnnotationMayWipe] = "true"
}

func TestWhatIsDoneAboutABrokenNode(t *testing.T) {
	const down = 10 * time.Minute
	for name, c := range map[string]struct {
		site    *site
		change  func(*site)
		mode    RepairMode
		running time.Duration
		// The reason of each machine that isn't Ready, and the nodes rebooted.
		want    map[string]string
		reboots string
	}{
		"nothing is wrong": {site: newSite(3, 2)},
		"one is down": {
			site: newSite(3, 2), change: func(s *site) { s.ready(5, false, down) },
			want: map[string]string{"m5": reasonRebooting}, reboots: "n5",
		},
		"one is down, and it only observes": {
			site: newSite(3, 2), change: func(s *site) { s.ready(5, false, down) }, mode: RepairObserve,
			want: map[string]string{"m5": reasonWouldReboot},
		},
		"only just": {
			site: newSite(3, 2), change: func(s *site) { s.ready(5, false, 4*time.Minute) },
			want: map[string]string{"m5": reasonNotReady},
		},
		"the operator only just started": {
			site: newSite(3, 2), change: func(s *site) { s.ready(5, false, down) }, running: 9 * time.Minute,
			want: map[string]string{"m5": reasonPatience},
		},
		"two of five": {
			site: newSite(3, 2), change: func(s *site) { s.ready(4, false, down); s.ready(5, false, time.Minute) },
			want: map[string]string{"m4": reasonTooMany, "m5": reasonNotReady},
		},
		"two of six, one at a time": {
			site: newSite(3, 3), change: func(s *site) { s.ready(5, false, down); s.ready(6, false, down) },
			want: map[string]string{"m5": reasonRebooting, "m6": reasonQueued}, reboots: "n5",
		},
		"the second while the first reboots": {
			site: newSite(3, 3), change: func(s *site) {
				s.ready(5, false, down)
				s.ready(6, false, down)
				s.repaired(6, v1alpha1.RepairReboot, time.Minute)
			},
			want: map[string]string{"m5": reasonQueued, "m6": reasonRebooting},
		},
		"the first is set aside": {
			site: newSite(3, 3), change: func(s *site) {
				s.ready(5, false, down)
				s.ready(6, false, time.Hour)
				s.repaired(6, v1alpha1.RepairSetAside, down)
			},
			want: map[string]string{"m5": reasonRebooting, "m6": reasonSetAside}, reboots: "n5",
		},
		"a reboot didn't help": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.repaired(5, v1alpha1.RepairReboot, 16*time.Minute)
			},
			want: map[string]string{"m5": reasonReinstalling}, reboots: n5Reinstalled,
		},
		"a reboot only helped for an hour": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, down)
				s.repaired(5, v1alpha1.RepairReboot, time.Hour)
			},
			want: map[string]string{"m5": reasonReinstalling}, reboots: n5Reinstalled,
		},
		"a reboot didn't help, and it only observes": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.repaired(5, v1alpha1.RepairReboot, 16*time.Minute)
			}, mode: RepairObserve,
			want: map[string]string{"m5": reasonWouldReinstall},
		},
		"a reboot didn't help, and another is being repaired": {
			site: newSite(3, 3), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.repaired(5, v1alpha1.RepairReboot, 16*time.Minute)
				s.ready(6, false, time.Hour)
				s.repaired(6, v1alpha1.RepairReinstall, time.Minute)
			},
			want: map[string]string{"m5": reasonQueued, "m6": reasonReinstalling},
		},
		"reinstalling didn't help": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.repaired(5, v1alpha1.RepairReinstall, 16*time.Minute)
			},
			want: map[string]string{"m5": reasonSetAside},
		},
		"reinstalling didn't help, and it may be wiped": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.mayWipe(5)
				s.repaired(5, v1alpha1.RepairReinstall, 16*time.Minute)
			},
			want: map[string]string{"m5": reasonWiping}, reboots: "n5 to be wiped",
		},
		"reinstalling didn't help, it may be wiped, and it only observes": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.mayWipe(5)
				s.repaired(5, v1alpha1.RepairReinstall, 16*time.Minute)
			}, mode: RepairObserve,
			want: map[string]string{"m5": reasonWouldWipe},
		},
		"a reboot didn't help, and it may be wiped": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.mayWipe(5)
				s.repaired(5, v1alpha1.RepairReboot, 16*time.Minute)
			},
			want: map[string]string{"m5": reasonReinstalling}, reboots: n5Reinstalled,
		},
		"wiping didn't help": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.mayWipe(5)
				s.repaired(5, v1alpha1.RepairWipe, 16*time.Minute)
			},
			want: map[string]string{"m5": reasonSetAside},
		},
		"a control-plane node that says it may be wiped": {
			site: newSite(3, 1), change: func(s *site) {
				s.ready(1, false, time.Hour)
				s.mayWipe(1)
				s.repaired(1, v1alpha1.RepairReinstall, 16*time.Minute)
			},
			want: map[string]string{"m1": reasonSetAside},
		},
		"it's paused": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, time.Hour)
				s.repaired(5, v1alpha1.RepairSetAside, time.Hour)
				s.machines[4].Spec.Paused = true
			},
			want: map[string]string{"m5": reasonPaused},
		},
		"a control-plane node": {
			site: newSite(3, 1), change: func(s *site) { s.ready(1, false, down) },
			want: map[string]string{"m1": reasonRebooting}, reboots: "n1",
		},
		"two control-plane nodes of a large cluster": {
			site: newSite(3, 9), change: func(s *site) { s.ready(1, false, down); s.ready(2, false, down) },
			want: map[string]string{"m1": reasonNoMajority, "m2": reasonNoMajority},
		},
		"two nodes on one machine": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(5, false, down)
				s.nodes[3].Annotations[v1alpha1.AnnotationMachine] = "m5"
			},
			want: map[string]string{"m4": reasonNoNode, "m5": reasonTwoNodes},
		},
		"a node that isn't a Machine counts too": {
			site: newSite(3, 2), change: func(s *site) {
				s.ready(4, false, down)
				s.ready(5, false, down)
				delete(s.nodes[4].Annotations, v1alpha1.AnnotationMachine)
			},
			want: map[string]string{"m4": reasonTooMany, "m5": reasonNoNode},
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			if c.change != nil {
				c.change(c.site)
			}
			if c.mode == "" {
				c.mode = RepairAutomatic
			}
			if c.running == 0 {
				c.running = time.Hour
			}
			got, reboots := map[string]string{}, []string{}
			for _, v := range (RepairOptions{Mode: c.mode}).decide(repairNow, repairNow.Add(-c.running), c.site.nodes, c.site.machines) {
				if v.reason != reasonReady {
					got[v.machine.Name] = v.reason
				}
				if v.reboot != nil {
					name := v.reboot.Name
					switch v.repair.Step {
					case v1alpha1.RepairReinstall:
						name += " into the installer"
					case v1alpha1.RepairWipe:
						name += " to be wiped"
					}
					reboots = append(reboots, name)
				}
				if v.reason == reasonPaused {
					g.Expect(v.repair).To(BeNil())
				}
			}
			if c.want == nil {
				c.want = map[string]string{}
			}
			g.Expect(got).To(Equal(c.want))
			g.Expect(strings.Join(reboots, " ")).To(Equal(c.reboots))
		})
	}
}

func (s *site) retire(n int) {
	s.machines[n-1].Spec.Retired = true
}

// order says that node n was told to remove the etcd member of another, and
// whether it says that it did.
func (s *site) order(n int, of string, runsOut time.Duration, done bool) {
	a := s.nodes[n-1].Annotations
	a[v1alpha1.AnnotationRemoveMember] = of
	a[v1alpha1.AnnotationRemoveMemberBefore] = strconv.FormatInt(repairNow.Add(runsOut).Unix(), 10)
	if done {
		a[v1alpha1.AnnotationRemovedMember] = of
	}
}

// n1RemovesN2 is the first node told to remove the second's etcd member.
const n1RemovesN2 = "n1:n2"

func TestWhatIsDoneAboutARetiredMachine(t *testing.T) {
	const down = 10 * time.Minute
	for name, c := range map[string]struct {
		// Three control-plane nodes, and two workers, if it's 0.
		controlPlanes int
		change        func(*site)
		mode          RepairMode
		// The reason of each machine that isn't Ready, who's told to remove
		// which etcd member, and which nodes are removed.
		want    map[string]string
		orders  string
		removed string
	}{
		"a worker": {
			change:  func(s *site) { s.retire(5); s.ready(5, false, time.Minute) },
			want:    map[string]string{"m5": reasonRetiring},
			removed: "n5",
		},
		"a worker, while another is repaired": {
			change: func(s *site) {
				s.retire(5)
				s.ready(5, false, time.Minute)
				s.ready(4, false, down)
				s.repaired(4, v1alpha1.RepairReboot, time.Minute)
			},
			want:    map[string]string{"m4": reasonRebooting, "m5": reasonRetiring},
			removed: "n5",
		},
		"one that's still Ready": {
			change: func(s *site) { s.retire(5) },
			want:   map[string]string{"m5": reasonStillReady},
		},
		"one that has no node": {
			change: func(s *site) { s.retire(5); s.nodes = s.nodes[:4] },
			want:   map[string]string{"m5": reasonRetired},
		},
		"a control-plane node": {
			change: func(s *site) { s.retire(2); s.ready(2, false, down) },
			want:   map[string]string{"m2": reasonRetiring}, orders: n1RemovesN2,
		},
		"a control-plane node, and it only observes": {
			change: func(s *site) { s.retire(2); s.ready(2, false, down) }, mode: RepairObserve,
			want: map[string]string{"m2": reasonRetiring}, orders: n1RemovesN2,
		},
		"the first control-plane node": {
			change: func(s *site) { s.retire(1); s.ready(1, false, down) },
			want:   map[string]string{"m1": reasonRetiring}, orders: "n2:n1",
		},
		"a control-plane node whose member is being removed": {
			change: func(s *site) { s.retire(2); s.ready(2, false, down); s.order(3, "n2", time.Minute, false) },
			want:   map[string]string{"m2": reasonRetiring},
		},
		"a control-plane node whose member was removed": {
			change: func(s *site) { s.retire(2); s.ready(2, false, down); s.order(3, "n2", -time.Minute, true) },
			want:   map[string]string{"m2": reasonRetiring}, removed: "n2",
		},
		"the order ran out": {
			change: func(s *site) { s.retire(2); s.ready(2, false, down); s.order(3, "n2", 0, false) },
			want:   map[string]string{"m2": reasonRetiring}, orders: n1RemovesN2,
		},
		"the remover is down": {
			controlPlanes: 5,
			change: func(s *site) {
				s.retire(2)
				s.ready(2, false, down)
				s.order(1, "n2", time.Minute, false)
				s.ready(1, false, time.Minute)
			},
			want: map[string]string{"m1": reasonNotReady, "m2": reasonRetiring}, orders: "n3:n2",
		},
		"two control-plane nodes": {
			controlPlanes: 5,
			change: func(s *site) {
				s.retire(2)
				s.ready(2, false, down)
				s.retire(3)
				s.ready(3, false, down)
				s.order(1, "n3", time.Minute, false)
			},
			want: map[string]string{"m2": reasonQueued, "m3": reasonRetiring},
		},
		"without a majority": {
			change: func(s *site) { s.retire(2); s.ready(2, false, down); s.ready(3, false, down) },
			want:   map[string]string{"m2": reasonNoMajority, "m3": reasonTooMany},
		},
	} {
		t.Run(name, func(t *testing.T) {
			g := NewWithT(t)
			s := newSite(cmp.Or(c.controlPlanes, 3), 2)
			c.change(s)
			if c.mode == "" {
				c.mode = RepairAutomatic
			}
			got, orders, removed := map[string]string{}, []string{}, []string{}
			for _, v := range (RepairOptions{Mode: c.mode}).decide(repairNow, repairNow.Add(-time.Hour), s.nodes, s.machines) {
				if v.reason != reasonReady {
					got[v.machine.Name] = v.reason
				}
				g.Expect(v.reboot).To(BeNil(), "%s was told to reboot", v.node)
				if v.removeMember != nil {
					orders = append(orders, v.removeMember.Name+":"+v.node)
				}
				if v.remove != nil {
					removed = append(removed, v.remove.Name)
				}
				if v.machine.Spec.Retired {
					g.Expect(v.repair).To(BeNil())
				}
			}
			g.Expect(got).To(Equal(c.want))
			g.Expect(strings.Join(orders, " ")).To(Equal(c.orders))
			g.Expect(strings.Join(removed, " ")).To(Equal(c.removed))
		})
	}
}

func TestWhenPowerIsUsed(t *testing.T) {
	const down = time.Hour
	for name, c := range map[string]struct {
		change func(*v1alpha1.Machine, *corev1.Node)
		mode   RepairMode
		want   powerUse
	}{
		"the order is new": {want: powerIfOff},
		"it has no BMC":    {change: func(m *v1alpha1.Machine, _ *corev1.Node) { m.Spec.BMC = nil }, want: powerNever},
		"it only observes": {mode: RepairObserve, want: powerNever},
		"it's rebooting": {change: func(m *v1alpha1.Machine, _ *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReboot, 4*time.Minute, 0)
		}, want: powerIfOff},
		"it didn't reboot": {change: func(m *v1alpha1.Machine, _ *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReboot, 5*time.Minute, 0)
		}, want: powerAnyway},
		"it did reboot": {change: func(m *v1alpha1.Machine, n *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReboot, 5*time.Minute, 0)
			n.Annotations[v1alpha1.AnnotationBoot] = nextBoot
		}, want: powerIfOff},
		"its power was used": {change: func(m *v1alpha1.Machine, _ *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReboot, 19*time.Minute, 14*time.Minute)
		}, want: powerNever},
		"that didn't help, so it's reinstalled at once": {change: func(m *v1alpha1.Machine, _ *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReboot, 20*time.Minute, 15*time.Minute)
		}, want: powerAnyway},
		"it came back, and broke again": {change: func(m *v1alpha1.Machine, n *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReboot, 20*time.Minute, 15*time.Minute)
			n.Annotations[v1alpha1.AnnotationBoot] = nextBoot
		}, want: powerIfOff},
		"it's set aside": {change: func(m *v1alpha1.Machine, _ *corev1.Node) {
			m.Status.Repair = repairStep(v1alpha1.RepairReinstall, 20*time.Minute, 15*time.Minute)
		}, want: powerNever},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSite(3, 2)
			s.ready(5, false, down)
			m, n := &s.machines[4], &s.nodes[4]
			m.Spec.BMC = &v1alpha1.BMC{Address: "https://bmc"}
			n.Annotations[v1alpha1.AnnotationReboot] = thisBoot
			if c.change != nil {
				c.change(m, n)
			}
			if c.mode == "" {
				c.mode = RepairAutomatic
			}
			verdicts := RepairOptions{Mode: c.mode}.decide(repairNow, repairNow.Add(-time.Hour), s.nodes, s.machines)
			NewWithT(t).Expect(verdicts[4].power).To(Equal(c.want), verdicts[4].reason)
		})
	}
}

// repairStep is a step taken some time ago, with the BMC if power isn't 0.
func repairStep(step v1alpha1.RepairStep, ago, power time.Duration) *v1alpha1.MachineRepair {
	r := &v1alpha1.MachineRepair{Step: step, Since: metav1.NewTime(repairNow.Add(-ago))}
	if power != 0 {
		r.Power = &metav1.Time{Time: repairNow.Add(-power)}
	}
	return r
}

func TestARepairIsForgottenAfterADay(t *testing.T) {
	g := NewWithT(t)
	s := newSite(1, 1)
	s.repaired(2, v1alpha1.RepairReboot, 48*time.Hour)
	repair := func() *v1alpha1.MachineRepair {
		return RepairOptions{}.decide(repairNow, repairNow, s.nodes, s.machines)[1].repair
	}
	s.ready(2, true, 23*time.Hour)
	g.Expect(repair()).NotTo(BeNil())
	s.ready(2, true, 24*time.Hour)
	g.Expect(repair()).To(BeNil())
}

var _ = Describe("repair", func() {
	It("orders a reboot of this boot, once", func() {
		ns, id := newNamespace(), strings.Repeat("ab", 32)
		m := &v1alpha1.Machine{Namespace: ns, Name: id}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		m.Status.Serial = "S1"
		Expect(k8sClient.Status().Update(ctx, m)).To(Succeed())
		clock := time.Now()
		node := func(name string, ready corev1.ConditionStatus, annotations map[string]string) *corev1.Node {
			n := &corev1.Node{Name: name, Annotations: annotations}
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			DeferCleanup(func() { Expect(k8sClient.Delete(ctx, n)).To(Succeed()) })
			n.Status.Conditions = []corev1.NodeCondition{{
				Type: corev1.NodeReady, Status: ready, LastTransitionTime: metav1.NewTime(clock.Add(-time.Hour)),
			}}
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
			return n
		}
		node("up", corev1.ConditionTrue, nil)
		down := node("down", corev1.ConditionUnknown,
			map[string]string{v1alpha1.AnnotationMachine: id, v1alpha1.AnnotationBoot: thisBoot})

		agents := &handed{}
		r := &RepairReconciler{
			Client: k8sClient, Reader: k8sClient, Options: RepairOptions{Mode: RepairAutomatic},
			now: func() time.Time { return clock }, Orders: agents,
		}
		look := func() string {
			_, err := r.Reconcile(ctx, ctrl.Request{})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(down), down)).To(Succeed())
			Expect(m.Status.NodeName).To(Equal("down"))
			Expect(m.Status.Serial).To(Equal("S1"), "the boot server's part is kept")
			return m.Status.Conditions[0].Reason
		}
		Expect(look()).To(Equal(reasonPatience))
		Expect(down.Annotations).NotTo(HaveKey(v1alpha1.AnnotationReboot))
		Expect(agents.orders()).To(BeEmpty())

		clock = clock.Add(DefaultRepairPatience)
		Expect(look()).To(Equal(reasonRebooting))
		Expect(down.Annotations).To(HaveKeyWithValue(v1alpha1.AnnotationReboot, thisBoot))
		before := strconv.FormatInt(clock.Add(DefaultRepairWait).Unix(), 10)
		Expect(down.Annotations).To(HaveKeyWithValue(v1alpha1.AnnotationRebootBefore, before))

		Expect(down.Annotations).NotTo(HaveKey(v1alpha1.AnnotationRebootTo))
		// Written first, then handed to the agent, which a node whose
		// kubelet is broken can still be reached through.
		Expect(agents.orders()).To(Equal([]string{`down reboot {"boot":"boot-1"}`}))

		version := down.ResourceVersion
		clock = clock.Add(time.Minute)
		Expect(look()).To(Equal(reasonRebooting))
		Expect(down.ResourceVersion).To(Equal(version), "no second order")
		Expect(agents.orders()).To(HaveLen(1), "no second order to the agent")

		// It rebooted, and that didn't help.
		down.Annotations[v1alpha1.AnnotationBoot] = nextBoot
		Expect(k8sClient.Update(ctx, down)).To(Succeed())
		clock = clock.Add(DefaultRepairWait)
		Expect(look()).To(Equal(reasonReinstalling))
		Expect(m.Status.Repair.Step).To(Equal(v1alpha1.RepairReinstall))
		Expect(down.Annotations).To(HaveKeyWithValue(v1alpha1.AnnotationReboot, nextBoot))
		Expect(down.Annotations).To(HaveKeyWithValue(v1alpha1.AnnotationRebootTo, v1alpha1.RebootToInstaller))
		Expect(agents.orders()).To(HaveExactElements(HaveSuffix(`{"boot":"boot-1"}`),
			Equal(`down reboot {"boot":"boot-2","to":"installer"}`)))

		version = down.ResourceVersion
		clock = clock.Add(DefaultRepairWait)
		Expect(look()).To(Equal(reasonSetAside))
		Expect(down.ResourceVersion).To(Equal(version), "no third order")
	})

	It("removes a retired control-plane node once another removed its etcd member", func() {
		ns := newNamespace()
		clock := time.Now()
		node := func(name, machine string, ready corev1.ConditionStatus) *corev1.Node {
			n := &corev1.Node{Name: name, Labels: map[string]string{controlPlaneLabel: ""},
				Annotations: map[string]string{v1alpha1.AnnotationMachine: machine, v1alpha1.AnnotationBoot: thisBoot}}
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
			n.Status.Conditions = []corev1.NodeCondition{{
				Type: corev1.NodeReady, Status: ready, LastTransitionTime: metav1.NewTime(clock.Add(-time.Hour)),
			}}
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
			return n
		}
		ids := []string{strings.Repeat("c1", 32), strings.Repeat("c2", 32), strings.Repeat("c3", 32)}
		for _, id := range ids {
			Expect(k8sClient.Create(ctx, &v1alpha1.Machine{Namespace: ns, Name: id})).To(Succeed())
		}
		remover := node("cp-a", ids[0], corev1.ConditionTrue)
		node("cp-b", ids[1], corev1.ConditionTrue)
		lost := node("cp-c", ids[2], corev1.ConditionUnknown)
		m := &v1alpha1.Machine{}
		Expect(k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: ids[2]}, m)).To(Succeed())
		m.Spec.Retired = true
		Expect(k8sClient.Update(ctx, m)).To(Succeed())

		agents := &handed{}
		r := &RepairReconciler{
			Client: k8sClient, Reader: k8sClient, Options: RepairOptions{Mode: RepairObserve},
			now: func() time.Time { return clock }, Orders: agents,
		}
		look := func() string {
			_, err := r.Reconcile(ctx, ctrl.Request{})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(remover), remover)).To(Succeed())
			return meta.FindStatusCondition(m.Status.Conditions, v1alpha1.ConditionHealthy).Reason
		}
		Expect(look()).To(Equal(reasonRetiring))
		Expect(remover.Annotations).To(HaveKeyWithValue(v1alpha1.AnnotationRemoveMember, "cp-c"))
		before := strconv.FormatInt(clock.Add(DefaultRepairWait).Unix(), 10)
		Expect(remover.Annotations).To(HaveKeyWithValue(v1alpha1.AnnotationRemoveMemberBefore, before))
		Expect(agents.orders()).To(Equal([]string{`cp-a remove-etcd-member {"name":"cp-c"}`}))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(lost), lost)).To(Succeed(), "its member is still there")

		// What the agent says once it has removed it.
		remover.Annotations[v1alpha1.AnnotationRemovedMember] = "cp-c"
		Expect(k8sClient.Update(ctx, remover)).To(Succeed())
		Expect(look()).To(Equal(reasonRetired))
		Expect(m.Status.NodeName).To(BeEmpty())
		Expect(apierrors.IsNotFound(k8sClient.Get(ctx, client.ObjectKeyFromObject(lost), lost))).To(BeTrue())

		Expect(look()).To(Equal(reasonRetired))
		for _, a := range []string{v1alpha1.AnnotationRemoveMember, v1alpha1.AnnotationRemoveMemberBefore,
			v1alpha1.AnnotationRemovedMember} {
			Expect(remover.Annotations).NotTo(HaveKey(a), "the order outlived the node")
		}
	})
})
