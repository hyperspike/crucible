package controller

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	"hyperspike.io/crucible/api/v1alpha1"
)

// Two releases, as `make node-image` would describe them.
var (
	oldRelease = v1alpha1.NodeRelease{
		Version: "old", Kubernetes: "1.35.2", Blocks: 100, Root: strings.Repeat("a", 64), Kernel: strings.Repeat("1", 64),
	}
	newRelease = v1alpha1.NodeRelease{
		Version: "new", Kubernetes: "1.35.3", Blocks: 101, Root: strings.Repeat("b", 64), Kernel: strings.Repeat("2", 64),
	}
)

// machineID is a made-up machine's ID, as Machines are named.
func machineID(name string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte("upgrade-"+name)))
}

func reportOf(rel v1alpha1.NodeRelease, slots int) string {
	raw, _ := json.Marshal(v1alpha1.ReleaseReport{
		Kernel: rel.Kernel, Root: rel.Root, Slot: "a", Committed: true, Slots: slots, EFI: true,
	})
	return string(raw)
}

func upgradeNode(name string, controlPlane, ready bool, kubeletVersion, report string) nodeState {
	n := &corev1.Node{}
	n.Name, n.Labels, n.Annotations = name, map[string]string{}, map[string]string{}
	if controlPlane {
		n.Labels[controlPlaneLabel] = ""
	}
	status := corev1.ConditionFalse
	if ready {
		status = corev1.ConditionTrue
	}
	n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: status}}
	n.Status.NodeInfo.KubeletVersion = kubeletVersion
	if report != "" {
		n.Annotations[v1alpha1.AnnotationRelease] = report
	}
	return states([]corev1.Node{*n}, &newRelease)[0]
}

func TestSkew(t *testing.T) {
	nodes := []nodeState{upgradeNode(cp1Name, true, true, "v1.35.2", ""), upgradeNode("w1", false, true, "v1.34.9", "")}
	if c := skew("1.35", "1.35.3", nodes); c != nil {
		t.Errorf("a patch, and one minor ahead of a worker: %s", c.Message)
	}
	if c := skew("1.35", "1.36.0", nodes); c == nil || c.Reason != reasonWrongVersion {
		t.Errorf("a release of another minor than spec.version: %v", c)
	}
	if c := skew("1.36", "1.36.0", nodes); c == nil || c.Reason != reasonSkipsMinor || !strings.Contains(c.Message, "w1") {
		t.Errorf("two minors ahead of w1: %v", c)
	}
}

const cp1Name = "cp1"

func TestChooseNext(t *testing.T) {
	old := reportOf(oldRelease, 2)
	cp1, cp2 := upgradeNode(cp1Name, true, true, "v1.35.2", old), upgradeNode("cp2", true, true, "v1.35.2", old)
	w1, w2, w3 := upgradeNode("w1", false, true, "v1.35.2", old), upgradeNode("w2", false, true, "v1.35.2", old),
		upgradeNode("w3", false, true, "v1.35.2", old)
	names := func(next []nodeState) string {
		out := make([]string, 0, len(next))
		for _, s := range next {
			out = append(out, s.node.Name)
		}
		return strings.Join(out, ",")
	}
	all := []nodeState{cp1, cp2, w1, w2, w3}
	if next, why := choose(all, nil, map[string]bool{}, 2); names(next) != cp1Name || why != "" {
		t.Errorf("first: %s %q, want cp1 alone", names(next), why)
	}
	busy := map[string]bool{cp1Name: true}
	open := []v1alpha1.NodeUpgradeOrder{{Node: cp1Name}}
	if next, _ := choose(all, open, busy, 2); len(next) != 0 {
		t.Errorf("with cp1 under way: %s, want none", names(next))
	}
	if next, _ := choose([]nodeState{w1, w2, w3}, nil, map[string]bool{}, 2); names(next) != "w1,w2" {
		t.Errorf("workers: %s, want w1,w2", names(next))
	}
	open, busy = []v1alpha1.NodeUpgradeOrder{{Node: "w1"}}, map[string]bool{"w1": true}
	if next, _ := choose([]nodeState{w1, w2, w3}, open, busy, 2); names(next) != "w2" {
		t.Errorf("one worker under way: %s, want w2", names(next))
	}
	// A control-plane node that's down already goes first: taking it can't
	// take etcd's quorum, and it's how a bad release is undone.
	down := upgradeNode("cp2", true, false, "v1.35.2", old)
	if next, why := choose([]nodeState{cp1, down}, nil, map[string]bool{}, 1); names(next) != down.node.Name || why != "" {
		t.Errorf("with cp2 down: %s %q, want cp2", names(next), why)
	}
	if next, why := choose([]nodeState{cp1, down, w1}, []v1alpha1.NodeUpgradeOrder{{Node: "w1"}},
		map[string]bool{"w1": true}, 2); len(next) != 0 {
		t.Errorf("with cp2 down and w1 under way: %s %q, want none", names(next), why)
	}
	mute := upgradeNode(down.node.Name, true, false, "v1.35.2", "")
	if next, why := choose([]nodeState{cp1, mute}, nil, map[string]bool{}, 1); len(next) != 0 ||
		!strings.Contains(why, "cp2") {
		t.Errorf("with cp2 down and silent: %s %q", names(next), why)
	}
	silent := upgradeNode(cp1Name, true, true, "v1.35.2", "")
	if _, why := choose([]nodeState{silent}, nil, map[string]bool{}, 1); !strings.Contains(why, "doesn't say") {
		t.Errorf("a node with no report: %q", why)
	}
}

func TestKubeadmAndMethod(t *testing.T) {
	cp1, cp2 := upgradeNode(cp1Name, true, true, "v1.35.2", ""), upgradeNode("cp2", true, true, "v1.35.2", "")
	w1 := upgradeNode("w1", false, true, "v1.35.2", "")
	nodes := []nodeState{cp1, cp2, w1}
	if a := kubeadmAction(cp1, "1.35.3", nodes); a != kubeadmApply {
		t.Errorf("the first control-plane node: %q", a)
	}
	cp1.node.Status.NodeInfo.KubeletVersion = "v1.35.3"
	if a := kubeadmAction(cp2, "1.35.3", nodes); a != kubeadmNode {
		t.Errorf("the next: %q", a)
	}
	if a := kubeadmAction(w1, "1.35.3", nodes); a != kubeadmNode {
		t.Errorf("a worker: %q", a)
	}
	if a := kubeadmAction(cp1, "1.35.3", nodes); a != "" {
		t.Errorf("no new version: %q", a)
	}

	up := &v1alpha1.NodeUpgrade{Method: v1alpha1.UpgradeReboot}
	if m := method(up, upgradeNode("a", false, true, "", reportOf(oldRelease, 2))); m != v1alpha1.UpgradeReboot {
		t.Errorf("two slots: %s", m)
	}
	if m := method(nil, upgradeNode("b", false, true, "", reportOf(oldRelease, 1))); m != v1alpha1.UpgradeReinstall {
		t.Errorf("one slot: %s", m)
	}
	noEFI := upgradeNode("c", false, true, "", reportOf(oldRelease, 2))
	noEFI.report.EFI = false
	if m := method(nil, noEFI); m != v1alpha1.UpgradeReinstall {
		t.Errorf("no firmware variables: %s", m)
	}
}

func TestFollow(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	later := metav1.NewTime(now.Add(time.Minute))
	past := metav1.NewTime(now.Add(-time.Minute))
	on := upgradeNode("n", false, true, "v1.35.3", reportOf(newRelease, 2))
	off := upgradeNode("n", false, true, "v1.35.2", reportOf(oldRelease, 2))
	for _, tc := range []struct {
		name string
		o    v1alpha1.NodeUpgradeOrder
		s    nodeState
		want string
	}{
		{"draining", v1alpha1.NodeUpgradeOrder{Before: later}, off, outcomeDraining},
		{"not drained in time", v1alpha1.NodeUpgradeOrder{Before: past}, off, "couldn't be drained"},
		{"under way", v1alpha1.NodeUpgradeOrder{ID: "u1", Before: later}, off, ""},
		{"done", v1alpha1.NodeUpgradeOrder{ID: "u1", Before: later}, on, outcomeDone},
		{"done late is done", v1alpha1.NodeUpgradeOrder{ID: "u1", Before: past}, on, outcomeDone},
		{"back on the old one", v1alpha1.NodeUpgradeOrder{ID: "u1", Before: past}, off, "didn't come back on the release"},
	} {
		if got := follow(tc.o, tc.s, &newRelease, now); !strings.Contains(got, tc.want) || (tc.want == "") != (got == "") {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	refused := upgradeNode("n", false, true, "v1.35.2", reportOf(oldRelease, 2))
	refused.node.Annotations[v1alpha1.AnnotationUpgraded] = `{"id":"u1","error":"etcd has a learner"}`
	if got := follow(v1alpha1.NodeUpgradeOrder{ID: "u1", Before: later}, refused, &newRelease, now); !strings.Contains(got, "learner") {
		t.Errorf("refused: %q", got)
	}
	// Reinstalled, its kubelet is new at once, but kubeadm hasn't run yet.
	reinstall := v1alpha1.NodeUpgradeOrder{ID: "u1", Method: v1alpha1.UpgradeReinstall, Before: later}
	back := upgradeNode("n", true, true, "v1.35.3", reportOf(newRelease, 1))
	back.node.Annotations[v1alpha1.AnnotationUpgrade] = `{"id":"u1","method":"Reinstall","kubeadm":"node"}`
	if got := follow(reinstall, back, &newRelease, now); got != "" {
		t.Errorf("reinstalled, before kubeadm: %q", got)
	}
	reinstall.Before = past
	if got := follow(reinstall, back, &newRelease, now); !strings.Contains(got, "kubeadm") {
		t.Errorf("reinstalled, and kubeadm late: %q", got)
	}
	back.node.Annotations[v1alpha1.AnnotationUpgraded] = `{"id":"u1"}`
	if got := follow(reinstall, back, &newRelease, now); got != outcomeDone {
		t.Errorf("reinstalled, and kubeadm done: %q", got)
	}
	back.node.Annotations[v1alpha1.AnnotationUpgrade] = `{"id":"u1","method":"Reinstall","kubeadm":""}`
	delete(back.node.Annotations, v1alpha1.AnnotationUpgraded)
	if got := follow(reinstall, back, &newRelease, now); got != outcomeDone {
		t.Errorf("reinstalled with the same version: %q", got)
	}
	notReady := upgradeNode("n", false, false, "v1.35.3", reportOf(newRelease, 2))
	if got := follow(v1alpha1.NodeUpgradeOrder{ID: "u1", Before: past}, notReady, &newRelease, now); !strings.Contains(got, "isn't Ready") {
		t.Errorf("not Ready: %q", got)
	}
}

func TestPullFirst(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	started := metav1.NewTime(now.Add(-time.Hour))
	rel := newRelease
	c := &v1alpha1.Cluster{}
	c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{Release: &rel}
	c.Status.Release = &v1alpha1.ReleaseStatus{Started: &started}
	r := &UpgradeReconciler{}
	old := reportOf(oldRelease, 2)
	for _, s := range []nodeState{
		upgradeNode("w1", false, true, "v1.35.2", old),
		upgradeNode(cp1Name, true, true, "v1.35.3", old),
	} {
		if why, err := r.pullFirst(ctx, c, s, now); why != "" || err != nil {
			t.Errorf("%s (kubelet %s, %d slots, ready %t) was asked to pull: %q %v",
				s.node.Name, kubelet(s.node), s.report.Slots, s.ready(), why, err)
		}
	}
	late := upgradeNode(cp1Name, true, true, "v1.35.2", old)
	id := "pull-" + rel.Kubernetes + "-" + started.UTC().Format(orderIDFormat)
	late.node.Annotations[v1alpha1.AnnotationPullImages] = fmt.Sprintf(
		`{"id":%q,"before":%d,"kubernetes":%q}`, id, now.Unix(), rel.Kubernetes)
	if why, err := r.pullFirst(ctx, c, late, now); why != "" || err != nil {
		t.Errorf("an order that ran out holds it up: %q %v", why, err)
	}
	late.node.Annotations[v1alpha1.AnnotationPullImages] = fmt.Sprintf(
		`{"id":%q,"before":%d,"kubernetes":%q}`, id, now.Add(time.Minute).Unix(), rel.Kubernetes)
	if why, _ := r.pullFirst(ctx, c, late, now); !strings.Contains(why, "pull the images") {
		t.Errorf("an order under way: %q", why)
	}
	late.node.Annotations[v1alpha1.AnnotationPulledImages] = `{"id":"pull-1.35.3-older"}`
	if why, _ := r.pullFirst(ctx, c, late, now); why == "" {
		t.Error("another rollout's answer counts")
	}
}

func TestEvictable(t *testing.T) {
	pod := func(edit func(*corev1.Pod)) *corev1.Pod {
		p := &corev1.Pod{}
		p.Annotations = map[string]string{}
		edit(p)
		return p
	}
	if !evictable(pod(func(*corev1.Pod) {})) {
		t.Error("a plain pod")
	}
	if evictable(pod(func(p *corev1.Pod) { p.Annotations[mirrorPod] = "x" })) {
		t.Error("a static pod's mirror")
	}
	if evictable(pod(func(p *corev1.Pod) { p.OwnerReferences = []metav1.OwnerReference{{Kind: "DaemonSet"}} })) {
		t.Error("a DaemonSet's pod")
	}
	if evictable(pod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded })) {
		t.Error("a finished pod")
	}
}

func TestRepairLeavesAnUpgradingNodeAlone(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	n := corev1.Node{}
	n.Name, n.Annotations = "w1", map[string]string{
		v1alpha1.AnnotationMachine: "m1", annotationUpgradingUntil: fmt.Sprint(now.Add(time.Minute).Unix()),
	}
	n.Status.Conditions = []corev1.NodeCondition{{
		Type: corev1.NodeReady, Status: corev1.ConditionFalse, LastTransitionTime: metav1.NewTime(now.Add(-time.Hour)),
	}}
	machines := make([]v1alpha1.Machine, 1)
	machines[0].Name = "m1"
	o := RepairOptions{Mode: RepairAutomatic}
	since := now.Add(-time.Hour)
	if v := o.decide(now, since, []corev1.Node{n}, machines)[0]; v.reason != reasonUpgrading || v.reboot != nil {
		t.Errorf("before its deadline: %s", v.reason)
	}
	if v := o.decide(now.Add(2*time.Minute), since, []corev1.Node{n}, machines)[0]; v.reason == reasonUpgrading {
		t.Error("after its deadline it's repaired as any other")
	}
}

// kept is the pod a PodDisruptionBudget keeps on its node.
const kept = "kept"

var _ = Describe("upgrades", func() {
	It("rolls a release out one control-plane node at a time, then the workers, and stops at a failure", func() {
		ctx := ctx
		ns := newNamespace()
		clock := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
		nodes := map[string]*corev1.Node{}
		node := func(name string, controlPlane bool, slots int) {
			n := &corev1.Node{
				Name: "upgrade-" + name, Labels: map[string]string{},
				Annotations: map[string]string{
					v1alpha1.AnnotationRelease: reportOf(oldRelease, slots),
					v1alpha1.AnnotationMachine: machineID(name), v1alpha1.AnnotationBoot: "boot-" + name,
				},
			}
			if controlPlane {
				n.Labels[controlPlaneLabel] = ""
			}
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
			n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
			n.Status.NodeInfo.KubeletVersion = "v" + oldRelease.Kubernetes
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
			nodes[name] = n
		}
		node(cp1Name, true, 2)
		node("cp2", true, 2)
		node("w1", false, 2)
		node("w2", false, 1) // installed before slot B
		m := &v1alpha1.Machine{Namespace: ns, Name: machineID("w2")}
		Expect(k8sClient.Create(ctx, m)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, m))).To(Succeed()) })
		w1Machine := &v1alpha1.Machine{Namespace: ns, Name: machineID("w1")}
		Expect(k8sClient.Create(ctx, w1Machine)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, w1Machine))).To(Succeed()) })

		// A pod on cp1 that a PodDisruptionBudget keeps there.
		pod := &corev1.Pod{
			Namespace: ns, Name: kept, Labels: map[string]string{"app": kept},
			Spec: corev1.PodSpec{NodeName: "upgrade-cp1", Containers: []corev1.Container{{Name: "c", Image: "x"}}},
		}
		Expect(k8sClient.Create(ctx, pod)).To(Succeed())
		one := intstr.FromInt32(1)
		pdb := &policyv1.PodDisruptionBudget{
			Namespace: ns, Name: kept,
			Spec: policyv1.PodDisruptionBudgetSpec{MinAvailable: &one,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": kept}}},
		}
		Expect(k8sClient.Create(ctx, pdb)).To(Succeed())

		rel := newRelease
		c := &v1alpha1.Cluster{Namespace: ns, Name: "hub"}
		c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), "1.35"
		c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{
			Release: &rel,
			Upgrade: &v1alpha1.NodeUpgrade{MaxUnavailable: 2},
			Backup: &v1alpha1.EtcdBackup{Targets: []v1alpha1.BackupTarget{
				{SiteServers: &v1alpha1.SiteServersBackupTarget{}},
			}},
		}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())

		agents := &handed{}
		r := &UpgradeReconciler{Client: k8sClient, Reader: k8sClient, Now: func() time.Time { return clock }, Orders: agents}
		look := func() {
			_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(c)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
			for _, n := range nodes {
				Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(n), n)).To(Succeed())
			}
		}
		condition := func() *metav1.Condition {
			return meta.FindStatusCondition(c.Status.Conditions, v1alpha1.ConditionUpgraded)
		}
		ordered := func() []string {
			var out []string
			for _, name := range []string{cp1Name, "cp2", "w1", "w2"} {
				a := nodes[name].Annotations
				if _, ok := a[v1alpha1.AnnotationUpgrade]; ok || a[v1alpha1.AnnotationRebootTo] == v1alpha1.RebootToInstaller {
					out = append(out, name)
				}
			}
			return out
		}
		order := func(name string) v1alpha1.UpgradeOrder {
			var o v1alpha1.UpgradeOrder
			Expect(json.Unmarshal([]byte(nodes[name].Annotations[v1alpha1.AnnotationUpgrade]), &o)).To(Succeed())
			return o
		}
		// As a control-plane node's agent answers an order to pull images.
		pulled := func(name, failure string) {
			n := nodes[name]
			var o v1alpha1.ImagePullOrder
			Expect(json.Unmarshal([]byte(n.Annotations[v1alpha1.AnnotationPullImages]), &o)).To(Succeed())
			Expect(o.Kubernetes).To(Equal(c.Spec.SelfManaged.Release.Kubernetes))
			raw, _ := json.Marshal(v1alpha1.ImagePullReport{ID: o.ID, Error: failure})
			n.Annotations[v1alpha1.AnnotationPulledImages] = string(raw)
			Expect(k8sClient.Update(ctx, n)).To(Succeed())
		}
		// As the agent does once it's back: the report, and the new kubelet.
		upgraded := func(name string, to v1alpha1.NodeRelease) {
			n := nodes[name]
			n.Annotations[v1alpha1.AnnotationRelease] = reportOf(to, 2)
			Expect(k8sClient.Update(ctx, n)).To(Succeed())
			n.Status.NodeInfo.KubeletVersion = "v" + to.Kubernetes
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
		}

		// No snapshot since the rollout started.
		look()
		Expect(condition().Reason).To(Equal(reasonUpgradeWaiting))
		Expect(condition().Message).To(ContainSubstring("snapshot"))
		Expect(ordered()).To(BeEmpty())
		c.Status.Backup = &v1alpha1.EtcdBackupStatus{Latest: &v1alpha1.EtcdSnapshot{
			ID: "s1", Node: "upgrade-cp2", Time: metav1.NewTime(clock.Add(time.Minute)),
		}}
		Expect(k8sClient.Status().Update(ctx, c)).To(Succeed())
		clock = clock.Add(2 * time.Minute)

		// cp1 takes a new Kubernetes version, so it pulls the images first,
		// and isn't cordoned until it says it has.
		look()
		Expect(nodes[cp1Name].Annotations).To(HaveKey(v1alpha1.AnnotationPullImages))
		Expect(condition().Message).To(ContainSubstring("pull the images"))
		Expect(agents.orders()).To(Equal([]string{
			"upgrade-cp1 pull-images " + nodes[cp1Name].Annotations[v1alpha1.AnnotationPullImages],
		}))
		look()
		Expect(nodes[cp1Name].Spec.Unschedulable).To(BeFalse(), "it hasn't answered")
		Expect(ordered()).To(BeEmpty())
		pulled(cp1Name, "")

		// cp1 is cordoned, and its pod's budget holds the drain up.
		look()
		Expect(nodes[cp1Name].Spec.Unschedulable).To(BeTrue())
		Expect(nodes["cp2"].Spec.Unschedulable).To(BeFalse())
		look()
		Expect(ordered()).To(BeEmpty(), "the PodDisruptionBudget holds it")
		Expect(condition().Reason).To(Equal(reasonRollingOut))

		// Without it the pod is evicted; kubelet would then finish it.
		Expect(k8sClient.Delete(ctx, pdb)).To(Succeed())
		look()
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(pod), pod)).To(Succeed())
		Expect(pod.DeletionTimestamp).NotTo(BeNil(), "it was evicted")
		Expect(ordered()).To(BeEmpty(), "not until it's gone")
		Expect(k8sClient.Delete(ctx, pod, client.GracePeriodSeconds(0))).To(Succeed())
		look()
		Expect(ordered()).To(Equal([]string{cp1Name}))
		Expect(agents.orders()).To(HaveLen(2), "the order to pull images is handed over once")
		Expect(agents.orders()[1]).To(Equal("upgrade-cp1 upgrade " + nodes[cp1Name].Annotations[v1alpha1.AnnotationUpgrade]))
		o := order(cp1Name)
		Expect(o.Method).To(Equal(v1alpha1.UpgradeKexec))
		Expect(o.Kubeadm).To(Equal(kubeadmApply), "the first control-plane node takes the new version")
		Expect(o.Release).To(Equal(v1alpha1.UpgradeRelease{Blocks: rel.Blocks, Root: rel.Root, Kernel: rel.Kernel}))
		Expect(o.Before).To(Equal(clock.Add(30 * time.Minute).Unix()))
		Expect(nodes[cp1Name].Annotations).To(HaveKey(annotationUpgradingUntil))

		// It's back on the release: it's uncordoned, and cp2 is next.
		clock = clock.Add(time.Minute)
		upgraded(cp1Name, rel)
		look()
		Expect(nodes[cp1Name].Spec.Unschedulable).To(BeFalse())
		Expect(nodes[cp1Name].Annotations).NotTo(HaveKey(v1alpha1.AnnotationUpgrade))
		Expect(nodes[cp1Name].Annotations).NotTo(HaveKey(annotationUpgradingUntil))
		Expect(nodes[cp1Name].Annotations).NotTo(HaveKey(v1alpha1.AnnotationPullImages))
		Expect(nodes[cp1Name].Annotations).NotTo(HaveKey(v1alpha1.AnnotationPulledImages))
		Expect(c.Status.Release.Nodes).To(HaveKeyWithValue("upgrade-cp1", rel.Kernel))
		Expect(nodes["cp2"].Spec.Unschedulable).To(BeFalse(), "it pulls the images first")
		// It can't: kubeadm pulls them after the drain, so it goes on.
		pulled("cp2", "registry.k8s.io: no route to host")
		look()
		Expect(nodes["cp2"].Spec.Unschedulable).To(BeTrue())
		look() // drained at once: nothing runs on it
		Expect(ordered()).To(Equal([]string{"cp2"}))
		Expect(order("cp2").Kubeadm).To(Equal(kubeadmNode))

		// Then both workers at once: w2 has one slot, so it's reinstalled.
		// Neither pulls images first: they run no control plane.
		upgraded("cp2", rel)
		look()
		look()
		Expect(ordered()).To(ConsistOf("w1", "w2"))
		Expect(nodes["w1"].Annotations).NotTo(HaveKey(v1alpha1.AnnotationPullImages))
		Expect(order("w1").Kubeadm).To(Equal(kubeadmNode))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(w1Machine), w1Machine)).To(Succeed())
		Expect(w1Machine.Spec.Release).To(Equal(rel.Kernel), "an A/B node's Machine names the release too")
		Expect(w1Machine.Spec.Reinstall).To(BeEmpty())
		Expect(nodes["w2"].Annotations[v1alpha1.AnnotationReboot]).To(Equal("boot-w2"))
		Expect(agents.orders()).To(ContainElements(
			"upgrade-w2 upgrade "+nodes["w2"].Annotations[v1alpha1.AnnotationUpgrade],
			`upgrade-w2 reboot {"boot":"boot-w2","to":"installer"}`))
		// Its order is for the agent once it's back: the installer runs no
		// kubeadm.
		Expect(order("w2").Method).To(Equal(v1alpha1.UpgradeReinstall))
		Expect(order("w2").Kubeadm).To(Equal(kubeadmNode))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(m), m)).To(Succeed())
		Expect(m.Spec.Release).To(Equal(rel.Kernel))
		Expect(m.Spec.Reinstall).To(HavePrefix("upgrade-"))

		// w1 refuses it: the rollout stops, and w1 stays cordoned.
		answer := nodes["w1"]
		answer.Annotations[v1alpha1.AnnotationUpgraded] = fmt.Sprintf(`{"id":%q,"error":"no room"}`, order("w1").ID)
		Expect(k8sClient.Update(ctx, answer)).To(Succeed())
		look()
		Expect(condition().Reason).To(Equal(reasonNodeFailed))
		Expect(condition().Message).To(ContainSubstring("no room"))
		Expect(nodes["w1"].Spec.Unschedulable).To(BeTrue())
		Expect(nodes["w1"].Annotations).NotTo(HaveKey(v1alpha1.AnnotationUpgrade))
		// w2 is back, but nothing more is done while it's stopped.
		upgraded("w2", rel)
		clock = clock.Add(time.Minute)
		look()
		Expect(condition().Reason).To(Equal(reasonNodeFailed))
		Expect(ordered()).To(Equal([]string{"w2"}), "only w2's old order is there")

		// Going back is setting the release before: a rollout of its own.
		back := oldRelease
		c.Spec.SelfManaged.Release = &back
		Expect(k8sClient.Update(ctx, c)).To(Succeed())
		look()
		Expect(condition().Reason).To(Equal(reasonUpgradeWaiting), "for a snapshot newer than this rollout")
		Expect(nodes["w1"].Spec.Unschedulable).To(BeFalse(), "w1 runs the release, and isn't being upgraded")
		Expect(nodes["w1"].Annotations).NotTo(HaveKey(annotationCordoned))
		c.Status.Backup.Latest.Time = metav1.NewTime(clock.Add(time.Minute))
		Expect(k8sClient.Status().Update(ctx, c)).To(Succeed())
		clock = clock.Add(2 * time.Minute)
		look()
		Expect(condition().Message).To(ContainSubstring("pull the images of Kubernetes " + oldRelease.Kubernetes))
		pulled(cp1Name, "")
		look()
		look()
		Expect(condition().Reason).To(Equal(reasonRollingOut))
		Expect(c.Status.Release.Kernel).To(Equal(oldRelease.Kernel))
		Expect(c.Status.Release.LastFailure).To(BeEmpty())
		Expect(nodes[cp1Name].Annotations).To(HaveKey(v1alpha1.AnnotationUpgrade))
		Expect(order(cp1Name).Release.Kernel).To(Equal(oldRelease.Kernel))
	})

	It("refuses a release that skips a minor version", func() {
		ns := newNamespace()
		n := &corev1.Node{Name: "skip-cp1", Labels: map[string]string{controlPlaneLabel: ""},
			Annotations: map[string]string{v1alpha1.AnnotationRelease: reportOf(oldRelease, 2)}}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
		n.Status.Conditions = []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}
		n.Status.NodeInfo.KubeletVersion = "v1.35.2"
		Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())

		rel := newRelease
		rel.Kubernetes = "1.37.0"
		c := &v1alpha1.Cluster{Namespace: ns, Name: "skip"}
		c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), "1.37"
		c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{Release: &rel}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
		r := &UpgradeReconciler{Client: k8sClient, Reader: k8sClient}
		_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(c)})
		Expect(err).NotTo(HaveOccurred())
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
		Expect(meta.FindStatusCondition(c.Status.Conditions, v1alpha1.ConditionUpgraded).Reason).To(Equal(reasonSkipsMinor))
		Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(n), n)).To(Succeed())
		Expect(n.Spec.Unschedulable).To(BeFalse())
		Expect(n.Annotations).NotTo(HaveKey(v1alpha1.AnnotationUpgrade))
	})
})

// A reconcile that doesn't see the last one's status yet orders the node
// again. It has to be the same order, or the Cluster's status would name one
// and the node the other, and the node's answer would never count.
func TestOrderingTwiceIsOneOrder(t *testing.T) {
	g := NewWithT(t)
	s := upgradeNode("w1", false, true, "v"+oldRelease.Kubernetes, reportOf(oldRelease, 2))
	cl := clientfake.NewClientBuilder().WithScheme(scheme.Scheme).WithObjects(s.node).Build()
	r := &UpgradeReconciler{Client: cl, Reader: cl}
	rel := newRelease
	c := &v1alpha1.Cluster{}
	c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{Release: &rel, Upgrade: &v1alpha1.NodeUpgrade{}}
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	before := now.Add(30 * time.Minute)

	first, err := r.order(t.Context(), c, s, []nodeState{s}, before, now)
	g.Expect(err).NotTo(HaveOccurred())
	again, err := r.order(t.Context(), c, s, []nodeState{s}, before, now.Add(time.Second))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(again).To(Equal(first))
	var o v1alpha1.UpgradeOrder
	g.Expect(json.Unmarshal([]byte(s.node.Annotations[v1alpha1.AnnotationUpgrade]), &o)).To(Succeed())
	g.Expect(o.ID).To(Equal(first))

	// Another attempt, with a deadline of its own, is another order.
	other, err := r.order(t.Context(), c, s, []nodeState{s}, before.Add(time.Hour), now.Add(time.Minute))
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(other).NotTo(Equal(first))
}
