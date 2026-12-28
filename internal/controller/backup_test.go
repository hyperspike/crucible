package controller

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

func TestBackedUp(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) *v1alpha1.EtcdSnapshot {
		return &v1alpha1.EtcdSnapshot{Time: metav1.NewTime(now.Add(-ago))}
	}
	for _, tc := range []struct {
		name   string
		st     v1alpha1.EtcdBackupStatus
		every  time.Duration
		reason string
	}{
		{"none yet", v1alpha1.EtcdBackupStatus{}, time.Hour, reasonNoSnapshot},
		{"recent", v1alpha1.EtcdBackupStatus{Latest: at(90 * time.Minute)}, time.Hour, reasonBackedUp},
		{"one failed since", v1alpha1.EtcdBackupStatus{Latest: at(time.Hour), LastFailure: "x"}, time.Hour, reasonBackedUp},
		{"too old", v1alpha1.EtcdBackupStatus{Latest: at(121 * time.Minute)}, time.Hour, reasonTooOld},
		{"paused", v1alpha1.EtcdBackupStatus{Latest: at(time.Minute)}, 0, reasonBackupPaused},
	} {
		c := backedUp(&tc.st, tc.every, now)
		if c.Reason != tc.reason || (c.Status == metav1.ConditionTrue) != (tc.reason == reasonBackedUp) {
			t.Errorf("%s: %s %s, want %s", tc.name, c.Status, c.Reason, tc.reason)
		}
	}
}

func TestBackupDue(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	r := &BackupReconciler{}
	st := &v1alpha1.EtcdBackupStatus{}
	if !r.due(st, time.Hour).IsZero() {
		t.Error("the first is due at once")
	}
	st.Latest = &v1alpha1.EtcdSnapshot{Time: metav1.NewTime(now)}
	if got := r.due(st, time.Hour); !got.Equal(now.Add(time.Hour)) {
		t.Errorf("due %v", got)
	}
	st.LastOrdered, st.LastFailure = &metav1.Time{Time: now.Add(58 * time.Minute)}, "no node is Ready"
	if got := r.due(st, time.Hour); !got.Equal(now.Add(63 * time.Minute)) {
		t.Errorf("a failure is retried at %v", got)
	}
}

// backupTestVersion is any version a Cluster takes.
const backupTestVersion = "1.35"

var _ = Describe("etcd backup", func() {
	It("accepts a Cluster without a cloud only if it's self-managed", func() {
		ns := newNamespace()
		c := &v1alpha1.Cluster{Namespace: ns, Name: "bare"}
		c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		Expect(k8sClient.Create(ctx, c)).NotTo(Succeed())
		c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
		n := &v1alpha1.Network{Namespace: ns, Name: "net"}
		n.Spec.CIDR = "10.0.0.0/16"
		Expect(k8sClient.Create(ctx, n)).NotTo(Succeed(), "a Network needs a providerConfigRef")
	})

	It("orders snapshots to the site servers that the node's machine config names", func() {
		ns := newNamespace()
		bucket := &v1alpha1.S3BackupTarget{Bucket: "backups", CredentialsSecretRef: v1alpha1.LocalReference{Name: "s3"}}
		site := &v1alpha1.SiteServersBackupTarget{}
		cluster := func(name string, targets ...v1alpha1.BackupTarget) *v1alpha1.Cluster {
			c := &v1alpha1.Cluster{Namespace: ns, Name: name}
			c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
			c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{Backup: &v1alpha1.EtcdBackup{Targets: targets}}
			return c
		}
		Expect(k8sClient.Create(ctx, cluster("both", v1alpha1.BackupTarget{S3: bucket, SiteServers: site}))).
			NotTo(Succeed(), "a target is one or the other")
		Expect(k8sClient.Create(ctx, cluster("neither", v1alpha1.BackupTarget{}))).NotTo(Succeed())
		Expect(k8sClient.Create(ctx, cluster("twice",
			v1alpha1.BackupTarget{SiteServers: site}, v1alpha1.BackupTarget{SiteServers: site}))).NotTo(Succeed())

		clock := time.Now().Truncate(time.Second)
		n := &corev1.Node{Name: "backup-site-cp", Labels: map[string]string{controlPlaneLabel: ""}}
		Expect(k8sClient.Create(ctx, n)).To(Succeed())
		DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
		n.Status.Conditions = []corev1.NodeCondition{{
			Type: corev1.NodeReady, Status: corev1.ConditionTrue, LastTransitionTime: metav1.NewTime(clock),
		}}
		Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
		c := cluster("site", v1alpha1.BackupTarget{SiteServers: site})
		Expect(k8sClient.Create(ctx, c)).To(Succeed())

		r := &BackupReconciler{Client: k8sClient, Reader: k8sClient, Now: func() time.Time { return clock }}
		look := func() {
			_, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(c)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(n), n)).To(Succeed())
		}
		look()
		Expect(c.Status.Backup.Ordered).NotTo(BeNil(), "it needs no credentials")
		id := c.Status.Backup.Ordered.ID
		var order v1alpha1.BackupOrder
		Expect(json.Unmarshal([]byte(n.Annotations[v1alpha1.AnnotationBackup]), &order)).To(Succeed())
		Expect(order.Targets).To(Equal([]v1alpha1.BackupOrderTarget{{Location: siteServers, SiteServers: true}}))

		// The node reports each server as a target.
		locations := []string{"site:10.0.0.2:8445/hub/" + id + ".backup", "site:10.0.0.3:8445/hub/" + id + ".backup"}
		report, _ := json.Marshal(v1alpha1.BackupReport{
			ID: id, Revision: 7, Size: 100, Targets: map[string]string{locations[1]: "", locations[0]: ""},
		})
		n.Annotations[v1alpha1.AnnotationBackedUp] = string(report)
		Expect(k8sClient.Update(ctx, n)).To(Succeed())
		look()
		Expect(c.Status.Backup.Latest).NotTo(BeNil())
		Expect(c.Status.Backup.Latest.Locations).To(Equal(locations))
	})

	It("orders snapshots from a control-plane node and records its answer", func() {
		ns := newNamespace()
		clock := time.Now().Truncate(time.Second)
		node := func(name string, controlPlane bool, ready corev1.ConditionStatus) *corev1.Node {
			n := &corev1.Node{Name: name}
			if controlPlane {
				n.Labels = map[string]string{controlPlaneLabel: ""}
			}
			Expect(k8sClient.Create(ctx, n)).To(Succeed())
			DeferCleanup(func() { Expect(client.IgnoreNotFound(k8sClient.Delete(ctx, n))).To(Succeed()) })
			n.Status.Conditions = []corev1.NodeCondition{{
				Type: corev1.NodeReady, Status: ready, LastTransitionTime: metav1.NewTime(clock.Add(-time.Hour)),
			}}
			Expect(k8sClient.Status().Update(ctx, n)).To(Succeed())
			return n
		}
		node("backup-a-down", true, corev1.ConditionUnknown)
		node("backup-b-worker", false, corev1.ConditionTrue)
		cp := node("backup-c-cp", true, corev1.ConditionTrue)

		c := &v1alpha1.Cluster{Namespace: ns, Name: "backed-up"}
		c.Spec.Role, c.Spec.Version = v1alpha1.ClusterRole("Hub"), backupTestVersion
		c.Spec.SelfManaged = &v1alpha1.SelfManagedCluster{Backup: &v1alpha1.EtcdBackup{
			Targets: []v1alpha1.BackupTarget{{S3: &v1alpha1.S3BackupTarget{
				Endpoint: "https://minio.site.example:9000", Bucket: "backups", Prefix: "hub/",
				CredentialsSecretRef: v1alpha1.LocalReference{Name: "backup-s3"},
			}}},
		}}
		Expect(k8sClient.Create(ctx, c)).To(Succeed())
		Expect(c.Spec.SelfManaged.Backup.EveryOrDefault()).To(Equal(time.Hour), "the default")

		agents := &handed{}
		r := &BackupReconciler{Client: k8sClient, Reader: k8sClient, Now: func() time.Time { return clock }, Orders: agents}
		look := func() (ctrl.Result, *metav1.Condition) {
			result, err := r.Reconcile(ctx, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(c)})
			Expect(err).NotTo(HaveOccurred())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(c), c)).To(Succeed())
			Expect(k8sClient.Get(ctx, client.ObjectKeyFromObject(cp), cp)).To(Succeed())
			return result, meta.FindStatusCondition(c.Status.Conditions, v1alpha1.ConditionBackedUp)
		}

		result, cond := look()
		Expect(cond.Reason).To(Equal(reasonNoSnapshot))
		Expect(cond.Message).To(ContainSubstring("backup-s3"), "there's no Secret yet")
		Expect(c.Status.Backup.Ordered).To(BeNil())
		Expect(result.RequeueAfter).To(Equal(backupRetry))

		Expect(k8sClient.Create(ctx, &corev1.Secret{Namespace: ns, Name: "backup-s3", Data: map[string][]byte{
			"accessKeyID": []byte("AKIAEXAMPLE"), "secretAccessKey": []byte("secret"),
		}})).To(Succeed())
		clock = clock.Add(backupRetry)
		result, _ = look()
		Expect(result.RequeueAfter).To(Equal(backupPoll))
		ordered := c.Status.Backup.Ordered
		Expect(ordered).NotTo(BeNil())
		Expect(ordered.Node).To(Equal("backup-c-cp"), "the only Ready control-plane node")
		var order v1alpha1.BackupOrder
		Expect(json.Unmarshal([]byte(cp.Annotations[v1alpha1.AnnotationBackup]), &order)).To(Succeed())
		Expect(order.ID).To(Equal(ordered.ID))
		Expect(agents.orders()).To(Equal([]string{"backup-c-cp backup " + cp.Annotations[v1alpha1.AnnotationBackup]}),
			"the agent is handed what the annotation says")
		Expect(order.Cluster).To(Equal("backed-up"))
		Expect(order.Before).To(Equal(clock.Add(backupLasts).Unix()))
		Expect(order.Targets).To(HaveLen(1))
		location := "s3://backups/hub/" + ordered.ID + ".backup"
		Expect(order.Targets[0].Location).To(Equal(location))
		u, err := url.Parse(order.Targets[0].URL)
		Expect(err).NotTo(HaveOccurred())
		Expect(u.Host).To(Equal("minio.site.example:9000"))
		Expect(u.Path).To(Equal("/backups/hub/" + ordered.ID + ".backup"))
		Expect(u.Query().Get("X-Amz-Expires")).To(Equal("1800"))
		Expect(u.Query().Get("X-Amz-Credential")).To(HavePrefix("AKIAEXAMPLE/"))
		Expect(strings.Contains(order.Targets[0].URL, "secret")).To(BeFalse())

		// Nothing more is ordered while it's under way.
		version := cp.ResourceVersion
		clock = clock.Add(time.Minute)
		look()
		Expect(cp.ResourceVersion).To(Equal(version))

		// The node answers.
		report, _ := json.Marshal(v1alpha1.BackupReport{
			ID: ordered.ID, Revision: 42, Size: 1 << 20, Targets: map[string]string{location: ""},
		})
		cp.Annotations[v1alpha1.AnnotationBackedUp] = string(report)
		Expect(k8sClient.Update(ctx, cp)).To(Succeed())
		result, cond = look()
		Expect(cond.Status).To(Equal(metav1.ConditionTrue))
		Expect(c.Status.Backup.Ordered).To(BeNil())
		Expect(c.Status.Backup.Latest).NotTo(BeNil())
		Expect(c.Status.Backup.Latest.Revision).To(Equal(int64(42)))
		Expect(c.Status.Backup.Latest.Locations).To(Equal([]string{location}))
		Expect(cp.Annotations).NotTo(HaveKey(v1alpha1.AnnotationBackup), "the order is taken off")
		Expect(result.RequeueAfter).To(BeNumerically("~", 59*time.Minute, time.Second))

		// The next one fails at the bucket.
		clock = clock.Add(time.Hour)
		look()
		next := c.Status.Backup.Ordered
		Expect(next).NotTo(BeNil())
		report, _ = json.Marshal(v1alpha1.BackupReport{
			ID: next.ID, Targets: map[string]string{"s3://backups/hub/" + next.ID + ".backup": "403 Forbidden"},
		})
		cp.Annotations[v1alpha1.AnnotationBackedUp] = string(report)
		Expect(k8sClient.Update(ctx, cp)).To(Succeed())
		result, cond = look()
		Expect(cond.Status).To(Equal(metav1.ConditionTrue), "the one before is recent enough")
		Expect(c.Status.Backup.LastFailure).To(ContainSubstring("403 Forbidden"))
		Expect(c.Status.Backup.Latest.ID).To(Equal(ordered.ID))
		Expect(result.RequeueAfter).To(Equal(backupRetry))

		// And the one after that isn't answered at all.
		clock = clock.Add(backupRetry)
		look()
		Expect(c.Status.Backup.Ordered).NotTo(BeNil())
		unanswered := c.Status.Backup.Ordered.ID
		clock = clock.Add(backupLasts)
		_, cond = look()
		Expect(c.Status.Backup.LastFailure).To(ContainSubstring("didn't take the snapshot"))
		Expect(cond.Status).To(Equal(metav1.ConditionTrue))
		// It ran out long enough ago to order the next at once.
		Expect(c.Status.Backup.Ordered.ID).NotTo(Equal(unanswered))
		Expect(json.Unmarshal([]byte(cp.Annotations[v1alpha1.AnnotationBackup]), &order)).To(Succeed())
		Expect(order.ID).To(Equal(c.Status.Backup.Ordered.ID))

		clock = clock.Add(backupLasts)
		_, cond = look()
		Expect(cond.Reason).To(Equal(reasonTooOld))
	})
})
