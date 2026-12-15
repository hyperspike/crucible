package controller

import (
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"hyperspike.io/crucible/api/v1alpha1"
)

// TestUntilRenewal: when a Complete Seed's agent certificate is renewed.
func TestUntilRenewal(t *testing.T) {
	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	r := &SeedReconciler{now: func() time.Time { return now }}
	at := func(d time.Duration) *metav1.Time { return new(metav1.NewTime(now.Add(d))) }
	day := 24 * time.Hour
	const request = "rotate-1"

	for _, tc := range []struct {
		name string
		cert *v1alpha1.SeedAgentCertificate
		ann  string
		want time.Duration
	}{
		{"no certificate", nil, "", maxRequeue},
		{"not delivered yet", &v1alpha1.SeedAgentCertificate{PendingNotAfter: at(365 * day)}, "", maxRequeue},
		{"far off", &v1alpha1.SeedAgentCertificate{NotAfter: at(300 * day)}, "", maxRequeue},
		{"soon", &v1alpha1.SeedAgentCertificate{NotAfter: at(30*day + time.Hour)}, "", time.Hour},
		{"due", &v1alpha1.SeedAgentCertificate{NotAfter: at(20 * day)}, "", 0},
		{"expired", &v1alpha1.SeedAgentCertificate{NotAfter: at(-day)}, "", 0},
		{"failed a moment ago", &v1alpha1.SeedAgentCertificate{NotAfter: at(20 * day), LastAttempt: at(-10 * time.Minute)}, "", 50 * time.Minute},
		{"failed long ago", &v1alpha1.SeedAgentCertificate{NotAfter: at(20 * day), LastAttempt: at(-2 * time.Hour)}, "", 0},
		{"asked for", &v1alpha1.SeedAgentCertificate{NotAfter: at(300 * day)}, request, 0},
		{"asked for, done", &v1alpha1.SeedAgentCertificate{NotAfter: at(300 * day), RenewRequest: request}, request, maxRequeue},
	} {
		s := &v1alpha1.Seed{}
		s.Status.AgentCertificate = tc.cert
		if tc.ann != "" {
			s.Annotations = map[string]string{v1alpha1.AnnotationRenewAgent: tc.ann}
		}
		if got := r.untilRenewal(s); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
