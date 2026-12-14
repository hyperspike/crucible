package seed

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"hyperspike.io/crucible/api/v1alpha1"
)

const clientIDAnnotation = "azure.workload.identity/client-id"

const operatorSA = `apiVersion: v1
kind: Namespace
metadata:
  name: crucible-system
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: crucible-controller-manager
  namespace: crucible-system
  annotations:
    keep: me
`

// TestInstallAnnotatesServiceAccounts: an Identity's ServiceAccount gets
// its annotations, in the manifests before they're applied when it's
// there, and afterwards when it already exists in the cluster. One that
// doesn't exist yet isn't created.
func TestInstallAnnotatesServiceAccounts(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	existing := &corev1.ServiceAccount{}
	existing.Namespace, existing.Name = "kube-system", "external-dns"
	c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(existing).Build()

	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(hub)
	if err != nil {
		t.Fatal(err)
	}
	identity := func(ns, name, clientID string) *v1alpha1.Identity {
		id := &v1alpha1.Identity{}
		id.Namespace, id.Name = DefaultNamespace, name
		id.Spec.ServiceAccount = v1alpha1.ServiceAccountReference{Namespace: ns, Name: name}
		id.Status.ServiceAccountAnnotations = map[string]string{clientIDAnnotation: clientID}
		return id
	}
	none := identity("x", "y", "")
	none.Status.ServiceAccountAnnotations = nil
	plan.Identities = []*v1alpha1.Identity{
		identity("crucible-system", "crucible-controller-manager", "operator-id"),
		identity("kube-system", "external-dns", "dns-id"),
		identity("karpenter", "karpenter", "karpenter-id"),
		none,
	}

	if err := (&KubeInstaller{Operator: []byte(operatorSA)}).apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[client.ObjectKey]map[string]string{
		{Namespace: "crucible-system", Name: "crucible-controller-manager"}: {"keep": "me", clientIDAnnotation: "operator-id"},
		{Namespace: "kube-system", Name: "external-dns"}:                    {clientIDAnnotation: "dns-id"},
	} {
		sa := &corev1.ServiceAccount{}
		if err := c.Get(ctx, key, sa); err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		for k, v := range want {
			if sa.Annotations[k] != v {
				t.Errorf("%s: annotations %v, want %s=%s", key, sa.Annotations, k, v)
			}
		}
	}
	if err := c.Get(ctx, client.ObjectKey{Namespace: "karpenter", Name: "karpenter"}, &corev1.ServiceAccount{}); err == nil {
		t.Error("a ServiceAccount that didn't exist was created")
	}
}

// TestInstallWritesClusterCredentials: the cluster's token lands in the
// Secret its ProviderConfig names.
func TestInstallWritesClusterCredentials(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientBuilder().WithScheme(scheme).Build()
	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := b.Plan(hub)
	if err != nil {
		t.Fatal(err)
	}
	pc := plan.ProviderConfig
	pc.Spec.Credentials = v1alpha1.Credentials{
		Source:    v1alpha1.CredentialsSecret,
		SecretRef: &v1alpha1.SecretKeyReference{Namespace: DefaultNamespace, Name: testSecret, Key: "token"},
	}
	if plan.Credentials, err = clusterCredentials(pc, testToken); err != nil {
		t.Fatal(err)
	}
	if err := (&KubeInstaller{Operator: []byte(operatorSA)}).apply(ctx, c, plan); err != nil {
		t.Fatal(err)
	}
	s := &corev1.Secret{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: DefaultNamespace, Name: testSecret}, s); err != nil {
		t.Fatal(err)
	}
	if string(s.Data["token"]) != testToken {
		t.Fatalf("Secret data %v", s.Data)
	}
}
