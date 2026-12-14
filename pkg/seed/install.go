package seed

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/yaml"

	"hyperspike.io/crucible/api/v1alpha1"
)

// Installer hands a new cluster over to itself.
type Installer interface {
	Install(ctx context.Context, kubeconfig []byte, plan *Plan) error
}

// FieldOwner is the server-side apply field manager the seed applies as.
const FieldOwner = "crucible-seed"

// KubeInstaller applies manifests to the new cluster with server-side
// apply:
//
//  1. Operator: crucible-operator's install manifests (CRDs, RBAC,
//     Deployment).
//     Then, for a ProviderConfig that takes an API token from a Secret,
//     the plan's Credentials, in the namespace the manifests just made.
//  2. Agent: for a Workload cluster, the argocd-agent manifests that
//     connect it to the hub's principal. Hubs get Argo CD from pivot.
//  3. The plan's own objects, so crucible-operator adopts the resources
//     the seed just made. Status is not copied: the operator finds the
//     cloud resources by their crucible tags.
//
// A ServiceAccount an Identity binds gets the Identity's
// status.serviceAccountAnnotations (Azure workload identity's client ID,
// say). One in the manifests is annotated before it is applied, so that
// crucible-operator's first pod already runs with its cloud identity.
type KubeInstaller struct {
	Operator []byte
	Agent    []byte
	// Timeout bounds the wait for the crucible CRDs to be served.
	Timeout time.Duration
}

// Install implements Installer.
func (k *KubeInstaller) Install(ctx context.Context, kubeconfig []byte, plan *Plan) error {
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	if err != nil {
		return fmt.Errorf("kubeconfig: %w", err)
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	if err := corev1.AddToScheme(scheme); err != nil {
		return err
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	return k.apply(ctx, c, plan)
}

func (k *KubeInstaller) apply(ctx context.Context, c client.Client, plan *Plan) (err error) {
	if len(k.Operator) == 0 {
		return fmt.Errorf("no crucible-operator manifests to install")
	}
	pending := slices.DeleteFunc(slices.Clone(plan.Identities), func(id *v1alpha1.Identity) bool {
		return len(id.Status.ServiceAccountAnnotations) == 0
	})
	if pending, err = applyYAML(ctx, c, k.Operator, pending); err != nil {
		return fmt.Errorf("crucible-operator: %w", err)
	}
	if plan.Credentials != nil {
		if err := applyObject(ctx, c, plan.Credentials); err != nil {
			return fmt.Errorf("cluster credentials: %w", err)
		}
	}
	if plan.Cluster.Spec.Role == v1alpha1.RoleWorkload {
		if len(k.Agent) == 0 {
			return fmt.Errorf("cluster %s is a Workload cluster, but there are no argocd-agent manifests", plan.Cluster.Name)
		}
		if pending, err = applyYAML(ctx, c, k.Agent, pending); err != nil {
			return fmt.Errorf("argocd-agent: %w", err)
		}
	}
	for _, id := range pending {
		if err := AnnotateServiceAccount(ctx, c, id, FieldOwner); err != nil {
			return err
		}
	}

	timeout := k.Timeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for _, obj := range plan.Objects() {
		u, err := handOver(obj, c.Scheme())
		if err != nil {
			return err
		}
		// The CRDs were just created; until the API server serves them,
		// applying a crucible object fails with a no-match error.
		for {
			err = c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(FieldOwner), client.ForceOwnership)
			if err == nil || !meta.IsNoMatchError(err) {
				break
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("crucible CRDs were not served in time: %w", err)
			case <-time.After(2 * time.Second):
			}
		}
		if err != nil {
			return fmt.Errorf("apply %s %s: %w", u.GetKind(), u.GetName(), err)
		}
	}
	return nil
}

// applyObject server-side applies one typed object, which must have its
// apiVersion and kind set.
func applyObject(ctx context.Context, c client.Client, obj client.Object) error {
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{Object: m}
	if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
		return fmt.Errorf("apply %s %s/%s: %w", u.GetKind(), u.GetNamespace(), u.GetName(), err)
	}
	return nil
}

// Render writes objects as a multi-document YAML stream in the form the
// seed applies them: kind set, status and server-set metadata dropped.
// It is what goes in git, so a cluster's operator and Argo CD see exactly
// what the seed handed over.
func Render(objs []client.Object) ([]byte, error) {
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return nil, err
	}
	var out []byte
	for i, obj := range objs {
		u, err := handOver(obj, scheme)
		if err != nil {
			return nil, err
		}
		b, err := yaml.Marshal(u.Object)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			out = append(out, "---\n"...)
		}
		out = append(out, b...)
	}
	return out, nil
}

// handOver converts obj to the unstructured form the seed applies: GVK
// set, status and server-set metadata dropped.
func handOver(obj client.Object, scheme *runtime.Scheme) (*unstructured.Unstructured, error) {
	gvks, _, err := scheme.ObjectKinds(obj)
	if err != nil {
		return nil, err
	}
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return nil, err
	}
	u := &unstructured.Unstructured{Object: m}
	u.SetGroupVersionKind(gvks[0])
	delete(u.Object, "status")
	u.SetResourceVersion("")
	u.SetUID("")
	u.SetCreationTimestamp(metav1.Time{})
	u.SetManagedFields(nil)
	return u, nil
}

// applyYAML server-side applies every document in a manifest stream. A
// ServiceAccount that one of ids binds gets its annotations first; the
// Identities whose ServiceAccount wasn't in the stream are returned.
func applyYAML(ctx context.Context, c client.Client, data []byte, ids []*v1alpha1.Identity) ([]*v1alpha1.Identity, error) {
	objs, err := decodeUnstructured(data)
	if err != nil {
		return nil, err
	}
	for _, u := range objs {
		if u.GetAPIVersion() == "v1" && u.GetKind() == "ServiceAccount" {
			ids = slices.DeleteFunc(ids, func(id *v1alpha1.Identity) bool {
				sa := id.Spec.ServiceAccount
				if sa.Namespace != u.GetNamespace() || sa.Name != u.GetName() {
					return false
				}
				a := u.GetAnnotations()
				if a == nil {
					a = map[string]string{}
				}
				maps.Copy(a, id.Status.ServiceAccountAnnotations)
				u.SetAnnotations(a)
				return true
			})
		}
		if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
			return nil, fmt.Errorf("apply %s %s: %w", u.GetKind(), u.GetName(), err)
		}
	}
	return ids, nil
}

// AnnotateServiceAccount adds an Identity's status.serviceAccountAnnotations
// to its ServiceAccount, as owner. A ServiceAccount that doesn't exist yet
// is left for later: creating it here would race whatever deploys it.
func AnnotateServiceAccount(ctx context.Context, c client.Client, id *v1alpha1.Identity, owner string) error {
	if len(id.Status.ServiceAccountAnnotations) == 0 {
		return nil
	}
	ref := id.Spec.ServiceAccount
	sa := &corev1.ServiceAccount{}
	if err := c.Get(ctx, client.ObjectKey{Namespace: ref.Namespace, Name: ref.Name}, sa); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("ServiceAccount %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("v1")
	u.SetKind("ServiceAccount")
	u.SetNamespace(ref.Namespace)
	u.SetName(ref.Name)
	u.SetAnnotations(id.Status.ServiceAccountAnnotations)
	if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(owner), client.ForceOwnership); err != nil {
		return fmt.Errorf("annotate ServiceAccount %s/%s: %w", ref.Namespace, ref.Name, err)
	}
	return nil
}
