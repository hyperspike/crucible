package seed

import (
	"context"
	"fmt"
	"time"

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
//  2. Agent: for a Workload cluster, the argocd-agent manifests that
//     connect it to the hub's principal. Hubs get Argo CD from pivot.
//  3. The plan's own objects, so crucible-operator adopts the resources
//     the seed just made. Status is not copied: the operator finds the
//     cloud resources by their crucible tags.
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
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	return k.apply(ctx, c, plan)
}

func (k *KubeInstaller) apply(ctx context.Context, c client.Client, plan *Plan) error {
	if len(k.Operator) == 0 {
		return fmt.Errorf("no crucible-operator manifests to install")
	}
	if err := applyYAML(ctx, c, k.Operator); err != nil {
		return fmt.Errorf("crucible-operator: %w", err)
	}
	if plan.Cluster.Spec.Role == v1alpha1.RoleWorkload {
		if len(k.Agent) == 0 {
			return fmt.Errorf("cluster %s is a Workload cluster, but there are no argocd-agent manifests", plan.Cluster.Name)
		}
		if err := applyYAML(ctx, c, k.Agent); err != nil {
			return fmt.Errorf("argocd-agent: %w", err)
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

// applyYAML server-side applies every document in a manifest stream.
func applyYAML(ctx context.Context, c client.Client, data []byte) error {
	objs, err := decodeUnstructured(data)
	if err != nil {
		return err
	}
	for _, u := range objs {
		if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(FieldOwner), client.ForceOwnership); err != nil {
			return fmt.Errorf("apply %s %s: %w", u.GetKind(), u.GetName(), err)
		}
	}
	return nil
}
