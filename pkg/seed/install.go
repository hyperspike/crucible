package seed

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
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
// apply, in this order:
//
//  1. Add-ons: the provider's Addons that apply to the cluster, rendered
//     with AddonValues. On EKS these are the CNI, CoreDNS and the EKS Pod
//     Identity agent, without which nothing else can run, and Karpenter.
//  2. Operator: crucible-operator's install manifests (CRDs, RBAC,
//     Deployment).
//     Then, for a ProviderConfig that takes an API token from a Secret,
//     the plan's Credentials, in the namespace the manifests just made.
//  3. Agent: for a Workload cluster, the argocd-agent manifests for the
//     cluster's agent mode, pointed at the hub's principal, and the
//     plan's AgentCredentials. Then the plan's Git, if it has one, for
//     its Argo CD. Hubs get Argo CD from pivot.
//  4. The plan's own objects, so crucible-operator adopts the resources
//     the seed just made. Status is not copied: the operator finds the
//     cloud resources by their crucible tags.
//  5. With Wait set, it waits for every Deployment it applied to be
//     Available: the cluster can then run pods, crucible-operator has
//     its cloud identity, and the agent is up.
//
// A ServiceAccount an Identity binds gets the Identity's
// status.serviceAccountAnnotations (Azure workload identity's client ID,
// say). One in the manifests is annotated before it is applied, so that
// crucible-operator's first pod already runs with its cloud identity.
type KubeInstaller struct {
	Operator []byte
	// Agents are argocd-agent's manifests, with the Argo CD it drives,
	// for each agent mode.
	Agents map[v1alpha1.AgentMode][]byte
	// Addons are each provider's add-ons, applied in order.
	Addons map[v1alpha1.ProviderName][]Addon
	// Timeout bounds the wait for CRDs the manifests create to be served.
	Timeout time.Duration
	// Wait bounds the wait for the Deployments it applied to be
	// Available. Zero doesn't wait.
	Wait time.Duration
	// WaitInterval is how often Deployments are checked; 0 means 5s.
	WaitInterval time.Duration
}

// Install implements Installer.
func (k *KubeInstaller) Install(ctx context.Context, kubeconfig []byte, plan *Plan) error {
	c, err := newClient(kubeconfig)
	if err != nil {
		return err
	}
	return k.apply(ctx, c, plan)
}

// RenewAgent implements AgentRenewer.
func (k *KubeInstaller) RenewAgent(ctx context.Context, kubeconfig []byte, plan *Plan) error {
	c, err := newClient(kubeconfig)
	if err != nil {
		return err
	}
	return k.renew(ctx, c, plan)
}

// renewedAtAnnotation, on the agent's pod template, restarts it so it
// reads its new certificate; its value is the certificate's expiry.
const renewedAtAnnotation = "crucible.hyperspike.io/agent-certificate-not-after"

// renew writes the agent's new credentials, and the plan's Git if it has
// one, and restarts the agent, which reads its certificate only when it
// starts. Argo CD reads its repository Secrets without a restart. A renewal is otherwise
// invisible: nothing else in the cluster is applied.
func (k *KubeInstaller) renew(ctx context.Context, c client.Client, plan *Plan) error {
	if plan.Agent == nil {
		return errors.New("no agent credentials to renew with")
	}
	notAfter, err := plan.Agent.NotAfter()
	if err != nil {
		return err
	}
	ds := &appsv1.DeploymentList{}
	sel, err := labels.Parse(AgentDeploymentLabel)
	if err != nil {
		return err
	}
	if err := c.List(ctx, ds, client.InNamespace(AgentNamespace), client.MatchingLabelsSelector{Selector: sel}); err != nil {
		return fmt.Errorf("argocd-agent's Deployment: %w", err)
	}
	if len(ds.Items) == 0 {
		return fmt.Errorf("there is no argocd-agent Deployment (%s) in namespace %s to renew", AgentDeploymentLabel, AgentNamespace)
	}
	a := &applier{c: c, timeout: k.Timeout}
	for _, s := range plan.Agent.secrets() {
		if err := a.typed(ctx, s); err != nil {
			return fmt.Errorf("argocd-agent credentials: %w", err)
		}
	}
	if err := applyGit(ctx, c, plan); err != nil {
		return err
	}
	stamp := notAfter.UTC().Format(time.RFC3339)
	var keys []client.ObjectKey
	for i := range ds.Items {
		d := &ds.Items[i]
		// A merge patch of one annotation: the Deployment is git's now,
		// and the seed mustn't take ownership of anything else in it.
		patch := fmt.Sprintf(`{"spec":{"template":{"metadata":{"annotations":{%q:%q}}}}}`, renewedAtAnnotation, stamp)
		if err := c.Patch(ctx, d, client.RawPatch(types.MergePatchType, []byte(patch))); err != nil {
			return fmt.Errorf("restart deployment %s: %w", d.Name, err)
		}
		keys = append(keys, client.ObjectKeyFromObject(d))
	}
	if k.Wait > 0 {
		return k.waitAvailable(ctx, c, keys)
	}
	return nil
}

// newClient is a client for the cluster kubeconfig reaches, with the
// kinds the installer reads and writes.
func newClient(kubeconfig []byte) (client.Client, error) {
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	if err != nil {
		return nil, fmt.Errorf("kubeconfig: %w", err)
	}
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{v1alpha1.AddToScheme, corev1.AddToScheme, appsv1.AddToScheme} {
		if err := add(scheme); err != nil {
			return nil, err
		}
	}
	return client.New(cfg, client.Options{Scheme: scheme})
}

func (k *KubeInstaller) apply(ctx context.Context, c client.Client, plan *Plan) (err error) {
	if len(k.Operator) == 0 {
		return fmt.Errorf("no crucible-operator manifests to install")
	}
	a := &applier{c: c, timeout: k.Timeout}
	if a.timeout == 0 {
		a.timeout = 2 * time.Minute
	}
	a.pending = slices.DeleteFunc(slices.Clone(plan.Identities), func(id *v1alpha1.Identity) bool {
		return len(id.Status.ServiceAccountAnnotations) == 0
	})

	addons := k.Addons[plan.ProviderConfig.Spec.Provider]
	if len(addons) > 0 {
		values, err := AddonValues(plan)
		if err != nil {
			return err
		}
		for _, addon := range addons {
			if !addon.applies(plan) {
				continue
			}
			data, err := addon.Render(values)
			if err != nil {
				return err
			}
			if err := a.yaml(ctx, data); err != nil {
				return fmt.Errorf("add-on %s: %w", addon.Name, err)
			}
		}
	}

	if err := a.yaml(ctx, k.Operator); err != nil {
		return fmt.Errorf("crucible-operator: %w", err)
	}
	if plan.Credentials != nil {
		if err := applyObject(ctx, c, plan.Credentials); err != nil {
			return fmt.Errorf("cluster credentials: %w", err)
		}
	}
	if plan.Cluster.Spec.Role == v1alpha1.RoleWorkload {
		if err := k.agent(ctx, a, plan); err != nil {
			return err
		}
	}
	for _, id := range a.pending {
		if err := AnnotateServiceAccount(ctx, c, id, FieldOwner); err != nil {
			return err
		}
	}

	for _, obj := range plan.Objects() {
		u, err := handOver(obj, c.Scheme())
		if err != nil {
			return err
		}
		if err := a.object(ctx, u); err != nil {
			return err
		}
	}
	if k.Wait > 0 {
		return k.waitAvailable(ctx, c, a.deployments)
	}
	return nil
}

// agent installs argocd-agent for the cluster's mode, with the hub's
// principal and the agent's credentials.
func (k *KubeInstaller) agent(ctx context.Context, a *applier, plan *Plan) error {
	hub := plan.Cluster.Spec.Hub
	if hub == nil {
		return fmt.Errorf("cluster %s is a Workload cluster without spec.hub", plan.Cluster.Name)
	}
	mode := hub.Mode
	if mode == "" {
		mode = v1alpha1.AgentAutonomous
	}
	manifests := k.Agents[mode]
	if len(manifests) == 0 {
		return fmt.Errorf("cluster %s is a Workload cluster, but there are no argocd-agent manifests for mode %s", plan.Cluster.Name, mode)
	}
	if plan.Agent == nil {
		return fmt.Errorf("cluster %s is a Workload cluster, but the seed has no credentials for its argocd-agent", plan.Cluster.Name)
	}
	host, port := hostPort(hub.Principal)
	params := map[string]string{
		"agent.server.address": host,
		"agent.server.port":    port,
		"agent.mode":           strings.ToLower(string(mode)),
		"agent.creds":          agentCredsMTLS,
	}
	objs, err := decodeUnstructured(manifests)
	if err != nil {
		return fmt.Errorf("argocd-agent: %w", err)
	}
	i := slices.IndexFunc(objs, func(u *unstructured.Unstructured) bool {
		return u.GetAPIVersion() == "v1" && u.GetKind() == "ConfigMap" &&
			u.GetNamespace() == AgentNamespace && u.GetName() == AgentParamsConfig
	})
	if i < 0 {
		return fmt.Errorf("argocd-agent: the manifests have no ConfigMap %s/%s to point at the hub", AgentNamespace, AgentParamsConfig)
	}
	for key, v := range params {
		if err := unstructured.SetNestedField(objs[i].Object, v, "data", key); err != nil {
			return err
		}
	}

	// Namespaces first, then the agent's credentials, so they're there
	// when it starts, then the rest.
	isNamespace := func(u *unstructured.Unstructured) bool {
		return u.GetAPIVersion() == "v1" && u.GetKind() == "Namespace"
	}
	for _, u := range objs {
		if isNamespace(u) {
			if err := a.object(ctx, u); err != nil {
				return fmt.Errorf("argocd-agent: %w", err)
			}
		}
	}
	for _, s := range plan.Agent.secrets() {
		if err := a.typed(ctx, s); err != nil {
			return fmt.Errorf("argocd-agent credentials: %w", err)
		}
	}
	for _, u := range objs {
		if isNamespace(u) {
			continue
		}
		if u.GetAPIVersion() == "v1" && u.GetKind() == "ServiceAccount" {
			a.annotate(u)
		}
		if err := a.object(ctx, u); err != nil {
			return fmt.Errorf("argocd-agent: %w", err)
		}
	}
	// After the manifests, which have the ConfigMap the CA goes in.
	return applyGit(ctx, a.c, plan)
}

// waitAvailable waits for each Deployment to report Available.
func (k *KubeInstaller) waitAvailable(ctx context.Context, c client.Client, deployments []client.ObjectKey) error {
	ctx, cancel := context.WithTimeout(ctx, k.Wait)
	defer cancel()
	interval := k.WaitInterval
	if interval == 0 {
		interval = 5 * time.Second
	}
	for _, key := range deployments {
		for {
			d := &appsv1.Deployment{}
			err := c.Get(ctx, key, d)
			if err == nil && deploymentAvailable(d) {
				break
			}
			select {
			case <-ctx.Done():
				if err == nil {
					err = fmt.Errorf("not Available")
				}
				return fmt.Errorf("deployment %s did not become Available: %w", key, err)
			case <-time.After(interval):
			}
		}
	}
	return nil
}

// deploymentAvailable reports whether a Deployment's latest rollout is
// done and Available: a restarted one isn't until its new pods are up.
func deploymentAvailable(d *appsv1.Deployment) bool {
	if d.Status.ObservedGeneration < d.Generation {
		return false
	}
	want := int32(1)
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	if d.Status.UpdatedReplicas < want || d.Status.Replicas > d.Status.UpdatedReplicas {
		return false
	}
	for _, cond := range d.Status.Conditions {
		if cond.Type == appsv1.DeploymentAvailable {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

// applier server-side applies objects as the seed, waiting out CRDs that
// were just created and aren't served yet. It annotates the ServiceAccounts
// of pending Identities as they pass, and remembers the Deployments it
// applied.
type applier struct {
	c           client.Client
	timeout     time.Duration
	pending     []*v1alpha1.Identity
	deployments []client.ObjectKey
}

// yaml applies every document in a manifest stream.
func (a *applier) yaml(ctx context.Context, data []byte) error {
	objs, err := decodeUnstructured(data)
	if err != nil {
		return err
	}
	for _, u := range objs {
		if u.GetAPIVersion() == "v1" && u.GetKind() == "ServiceAccount" {
			a.annotate(u)
		}
		if err := a.object(ctx, u); err != nil {
			return err
		}
	}
	return nil
}

// annotate adds a pending Identity's annotations to its ServiceAccount.
func (a *applier) annotate(u *unstructured.Unstructured) {
	a.pending = slices.DeleteFunc(a.pending, func(id *v1alpha1.Identity) bool {
		sa := id.Spec.ServiceAccount
		if sa.Namespace != u.GetNamespace() || sa.Name != u.GetName() {
			return false
		}
		ann := u.GetAnnotations()
		if ann == nil {
			ann = map[string]string{}
		}
		maps.Copy(ann, id.Status.ServiceAccountAnnotations)
		u.SetAnnotations(ann)
		return true
	})
}

func (a *applier) typed(ctx context.Context, obj client.Object) error {
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return err
	}
	return a.object(ctx, &unstructured.Unstructured{Object: m})
}

// object applies one object. Until the API server serves a CRD the stream
// (or an earlier one) just created, applying one of its objects fails
// with a no-match error, so that is retried.
func (a *applier) object(ctx context.Context, u *unstructured.Unstructured) error {
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	var err error
	for {
		err = a.c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(FieldOwner), client.ForceOwnership)
		if err == nil || !meta.IsNoMatchError(err) {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s %s: its CRD was not served in time: %w", u.GetKind(), u.GetName(), err)
		case <-time.After(2 * time.Second):
		}
	}
	if err != nil {
		return fmt.Errorf("apply %s %s: %w", u.GetKind(), u.GetName(), err)
	}
	if u.GetAPIVersion() == "apps/v1" && u.GetKind() == "Deployment" {
		a.deployments = append(a.deployments, client.ObjectKey{Namespace: u.GetNamespace(), Name: u.GetName()})
	}
	return nil
}

// applyObject server-side applies one typed object, which must have its
// apiVersion and kind set.
func applyObject(ctx context.Context, c client.Client, obj client.Object) error {
	return applyObjectAs(ctx, c, obj, FieldOwner)
}

// applyObjectAs is applyObject with another field manager.
func applyObjectAs(ctx context.Context, c client.Client, obj client.Object, owner string) error {
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		return err
	}
	u := &unstructured.Unstructured{Object: m}
	if err := c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner(owner), client.ForceOwnership); err != nil {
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
