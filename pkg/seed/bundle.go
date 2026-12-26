// Package seed bootstraps one cluster: it creates the cluster's cloud
// resources once, installs crucible-operator on the new cluster, and
// hands the cluster its own resources to reconcile from then on.
//
// The same Run is used by the bootstrap CLI for a hub (run from outside,
// on someone's machine) and by a seed function or instance for a
// workload cluster (run in the workload's own cloud account).
package seed

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"hyperspike.io/crucible/api/v1alpha1"
)

// DefaultNamespace is where a bundle's namespaced objects go when they
// don't name one: crucible-operator's own namespace.
const DefaultNamespace = "crucible-system"

// Bundle is a set of crucible resources, as written in git.
type Bundle struct {
	ProviderConfigs []*v1alpha1.ProviderConfig
	Networks        []*v1alpha1.Network
	Clusters        []*v1alpha1.Cluster
	NodePools       []*v1alpha1.NodePool
	Identities      []*v1alpha1.Identity
}

// Parse reads a multi-document YAML (or JSON) stream of crucible
// resources. Anything that isn't a crucible kind is an error, so a typo
// in a kind doesn't silently drop a resource.
func Parse(data []byte) (*Bundle, error) {
	objs, err := decodeUnstructured(data)
	if err != nil {
		return nil, err
	}
	b := &Bundle{}
	for i, u := range objs {
		if err := b.add(u); err != nil {
			return nil, fmt.Errorf("document %d (%s %s): %w", i, u.GetKind(), u.GetName(), err)
		}
	}
	return b, nil
}

// decodeUnstructured splits a YAML or JSON stream into objects, skipping
// empty documents.
func decodeUnstructured(data []byte) ([]*unstructured.Unstructured, error) {
	var out []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(bufio.NewReader(bytes.NewReader(data)), 4096)
	for i := 0; ; i++ {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return nil, fmt.Errorf("document %d: %w", i, err)
		}
		if len(u.Object) > 0 {
			out = append(out, u)
		}
	}
}

func (b *Bundle) add(u *unstructured.Unstructured) error {
	if gv := u.GroupVersionKind().GroupVersion(); gv != v1alpha1.GroupVersion {
		return fmt.Errorf("apiVersion %s is not %s", gv, v1alpha1.GroupVersion)
	}
	if u.GetNamespace() == "" && u.GetKind() != "ProviderConfig" {
		u.SetNamespace(DefaultNamespace)
	}
	var into client.Object
	switch u.GetKind() {
	case "ProviderConfig":
		o := &v1alpha1.ProviderConfig{}
		b.ProviderConfigs, into = append(b.ProviderConfigs, o), o
	case "Network":
		o := &v1alpha1.Network{}
		b.Networks, into = append(b.Networks, o), o
	case "Cluster":
		o := &v1alpha1.Cluster{}
		b.Clusters, into = append(b.Clusters, o), o
	case "NodePool":
		o := &v1alpha1.NodePool{}
		b.NodePools, into = append(b.NodePools, o), o
	case "Identity":
		o := &v1alpha1.Identity{}
		b.Identities, into = append(b.Identities, o), o
	default:
		return fmt.Errorf("kind %s is not a crucible resource a seed can bootstrap", u.GetKind())
	}
	return runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, into, true)
}

// Plan is the part of a Bundle that makes up one cluster, in the order
// the seed creates it.
type Plan struct {
	ProviderConfig *v1alpha1.ProviderConfig
	// Network is nil for a cluster with no networkRef, as on bare metal.
	Network    *v1alpha1.Network
	Cluster    *v1alpha1.Cluster
	Identities []*v1alpha1.Identity
	NodePools  []*v1alpha1.NodePool

	// Credentials is the Secret the new cluster's crucible-operator reads
	// its API token from, when the ProviderConfig's credentials.source is
	// Secret (DigitalOcean). Run fills it in from
	// Options.ClusterToken. It is not one of Objects, so it is never
	// rendered for git.
	Credentials *corev1.Secret

	// Agent is what a Workload cluster's argocd-agent connects to the hub
	// with. Run fills it in from the payload. Like Credentials, it is
	// never rendered for git.
	Agent *AgentCredentials

	// Git is what a Workload cluster's Argo CD reads its repo with, if the
	// hub's Seed has spec.git. Run fills it in from the payload. It is
	// never rendered for git either.
	Git *GitAccess
}

// Plan picks out the cluster called name and what it depends on. All of
// it must use one ProviderConfig, which must be in the bundle: a seed
// runs in a single cloud account.
func (b *Bundle) Plan(name string) (*Plan, error) {
	p := &Plan{}
	for _, c := range b.Clusters {
		if c.Name == name {
			p.Cluster = c
		}
	}
	if p.Cluster == nil {
		return nil, fmt.Errorf("no Cluster %q in the bundle", name)
	}
	ns := p.Cluster.Namespace
	for _, n := range b.Networks {
		if n.Namespace == ns && n.Name == p.Cluster.Spec.NetworkRef.Name {
			p.Network = n
		}
	}
	// A bare metal cluster has no Network; validation requires one of every
	// other Cluster.
	if p.Network == nil && p.Cluster.Spec.NetworkRef.Name != "" {
		return nil, fmt.Errorf("cluster %s names Network %q, which is not in the bundle", name, p.Cluster.Spec.NetworkRef.Name)
	}
	for _, np := range b.NodePools {
		if np.Namespace == ns && np.Spec.ClusterRef.Name == name {
			p.NodePools = append(p.NodePools, np)
		}
	}
	if len(p.NodePools) == 0 {
		return nil, fmt.Errorf("cluster %s has no NodePool: nothing would run crucible-operator", name)
	}
	for _, id := range b.Identities {
		if id.Namespace == ns && id.Spec.ClusterRef.Name == name {
			p.Identities = append(p.Identities, id)
		}
	}
	slices.SortFunc(p.NodePools, func(a, b *v1alpha1.NodePool) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(p.Identities, func(a, b *v1alpha1.Identity) int { return strings.Compare(a.Name, b.Name) })

	pcName := p.Cluster.Spec.ProviderConfigRef.Name
	for _, m := range p.managed() {
		if got := m.Managed().ProviderConfigRef.Name; got != pcName {
			return nil, fmt.Errorf("%s %s uses ProviderConfig %q, but Cluster %s uses %q: a seed runs in one account",
				kindOf(m), m.GetName(), got, name, pcName)
		}
	}
	for _, pc := range b.ProviderConfigs {
		if pc.Name == pcName {
			p.ProviderConfig = pc
		}
	}
	if p.ProviderConfig == nil {
		return nil, fmt.Errorf("providerConfig %q is not in the bundle", pcName)
	}
	return p, nil
}

// managed lists the plan's cloud-backed objects in creation order.
func (p *Plan) managed() []v1alpha1.Managed {
	out := make([]v1alpha1.Managed, 0, 2+len(p.Identities)+len(p.NodePools))
	if p.Network != nil {
		out = append(out, p.Network)
	}
	out = append(out, p.Cluster)
	for _, id := range p.Identities {
		out = append(out, id)
	}
	for _, np := range p.NodePools {
		out = append(out, np)
	}
	return out
}

// Objects lists everything the new cluster is handed, ProviderConfig
// first.
func (p *Plan) Objects() []client.Object {
	managed := p.managed()
	out := make([]client.Object, 0, 1+len(managed))
	out = append(out, p.ProviderConfig)
	for _, m := range managed {
		out = append(out, m)
	}
	return out
}

func kindOf(o any) string {
	s := fmt.Sprintf("%T", o)
	if i := bytes.LastIndexByte([]byte(s), '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}
