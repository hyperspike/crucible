// Package digitalocean is crucible's provider for DigitalOcean: a VPC
// whose only way out is a VPC NAT gateway, a DigitalOcean Kubernetes
// (DOKS) cluster with a highly available control plane and isolated
// workers, and DOKS node pools for system nodes.
//
// Three things shape it:
//
//   - DigitalOcean has no workload identity. crucible-operator
//     authenticates with an API token read from a Secret, and each cluster
//     gets a token of its own (the seed writes it there; see
//     seed.Options.ClusterToken). Identity is unsupported.
//   - crucible owns the Kubernetes version. Clusters don't upgrade
//     themselves; spec.version alone upgrades them, nodes included.
//   - VPCs and NAT gateways can't be tagged. A VPC carries crucible's
//     ownership in its description instead, and a NAT gateway belongs to
//     the Network whose VPC it serves. Clusters and node pools carry
//     tags.
package digitalocean

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/digitalocean/godo"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

func init() {
	provider.Register(v1alpha1.ProviderDigitalOcean, New)
}

// Tokens the Environment credential source reads, in order: doctl's and
// the Terraform provider's names.
var tokenEnv = []string{"DIGITALOCEAN_ACCESS_TOKEN", "DIGITALOCEAN_TOKEN"}

// Provider is a DigitalOcean team, authenticated.
type Provider struct {
	region  string
	network networkAPI
	doks    doksAPI
	// project is the ProviderConfig's project, which the cluster and NAT
	// gateway go in.
	project *project
}

var _ provider.Provider = (*Provider)(nil)

// New builds the DigitalOcean provider for a ProviderConfig. Secret uses
// the token the ProviderConfig names, which is what a cluster's own
// crucible-operator runs with. Environment reads DIGITALOCEAN_ACCESS_TOKEN
// or DIGITALOCEAN_TOKEN, for the bootstrap CLI and seeds. DigitalOcean has
// no workload identity, so WorkloadIdentity is refused.
func New(_ context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (provider.Provider, error) {
	var token string
	switch creds.Source {
	case v1alpha1.CredentialsSecret:
		token = creds.Token
	case v1alpha1.CredentialsEnvironment:
		for _, k := range tokenEnv {
			if token = os.Getenv(k); token != "" {
				break
			}
		}
		if token == "" {
			return nil, fmt.Errorf("providerConfig %s: no DigitalOcean token: set %s", pc.Name, strings.Join(tokenEnv, " or "))
		}
	default:
		return nil, fmt.Errorf("providerConfig %s: DigitalOcean has no workload identity; set credentials.source to Secret", pc.Name)
	}
	if token == "" {
		return nil, fmt.Errorf("providerConfig %s: the DigitalOcean token is empty", pc.Name)
	}
	// NewFromToken retries rate-limited and failed requests with backoff.
	c := godo.NewFromToken(token)
	c.UserAgent = "crucible " + c.UserAgent
	api := sdkAPI{c}
	return &Provider{region: pc.Spec.Region, network: api, doks: api, project: &project{api: api, name: projectOf(pc)}}, nil
}

// Networks implements provider.Provider.
func (p *Provider) Networks() provider.ExternalClient[*v1alpha1.Network] { return &networks{p} }

// Clusters implements provider.Provider.
func (p *Provider) Clusters() provider.ExternalClient[*v1alpha1.Cluster] { return &clusters{p} }

// NodePools implements provider.Provider.
func (p *Provider) NodePools() provider.ExternalClient[*v1alpha1.NodePool] { return &nodePools{p} }

// Identities implements provider.Provider. DigitalOcean has no workload
// identity, so an Identity is reported as unsupported.
func (p *Provider) Identities() provider.ExternalClient[*v1alpha1.Identity] { return identities{} }

func (p *Provider) regionOf(obj v1alpha1.Managed) string {
	if r := obj.Managed().Region; r != "" {
		return r
	}
	return p.region
}

// identities is Identity on a cloud without workload identity: Ensure
// fails with provider.ErrUnsupported, and there is never anything to
// delete, so an Identity's finalizer doesn't hold it forever.
type identities struct{}

func (identities) Observe(context.Context, *v1alpha1.Identity) (provider.Observation, error) {
	return provider.Observation{}, nil
}

func (identities) Create(context.Context, *v1alpha1.Identity) error {
	return fmt.Errorf("%w: DigitalOcean has no workload identity; crucible-operator uses the token in its ProviderConfig's Secret", provider.ErrUnsupported)
}

func (i identities) Update(ctx context.Context, id *v1alpha1.Identity) error {
	return i.Create(ctx, id)
}

func (identities) Delete(context.Context, *v1alpha1.Identity) error { return nil }

// --- ownership ---

// DigitalOcean tags are letters, digits, "_", "-" and ":", so crucible's
// tags are key:value strings with the v1alpha1 keys rewritten.
const (
	tagManagedBy      = "crucible-managed-by:crucible"
	tagClusterPrefix  = "crucible-cluster:"
	tagResourcePrefix = "crucible-resource:"
	// tagBootstrap marks the node pool a cluster is created with.
	tagBootstrap = "crucible-role:bootstrap"
)

// tagValue makes a Kubernetes name fit a tag. Names never hold "_", so
// writing "." as "_" loses nothing.
func tagValue(name string) string { return strings.ReplaceAll(name, ".", "_") }

func clusterTag(cluster string) string { return tagClusterPrefix + tagValue(cluster) }

// resourceTag names the object that owns a resource: its kind and name.
func resourceTag(obj v1alpha1.Managed) string {
	return tagResourcePrefix + kindOf(obj) + ":" + tagValue(obj.GetName())
}

// tags are the crucible tags for a resource owned by obj in cluster.
func tags(obj v1alpha1.Managed, cluster string, extra ...string) []string {
	t := []string{tagManagedBy, resourceTag(obj)}
	if cluster != "" {
		t = append(t, clusterTag(cluster))
	}
	return append(t, extra...)
}

// hasTag reports whether t holds tag. DigitalOcean doesn't promise to
// keep a tag's case.
func hasTag(t []string, tag string) bool {
	return slices.ContainsFunc(t, func(s string) bool { return strings.EqualFold(s, tag) })
}

// owns reports whether a resource's tags say crucible made it for obj.
func owns(t []string, obj v1alpha1.Managed) bool {
	return hasTag(t, tagManagedBy) && hasTag(t, resourceTag(obj))
}

// description is what crucible writes in a VPC's description, which
// stands in for the tags VPCs can't have.
func description(obj v1alpha1.Managed) string {
	return v1alpha1.TagManagedBy + "=crucible " + v1alpha1.TagResource + "=" + kindOf(obj) + "/" + obj.GetName()
}

// ownsDescription reports whether a VPC's description says crucible made
// it for obj.
func ownsDescription(desc string, obj v1alpha1.Managed) bool {
	want := strings.Fields(description(obj))
	have := strings.Fields(desc)
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func kindOf(obj v1alpha1.Managed) string {
	switch obj.(type) {
	case *v1alpha1.Network:
		return "Network"
	case *v1alpha1.Cluster:
		return "Cluster"
	case *v1alpha1.NodePool:
		return "NodePool"
	case *v1alpha1.Identity:
		return "Identity"
	}
	return fmt.Sprintf("%T", obj)
}

// --- names ---

// doksName matches what DOKS accepts for a cluster or node pool name.
var doksName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// checkName refuses an object name DOKS won't take. Clusters and node
// pools are named after their objects, so a name that doesn't fit is the
// user's to change rather than crucible's to rewrite.
func checkName(kind, name string) error {
	if !doksName.MatchString(name) {
		return fmt.Errorf("%s name %q can't be used on DOKS: it must be at most 63 lowercase letters, digits and hyphens", strings.ToLower(kind), name)
	}
	if kind == "NodePool" && name == bootstrapPool {
		return fmt.Errorf("node pool name %q is reserved for the pool crucible creates DOKS clusters with", name)
	}
	return nil
}

// --- errors ---

func statusCode(err error) int {
	if e, ok := errors.AsType[*godo.ErrorResponse](err); ok && e.Response != nil {
		return e.Response.StatusCode
	}
	return 0
}

func isNotFound(err error) bool { return statusCode(err) == http.StatusNotFound }
