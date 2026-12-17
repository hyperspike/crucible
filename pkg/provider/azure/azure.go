// Package azure is crucible's provider for Microsoft Azure: a virtual
// network with a NAT gateway, an AKS cluster with Azure CNI Overlay and
// Cilium, AKS agent pools for system nodes, and user-assigned managed
// identities federated with Kubernetes ServiceAccounts through Azure
// workload identity.
//
// Three choices shape it:
//
//   - crucible owns the Kubernetes version. Clusters have no automatic
//     upgrade channel, and agent pools follow the control plane when
//     spec.version changes. Node images are still patched by AKS.
//   - Entra ID is the only way in. Local accounts are off and Kubernetes
//     authorization is Azure RBAC, so no long-lived admin certificate
//     exists.
//   - Each Identity is a user-assigned managed identity of its own,
//     trusted only for its ServiceAccount's tokens from its cluster's
//     OIDC issuer.
//
// Everything lives in the ProviderConfig's resource group, which crucible
// creates if it is missing and never deletes. Resources have fixed names
// and carry crucible's tags; Observe looks them up by name and refuses any
// whose tags don't say crucible made them for this object.
package azure

import (
	"context"
	"crypto/sha1" //nolint:gosec // version 5 UUIDs are SHA-1
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

func init() {
	provider.Register(v1alpha1.ProviderAzure, New)
}

// Tags crucible puts on Azure resources. Azure tag names can't hold "/",
// so v1alpha1's tag keys are rewritten; values keep their usual form.
const (
	tagManagedBy = "crucible-managed-by"
	tagCluster   = "crucible-cluster"
	tagResource  = "crucible-resource"
	// tagRole says which of a Cluster's agent pools this is: only the
	// bootstrap pool has one.
	tagRole = "crucible-role"
	// managedBy is the managed-by tag's value.
	managedBy = "crucible"
)

// Provider is an Azure subscription's resource group, authenticated.
type Provider struct {
	subscription  string
	tenant        string
	resourceGroup string
	region        string

	groups   groupsAPI
	network  networkAPI
	aks      aksAPI
	msi      msiAPI
	authz    authzAPI
	tokens   tokenAPI
	apiProbe probeFunc
}

var _ provider.Provider = (*Provider)(nil)

// New builds the Azure provider for a ProviderConfig. Environment uses
// azidentity's default chain (environment variables, a managed identity,
// or the Azure CLI's login); WorkloadIdentity uses the token AKS projects
// into crucible-operator's pod. It refuses Secret: a client secret is
// exactly the kind of long-lived credential crucible avoids.
//
// New reads the resource group, which checks that the credentials reach
// the subscription. The group may not exist yet.
func New(ctx context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (provider.Provider, error) {
	if pc.Spec.Azure == nil {
		return nil, fmt.Errorf("providerConfig %s: spec.azure is required for Azure", pc.Name)
	}
	cfg := pc.Spec.Azure
	cred, err := credential(pc, creds)
	if err != nil {
		return nil, err
	}
	p, err := newSDKProvider(cfg.SubscriptionID, cred)
	if err != nil {
		return nil, err
	}
	p.subscription = cfg.SubscriptionID
	p.tenant = cfg.TenantID
	p.resourceGroup = cfg.ResourceGroup
	p.region = pc.Spec.Region
	if _, err := p.groups.GetGroup(ctx, p.resourceGroup); err != nil && !isNotFound(err) {
		return nil, fmt.Errorf("providerConfig %s: resource group %s: %w", pc.Name, p.resourceGroup, err)
	}
	return p, nil
}

// credential is the Azure credential for a ProviderConfig's credentials
// source. The caller checks spec.azure is set.
func credential(pc *v1alpha1.ProviderConfig, creds provider.Credentials) (azcore.TokenCredential, error) {
	tenant := pc.Spec.Azure.TenantID
	var (
		cred azcore.TokenCredential
		err  error
	)
	switch creds.Source {
	case v1alpha1.CredentialsSecret:
		return nil, fmt.Errorf("providerConfig %s: Azure does not take a client secret from a Secret; use WorkloadIdentity or Environment", pc.Name)
	case v1alpha1.CredentialsEnvironment:
		cred, err = azidentity.NewDefaultAzureCredential(&azidentity.DefaultAzureCredentialOptions{TenantID: tenant})
	default:
		cred, err = azidentity.NewWorkloadIdentityCredential(&azidentity.WorkloadIdentityCredentialOptions{TenantID: tenant})
	}
	if err != nil {
		return nil, fmt.Errorf("azure credentials: %w", err)
	}
	return cred, nil
}

// Networks implements provider.Provider.
func (p *Provider) Networks() provider.ExternalClient[*v1alpha1.Network] { return &networks{p} }

// Clusters implements provider.Provider.
func (p *Provider) Clusters() provider.ExternalClient[*v1alpha1.Cluster] { return &clusters{p} }

// NodePools implements provider.Provider.
func (p *Provider) NodePools() provider.ExternalClient[*v1alpha1.NodePool] { return &nodePools{p} }

// Identities implements provider.Provider.
func (p *Provider) Identities() provider.ExternalClient[*v1alpha1.Identity] { return &identities{p} }

func (p *Provider) regionOf(obj v1alpha1.Managed) string {
	if r := obj.Managed().Region; r != "" {
		return r
	}
	return p.region
}

// --- resource IDs ---

func (p *Provider) subscriptionID() string { return "/subscriptions/" + p.subscription }

func (p *Provider) groupID() string {
	return p.subscriptionID() + "/resourceGroups/" + p.resourceGroup
}

func (p *Provider) resourceID(typ, name string) string {
	return p.groupID() + "/providers/" + typ + "/" + name
}

func (p *Provider) vnetID(name string) string {
	return p.resourceID("Microsoft.Network/virtualNetworks", name)
}

func (p *Provider) subnetID(vnet string) string { return p.vnetID(vnet) + "/subnets/" + subnetName }

func (p *Provider) natGatewayID(name string) string {
	return p.resourceID("Microsoft.Network/natGateways", name)
}

func (p *Provider) publicIPID(name string) string {
	return p.resourceID("Microsoft.Network/publicIPAddresses", name)
}

// --- ownership ---

// tags are the crucible tags for a resource owned by obj.
func tags(obj v1alpha1.Managed, cluster string, extra ...string) map[string]*string {
	t := map[string]*string{
		tagManagedBy: new(managedBy),
		tagResource:  new(resourceTag(obj)),
	}
	if cluster != "" {
		t[tagCluster] = new(cluster)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		t[extra[i]] = new(extra[i+1])
	}
	return t
}

// resourceTag is the resource tag's value: the object's kind and name.
func resourceTag(obj v1alpha1.Managed) string {
	return kindOf(obj) + "/" + obj.GetName()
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

// tag reads one tag. Azure tag names are case-insensitive, and some
// services return them in another case than they were written in.
func tag(t map[string]*string, key string) string {
	for k, v := range t {
		if strings.EqualFold(k, key) && v != nil {
			return *v
		}
	}
	return ""
}

// owns reports whether a resource's tags say crucible made it for obj.
func owns(t map[string]*string, obj v1alpha1.Managed) bool {
	return tag(t, tagManagedBy) == managedBy && tag(t, tagResource) == resourceTag(obj)
}

// errNotOurs is returned when a resource with the name crucible would use
// exists but wasn't made by crucible for this object. crucible won't adopt
// it, and can't create its own beside it.
func errNotOurs(what, name string, obj v1alpha1.Managed) error {
	return fmt.Errorf("%s %s exists but is not tagged %s=crucible, %s=%s; crucible will not adopt it",
		what, name, tagManagedBy, tagResource, resourceTag(obj))
}

// --- names ---

// aksName matches what AKS accepts for a cluster name. The DNS prefix is
// derived from it, so it is kept to letters, digits and hyphens.
var aksName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// poolName matches what AKS accepts for a Linux agent pool's name.
var poolName = regexp.MustCompile(`^[a-z][a-z0-9]{0,11}$`)

// checkName refuses an object name Azure won't take. Clusters and agent
// pools are named after their objects, so a name that doesn't fit is the
// user's to change rather than crucible's to rewrite.
func checkName(kind, name string) error {
	switch kind {
	case "Cluster":
		if !aksName.MatchString(name) {
			return fmt.Errorf("cluster name %q can't be used on AKS: it must be at most 63 lowercase letters, digits and hyphens", name)
		}
	case "NodePool":
		if !poolName.MatchString(name) {
			return fmt.Errorf("node pool name %q can't be used on AKS: an agent pool name is at most 12 lowercase letters and digits, starting with a letter", name)
		}
		if name == bootstrapPool {
			return fmt.Errorf("node pool name %q is reserved for the pool crucible creates AKS clusters with", name)
		}
	}
	return nil
}

// azName matches a network resource name that needs no rewriting.
// Kubernetes names always fit except for their length.
var azName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9._]*[a-z0-9_])?$`)

// msiName matches a managed identity name that needs no rewriting: no
// dots, unlike network names.
var msiName = regexp.MustCompile(`^[a-z0-9][-a-z0-9_]*$`)

// fitName makes name a valid name of at most max characters for ok. A name
// that is already valid is kept; otherwise invalid characters become "-",
// it is cut short, and a hash of the original is added, so it stays
// unique.
func fitName(name string, max int, ok *regexp.Regexp) string {
	if len(name) >= 3 && len(name) <= max && ok.MatchString(name) {
		return name
	}
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return '-'
	}, name)
	if keep := max - 9; len(clean) > keep {
		clean = clean[:keep]
	}
	return strings.Trim(clean, "-") + "-" + shortHash(name)
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

// Network names allow 64 characters; the NAT gateway's and its public
// IP's add a suffix to the Network's.
func vnetName(network string) string       { return fitName(network, 64, azName) }
func natGatewayName(network string) string { return fitName(network+"-nat", 80, azName) }
func publicIPName(network string) string   { return fitName(network+"-nat-ip", 80, azName) }

// controlPlaneIdentityName is the managed identity an AKS cluster's
// control plane runs as.
func controlPlaneIdentityName(cluster string) string {
	return fitName(cluster+"-control-plane", 128, msiName)
}

// identityName is the managed identity an Identity binds. Identities of
// different clusters share the resource group, so the cluster is part of
// the name.
func identityName(id *v1alpha1.Identity) string {
	return fitName(id.Spec.ClusterRef.Name+"-"+id.Name, 128, msiName)
}

// nameUUID is a name-based (version 5) UUID: the same parts always give
// the same UUID. Role assignments need a GUID for a name; a stable one
// makes creating them idempotent.
func nameUUID(parts ...string) string {
	h := sha1.New() //nolint:gosec // version 5 UUIDs are SHA-1
	h.Write([]byte("crucible.hyperspike.io"))
	for _, s := range parts {
		h.Write([]byte{0})
		h.Write([]byte(strings.ToLower(s)))
	}
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x50
	u[8] = u[8]&0x3f | 0x80
	x := hex.EncodeToString(u)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}

// --- errors ---

func statusCode(err error) int {
	if e, ok := errors.AsType[*azcore.ResponseError](err); ok {
		return e.StatusCode
	}
	return 0
}

func errorCode(err error) string {
	if e, ok := errors.AsType[*azcore.ResponseError](err); ok {
		return e.ErrorCode
	}
	return ""
}

func isNotFound(err error) bool { return statusCode(err) == http.StatusNotFound }

func isConflict(err error) bool { return statusCode(err) == http.StatusConflict }

// propagationDelay is how long to wait before retrying a call that failed
// because Entra hasn't caught up yet. Tests shorten it.
var propagationDelay = 10 * time.Second

// retryPropagation retries fn while Azure says a managed identity it was
// just given doesn't exist. Entra ID is eventually consistent: a managed
// identity made a moment ago is often unknown to ARM and AKS for a few
// seconds.
func retryPropagation(ctx context.Context, fn func() error) error {
	const attempts = 12
	for i := 0; ; i++ {
		err := fn()
		if err == nil || i == attempts-1 || !isPropagation(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(propagationDelay):
		}
	}
}

func isPropagation(err error) bool {
	switch errorCode(err) {
	// RoleDefinitionDoesNotExist: a custom role defined a moment ago, as
	// account init's launcher role is, isn't assignable yet either.
	case "PrincipalNotFound", "CustomKubeletIdentityMissingPermissionError", "InvalidPrincipalId", "RoleDefinitionDoesNotExist":
		return true
	}
	if statusCode(err) != http.StatusBadRequest {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "identity") && (strings.Contains(msg, "not found") || strings.Contains(msg, "does not exist"))
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

// sameFold reports whether a and b hold the same strings, ignoring case
// and order. Azure resource IDs compare case-insensitively.
func sameFold(a, b []string) bool {
	norm := func(s []string) []string {
		out := make([]string, len(s))
		for i, v := range s {
			out[i] = strings.ToLower(v)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}
