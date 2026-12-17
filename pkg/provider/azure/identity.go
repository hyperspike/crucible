package azure

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerservice/armcontainerservice/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	// federatedCredentialName is the one federated credential crucible
	// puts on an Identity's managed identity.
	federatedCredentialName = "kubernetes"
	// tokenAudience is the audience Azure workload identity's projected
	// ServiceAccount tokens carry.
	tokenAudience = "api://AzureADTokenExchange" //nolint:gosec // not a credential

	// Annotations Azure workload identity's webhook reads from a
	// ServiceAccount to give its pods the managed identity's credentials.
	annotationClientID = "azure.workload.identity/client-id"
	annotationTenantID = "azure.workload.identity/tenant-id"
)

// identities manages an Identity as a user-assigned managed identity with
// one federated credential, which trusts the ServiceAccount's tokens from
// its cluster's OIDC issuer and nothing else, and the role assignments the
// spec grants it.
//
// Unlike GKE and EKS, the pod finds its identity through the
// ServiceAccount: Azure workload identity's webhook reads the client ID
// from an annotation. crucible reports the annotations in
// status.serviceAccountAnnotations, and adds them to the ServiceAccount.
type identities struct{ p *Provider }

type identityState struct {
	mi      *armmsi.Identity
	fic     *armmsi.FederatedIdentityCredential
	cluster *armcontainerservice.ManagedCluster
	// roles are filled in by Observe, which resolves the spec's roles
	// first to know where to look.
	roles []assignment
}

func (c *identities) Observe(ctx context.Context, id *v1alpha1.Identity) (provider.Observation, error) {
	st, err := c.load(ctx, id)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.mi == nil {
		return provider.Observation{}, nil
	}
	clientID := deref(st.mi.Properties.ClientID)
	id.Status.Principal = clientID
	id.Status.ServiceAccountAnnotations = map[string]string{
		annotationClientID: clientID,
		annotationTenantID: c.p.tenant,
	}
	obs := provider.Observation{Exists: true, ExternalID: deref(st.mi.ID)}
	want, err := c.p.wantGrants(ctx, id)
	if err != nil {
		return obs, err
	}
	if st.roles, err = c.p.assignments(ctx, deref(st.mi.Properties.PrincipalID), scopes(want)...); err != nil {
		return obs, err
	}
	var drift []string
	if !sameGrants(st.roles, want) {
		drift = append(drift, "role assignments")
	}
	problem := workloadIdentityProblem(st.cluster, id)
	if problem == "" && !ficMatches(st.fic, issuer(st.cluster), id) {
		drift = append(drift, "federated credential")
	}
	obs.UpToDate = len(drift) == 0
	switch {
	case !obs.UpToDate:
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	case problem != "":
		obs.Message = problem
	default:
		obs.Ready = true
	}
	return obs, nil
}

func (c *identities) Create(ctx context.Context, id *v1alpha1.Identity) error {
	return c.ensure(ctx, id)
}

func (c *identities) Update(ctx context.Context, id *v1alpha1.Identity) error {
	return c.ensure(ctx, id)
}

func (c *identities) ensure(ctx context.Context, id *v1alpha1.Identity) error {
	cluster, err := c.p.clusterFor(ctx, id.Spec.ClusterRef.Name)
	if err != nil {
		return err
	}
	if msg := workloadIdentityProblem(cluster, id); msg != "" {
		return fmt.Errorf("%s", msg)
	}
	want, err := c.p.wantGrants(ctx, id)
	if err != nil {
		return err
	}
	name := identityName(id)
	mi, err := c.p.ensureIdentity(ctx, name, c.p.regionOf(id), id, id.Spec.ClusterRef.Name)
	if err != nil {
		return err
	}
	rg := c.p.resourceGroup
	fic, err := c.p.msi.GetFederatedCredential(ctx, rg, name, federatedCredentialName)
	if err != nil && !isNotFound(err) {
		return fmt.Errorf("federated credential of managed identity %s: %w", name, err)
	}
	if err != nil || !ficMatches(fic, issuer(cluster), id) {
		if err := c.p.msi.PutFederatedCredential(ctx, rg, name, federatedCredentialName, armmsi.FederatedIdentityCredential{
			Properties: &armmsi.FederatedIdentityCredentialProperties{
				Issuer:    new(issuer(cluster)),
				Subject:   new(subject(id)),
				Audiences: []*string{new(tokenAudience)},
			},
		}); err != nil {
			return fmt.Errorf("federate managed identity %s with %s: %w", name, subject(id), err)
		}
	}
	return c.p.setRoles(ctx, deref(mi.Properties.PrincipalID), want, specScopes(id)...)
}

// Delete removes the managed identity's role assignments, then the
// identity, which takes its federated credential with it.
func (c *identities) Delete(ctx context.Context, id *v1alpha1.Identity) error {
	mi, err := c.p.observeIdentity(ctx, identityName(id), id)
	if err != nil {
		return err
	}
	return c.p.deleteIdentity(ctx, mi, specScopes(id)...)
}

// specScopes are the scopes the spec grants roles at, without resolving
// the roles: what Delete needs to find the assignments.
func specScopes(id *v1alpha1.Identity) []string {
	if id.Spec.Azure == nil {
		return nil
	}
	var out []string
	for _, ra := range id.Spec.Azure.RoleAssignments {
		if s := strings.TrimSuffix(ra.Scope, "/"); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func (c *identities) load(ctx context.Context, id *v1alpha1.Identity) (*identityState, error) {
	st := &identityState{}
	name := identityName(id)
	var err error
	if st.mi, err = c.p.observeIdentity(ctx, name, id); err != nil || st.mi == nil {
		return st, err
	}
	fic, err := c.p.msi.GetFederatedCredential(ctx, c.p.resourceGroup, name, federatedCredentialName)
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("federated credential of managed identity %s: %w", name, err)
	default:
		st.fic = fic
	}
	if st.cluster, err = c.p.clusterFor(ctx, id.Spec.ClusterRef.Name); err != nil {
		return nil, err
	}
	return st, nil
}

// wantGrants resolves the spec's role assignments. An assignment without
// a scope is on the resource group.
func (p *Provider) wantGrants(ctx context.Context, id *v1alpha1.Identity) ([]grant, error) {
	if id.Spec.Azure == nil {
		return nil, nil
	}
	var out []grant
	for _, ra := range id.Spec.Azure.RoleAssignments {
		scope := strings.TrimSuffix(ra.Scope, "/")
		if scope == "" {
			scope = p.groupID()
		}
		if !p.inSubscription(scope) {
			return nil, fmt.Errorf("identity %s: scope %s is outside subscription %s; crucible only grants roles in its own subscription",
				id.Name, scope, p.subscription)
		}
		role, err := p.resolveRole(ctx, ra.Role, scope)
		if err != nil {
			return nil, fmt.Errorf("identity %s: %w", id.Name, err)
		}
		if g := (grant{scope: scope, role: role}); !slices.ContainsFunc(out, func(o grant) bool { return o.key() == g.key() }) {
			out = append(out, g)
		}
	}
	return out, nil
}

// subject is the ServiceAccount's subject in its cluster's tokens.
func subject(id *v1alpha1.Identity) string {
	return "system:serviceaccount:" + id.Spec.ServiceAccount.Namespace + ":" + id.Spec.ServiceAccount.Name
}

func issuer(mc *armcontainerservice.ManagedCluster) string {
	if mc == nil || mc.Properties.OidcIssuerProfile == nil {
		return ""
	}
	return deref(mc.Properties.OidcIssuerProfile.IssuerURL)
}

func ficMatches(fic *armmsi.FederatedIdentityCredential, iss string, id *v1alpha1.Identity) bool {
	if fic == nil || fic.Properties == nil {
		return false
	}
	var aud []string
	for _, a := range fic.Properties.Audiences {
		aud = append(aud, deref(a))
	}
	return deref(fic.Properties.Issuer) == iss && deref(fic.Properties.Subject) == subject(id) &&
		slices.Equal(aud, []string{tokenAudience})
}

// workloadIdentityProblem says why the Identity's ServiceAccount can't use
// its managed identity yet, or "".
func workloadIdentityProblem(mc *armcontainerservice.ManagedCluster, id *v1alpha1.Identity) string {
	switch {
	case mc == nil:
		return fmt.Sprintf("AKS cluster %s does not exist", id.Spec.ClusterRef.Name)
	case !workloadIdentityOn(mc) || issuer(mc) == "":
		return fmt.Sprintf("AKS cluster %s does not have workload identity on", id.Spec.ClusterRef.Name)
	}
	return ""
}

// --- managed identities ---

// observeIdentity returns the managed identity called name, or nil,
// refusing one that crucible didn't make for obj.
func (p *Provider) observeIdentity(ctx context.Context, name string, obj v1alpha1.Managed) (*armmsi.Identity, error) {
	mi, err := p.msi.GetIdentity(ctx, p.resourceGroup, name)
	switch {
	case isNotFound(err):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("managed identity %s: %w", name, err)
	case !owns(mi.Tags, obj):
		return nil, errNotOurs("managed identity", name, obj)
	}
	if mi.Properties == nil {
		mi.Properties = &armmsi.UserAssignedIdentityProperties{}
	}
	return mi, nil
}

// ensureIdentity creates the managed identity called name for obj if it
// doesn't exist, and returns it.
func (p *Provider) ensureIdentity(ctx context.Context, name, region string, obj v1alpha1.Managed, cluster string) (*armmsi.Identity, error) {
	mi, err := p.observeIdentity(ctx, name, obj)
	if err != nil || mi != nil {
		return mi, err
	}
	mi, err = p.msi.PutIdentity(ctx, p.resourceGroup, name, armmsi.Identity{
		Location: &region,
		Tags:     tags(obj, cluster),
	})
	if err != nil {
		return nil, fmt.Errorf("create managed identity %s: %w", name, err)
	}
	if mi.Properties == nil {
		mi.Properties = &armmsi.UserAssignedIdentityProperties{}
	}
	return mi, nil
}

// deleteIdentity removes a managed identity's role assignments, as seen
// from the resource group and scopes, then the identity. Deleting the
// identity alone would leave its assignments behind, pointing at a
// principal that no longer exists.
func (p *Provider) deleteIdentity(ctx context.Context, mi *armmsi.Identity, scopes ...string) error {
	if mi == nil {
		return nil
	}
	if err := p.setRoles(ctx, deref(mi.Properties.PrincipalID), nil, scopes...); err != nil {
		return err
	}
	if err := p.msi.DeleteIdentity(ctx, p.resourceGroup, deref(mi.Name)); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete managed identity %s: %w", deref(mi.Name), err)
	}
	return nil
}
