package azure

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
)

// Built-in role definitions crucible grants by ID, which is the same in
// every tenant.
const (
	// roleNetworkContributor lets an AKS control plane put nodes and load
	// balancers in the Network's subnet.
	roleNetworkContributor = "4d97b98b-1d4f-4787-a291-c67834d212e7"
	// roleAKSClusterAdmin is "Azure Kubernetes Service RBAC Cluster
	// Admin": cluster-admin through Azure RBAC.
	roleAKSClusterAdmin = "b1ff04bb-8a4e-4dc4-8eb5-8693973ce19b"
)

// grant is one role at one scope: a role assignment, without its name.
type grant struct {
	scope string
	// role is the role definition's GUID.
	role string
}

func (g grant) key() string { return strings.ToLower(g.scope) + "|" + strings.ToLower(g.role) }

func (g grant) String() string { return g.role + " on " + g.scope }

// assignment is a role assignment that exists.
type assignment struct {
	grant
	id string
}

var guid = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// roleGUID is a role definition ID's last segment, its GUID.
func roleGUID(id string) string {
	return strings.ToLower(id[strings.LastIndex(id, "/")+1:])
}

// resolveRole turns an AzureRoleAssignment's role (a name, a GUID or a
// full role definition ID) into the role's GUID.
func (p *Provider) resolveRole(ctx context.Context, role, scope string) (string, error) {
	switch {
	case guid.MatchString(role):
		return strings.ToLower(role), nil
	case strings.HasPrefix(role, "/"):
		if g := roleGUID(role); guid.MatchString(g) {
			return g, nil
		}
		return "", fmt.Errorf("role %q is not a role definition ID", role)
	}
	id, err := p.authz.RoleDefinitionID(ctx, scope, role)
	if err != nil {
		return "", fmt.Errorf("role %q: %w", role, err)
	}
	if id == "" {
		return "", fmt.Errorf("there is no role named %q at %s", role, scope)
	}
	return roleGUID(id), nil
}

// inSubscription reports whether scope is the subscription or something
// in it. crucible manages role assignments there only; one at a
// management group is someone else's to remove.
func (p *Provider) inSubscription(scope string) bool {
	s, sub := strings.ToLower(scope), strings.ToLower(p.subscriptionID())
	return s == sub || strings.HasPrefix(s, sub+"/")
}

// assignments lists the principal's role assignments in the subscription
// that are at, above or below the resource group or one of scopes.
//
// crucible doesn't list the whole subscription: that needs read access to
// all of it, and crucible-operator's roles are usually on its resource
// group. An assignment someone made by hand in an unrelated resource
// group is therefore not seen, and not removed.
func (p *Provider) assignments(ctx context.Context, principalID string, scopes ...string) ([]assignment, error) {
	var out []assignment
	seen := map[string]bool{}
	for _, scope := range append([]string{p.groupID()}, scopes...) {
		if seen[strings.ToLower(scope)] {
			continue
		}
		seen[strings.ToLower(scope)] = true
		ras, err := p.authz.ListRoleAssignments(ctx, scope, principalID)
		if err != nil {
			return nil, fmt.Errorf("role assignments of %s at %s: %w", principalID, scope, err)
		}
		for _, ra := range ras {
			if ra == nil || ra.Properties == nil || !strings.EqualFold(deref(ra.Properties.PrincipalID), principalID) {
				continue
			}
			id, scope := deref(ra.ID), deref(ra.Properties.Scope)
			if !p.inSubscription(scope) || seen[strings.ToLower(id)] {
				continue
			}
			seen[strings.ToLower(id)] = true
			out = append(out, assignment{scope: scope, role: roleGUID(deref(ra.Properties.RoleDefinitionID)), id: id})
		}
	}
	return out, nil
}

// scopes are the scopes of grants, and also, for assignments that
// might be left from an earlier spec.
func scopes(grants []grant, also ...string) []string {
	out := slices.Clone(also)
	for _, g := range grants {
		out = append(out, g.scope)
	}
	return out
}

// sameGrants reports whether the assignments are exactly want.
func sameGrants(have []assignment, want []grant) bool {
	h := make([]string, 0, len(have))
	for _, a := range have {
		h = append(h, a.key())
	}
	w := make([]string, 0, len(want))
	for _, g := range want {
		w = append(w, g.key())
	}
	slices.Sort(h)
	slices.Sort(w)
	return slices.Equal(slices.Compact(h), slices.Compact(w))
}

// setRoles makes the service principal's role assignments exactly want,
// as far as assignments sees them from want's scopes and also. It is for
// crucible's own managed identities: every assignment they hold is
// crucible's to grant or take away.
func (p *Provider) setRoles(ctx context.Context, principalID string, want []grant, also ...string) error {
	have, err := p.assignments(ctx, principalID, scopes(want, also...)...)
	if err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, g := range want {
		wanted[g.key()] = true
		if slices.ContainsFunc(have, func(a assignment) bool { return a.key() == g.key() }) {
			continue
		}
		if err := p.assign(ctx, principalID, g, true); err != nil {
			return err
		}
	}
	for _, a := range have {
		if wanted[a.key()] {
			continue
		}
		if err := p.authz.DeleteRoleAssignment(ctx, a.id); err != nil && !isNotFound(err) {
			return fmt.Errorf("remove role %s from %s: %w", a.grant, principalID, err)
		}
	}
	return nil
}

// assign grants one role. The assignment's name is derived from what it
// grants, so making it twice is harmless.
func (p *Provider) assign(ctx context.Context, principalID string, g grant, servicePrincipal bool) error {
	props := armauthorization.RoleAssignmentProperties{
		PrincipalID:      new(principalID),
		RoleDefinitionID: new(p.subscriptionID() + "/providers/Microsoft.Authorization/roleDefinitions/" + g.role),
	}
	if servicePrincipal {
		// Saying so lets ARM skip looking the principal up in Entra ID,
		// which fails for a few seconds after a managed identity is made.
		props.PrincipalType = new(armauthorization.PrincipalTypeServicePrincipal)
	}
	err := retryPropagation(ctx, func() error {
		return p.authz.CreateRoleAssignment(ctx, g.scope, nameUUID(g.scope, g.role, principalID), props)
	})
	if err != nil && !isConflict(err) {
		return fmt.Errorf("grant %s to %s: %w", g, principalID, err)
	}
	return nil
}
