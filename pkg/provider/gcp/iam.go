package gcp

import (
	"context"
	"fmt"
	"slices"

	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/iam/v1"

	"hyperspike.io/crucible/api/v1alpha1"
)

// --- project role bindings ---
//
// A Cluster's node service account and an Identity's principal each get
// roles on the project. crucible owns a member's unconditional bindings:
// it grants the roles the spec lists and removes the member from every
// other unconditional binding. Conditional bindings are someone else's
// policy, and are left alone.

func (p *Provider) projectResource() string { return "projects/" + p.project }

// grantedRoles lists the roles member holds on the project without a
// condition, sorted.
func (p *Provider) grantedRoles(ctx context.Context, member string) ([]string, error) {
	pol, err := p.projects.GetIAMPolicy(ctx, p.projectResource())
	if err != nil {
		return nil, fmt.Errorf("project %s IAM policy: %w", p.project, err)
	}
	return memberRoles(pol, member), nil
}

// setRoles makes member's unconditional project roles exactly want.
// Policy updates are read-modify-write: a write that loses a race with
// another (another Identity, say) fails on its etag and is tried again.
func (p *Provider) setRoles(ctx context.Context, member string, want []string) error {
	const attempts = 5
	for i := 0; ; i++ {
		pol, err := p.projects.GetIAMPolicy(ctx, p.projectResource())
		if err != nil {
			return fmt.Errorf("project %s IAM policy: %w", p.project, err)
		}
		if !setMemberRoles(pol, member, want) {
			return nil
		}
		err = retryPropagation(ctx, func() error { return p.projects.SetIAMPolicy(ctx, p.projectResource(), pol) })
		if err == nil {
			return nil
		}
		if !isConflict(err) || i == attempts-1 {
			return fmt.Errorf("grant %v to %s on project %s: %w", want, member, p.project, err)
		}
	}
}

// memberRoles lists the roles member holds in pol without a condition,
// sorted.
func memberRoles(pol *crm.Policy, member string) []string {
	var roles []string
	for _, b := range pol.Bindings {
		if b.Condition == nil && slices.Contains(b.Members, member) {
			roles = append(roles, b.Role)
		}
	}
	slices.Sort(roles)
	return slices.Compact(roles)
}

// bindingMembers lists role's unconditional members in pol, sorted.
func bindingMembers(pol *crm.Policy, role string) []string {
	var members []string
	for _, b := range pol.Bindings {
		if b.Role == role && b.Condition == nil {
			members = append(members, b.Members...)
		}
	}
	slices.Sort(members)
	return slices.Compact(members)
}

// setMemberRoles edits pol so member holds exactly want without a
// condition, and reports whether anything changed.
func setMemberRoles(pol *crm.Policy, member string, want []string) bool {
	changed := false
	have := map[string]bool{}
	for _, b := range pol.Bindings {
		if b.Condition != nil || !slices.Contains(b.Members, member) {
			continue
		}
		if slices.Contains(want, b.Role) {
			have[b.Role] = true
			continue
		}
		b.Members = slices.DeleteFunc(b.Members, func(m string) bool { return m == member })
		changed = true
	}
	for _, role := range want {
		if have[role] {
			continue
		}
		have[role] = true
		changed = true
		i := slices.IndexFunc(pol.Bindings, func(b *crm.Binding) bool { return b.Condition == nil && b.Role == role })
		if i < 0 {
			pol.Bindings = append(pol.Bindings, &crm.Binding{Role: role})
			i = len(pol.Bindings) - 1
		}
		pol.Bindings[i].Members = append(pol.Bindings[i].Members, member)
	}
	// A binding with no members is invalid.
	pol.Bindings = slices.DeleteFunc(pol.Bindings, func(b *crm.Binding) bool { return len(b.Members) == 0 })
	if slices.ContainsFunc(pol.Bindings, func(b *crm.Binding) bool { return b.Condition != nil }) {
		// Writing a policy with conditions requires version 3.
		pol.Version = 3
	}
	return changed
}

// --- service accounts ---

func (p *Provider) serviceAccountPath(accountID string) string {
	return "projects/" + p.project + "/serviceAccounts/" + p.serviceAccountEmail(accountID)
}

// observeServiceAccount returns the service account accountID, or nil,
// refusing one that crucible didn't make for obj.
func (p *Provider) observeServiceAccount(ctx context.Context, accountID string, obj v1alpha1.Managed) (*iam.ServiceAccount, error) {
	sa, err := p.iam.GetServiceAccount(ctx, p.serviceAccountPath(accountID))
	if isNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("service account %s: %w", accountID, err)
	}
	if !ownsDescription(sa.Description, obj) {
		return nil, errNotOurs("service account", sa.Email, obj)
	}
	return sa, nil
}

// ensureServiceAccount creates the service account accountID for obj if
// it doesn't exist, and returns it.
func (p *Provider) ensureServiceAccount(ctx context.Context, accountID, displayName string, obj v1alpha1.Managed, cluster string) (*iam.ServiceAccount, error) {
	sa, err := p.observeServiceAccount(ctx, accountID, obj)
	if err != nil || sa != nil {
		return sa, err
	}
	sa, err = p.iam.CreateServiceAccount(ctx, p.project, accountID, &iam.ServiceAccount{
		DisplayName: displayName,
		Description: description(obj, cluster),
	})
	if isConflict(err) {
		// Made by a concurrent or earlier run that didn't get to see it.
		return p.observeServiceAccount(ctx, accountID, obj)
	}
	if err != nil {
		return nil, fmt.Errorf("create service account %s: %w", accountID, err)
	}
	return sa, nil
}

// deleteServiceAccount removes the service account's project roles, then
// the account. Deleting the account alone would leave its bindings behind
// as "deleted:serviceAccount:..." members.
func (p *Provider) deleteServiceAccount(ctx context.Context, accountID string, obj v1alpha1.Managed) error {
	sa, err := p.observeServiceAccount(ctx, accountID, obj)
	if err != nil || sa == nil {
		return err
	}
	if err := p.setRoles(ctx, "serviceAccount:"+sa.Email, nil); err != nil {
		return err
	}
	if err := p.iam.DeleteServiceAccount(ctx, p.serviceAccountPath(accountID)); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete service account %s: %w", sa.Email, err)
	}
	return nil
}
