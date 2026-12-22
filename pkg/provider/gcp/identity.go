package gcp

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"google.golang.org/api/container/v1"
	"google.golang.org/api/iam/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	// workloadIdentityUser lets a Kubernetes ServiceAccount impersonate a
	// Google service account.
	workloadIdentityUser = "roles/iam.workloadIdentityUser"
	// annotationGSA tells GKE's metadata server which Google service
	// account a ServiceAccount's pods get credentials for.
	annotationGSA = "iam.gke.io/gcp-service-account"
)

// identities manages an Identity as project roles granted directly to the
// ServiceAccount's principal in Workload Identity Federation for GKE.
// There's no Google service account to impersonate and no annotation on
// the ServiceAccount: the GKE metadata server hands the pod a federated
// token for its own principal.
//
// The principal isn't a resource anyone creates. It is named by the
// project's workload pool and the ServiceAccount's namespace and name, so
// it is the same in every cluster in the project. That is why a cluster
// should have a project of its own: an Identity in one cluster would
// otherwise grant its roles to the same ServiceAccount in every other.
//
// A few Google APIs don't accept federated principals. For those, an
// Identity with spec.gcp.googleServiceAccount gets a Google service
// account of its own, which holds the roles instead; the principal may
// only impersonate it (roles/iam.workloadIdentityUser on that account),
// and the ServiceAccount is annotated with its email, which the metadata
// server reads.
type identities struct{ p *Provider }

// principal is the ServiceAccount's Workload Identity principal.
func (p *Provider) principal(id *v1alpha1.Identity) string {
	return fmt.Sprintf("principal://iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/subject/ns/%s/sa/%s",
		p.projectNumber, p.workloadPool(), id.Spec.ServiceAccount.Namespace, id.Spec.ServiceAccount.Name)
}

// impersonator is the member that may impersonate the Identity's Google
// service account: the ServiceAccount, in the form Workload Identity for
// GKE documents for roles/iam.workloadIdentityUser.
func (p *Provider) impersonator(id *v1alpha1.Identity) string {
	return fmt.Sprintf("serviceAccount:%s[%s/%s]", p.workloadPool(), id.Spec.ServiceAccount.Namespace, id.Spec.ServiceAccount.Name)
}

// identityServiceAccountID is the account ID of an Identity's Google
// service account.
func identityServiceAccountID(id *v1alpha1.Identity) string {
	return fitName("crucible-id-"+id.Name, 30)
}

func wantsGSA(id *v1alpha1.Identity) bool {
	return id.Spec.GCP != nil && id.Spec.GCP.GoogleServiceAccount
}

// wantRoles are the roles the spec grants, sorted.
func wantRoles(id *v1alpha1.Identity) []string {
	if id.Spec.GCP == nil {
		return nil
	}
	roles := slices.Clone(id.Spec.GCP.Roles)
	slices.Sort(roles)
	return slices.Compact(roles)
}

type identityState struct {
	// principalRoles are the principal's own project roles.
	principalRoles []string
	gsa            *iam.ServiceAccount
	// gsaRoles are the Google service account's project roles, and
	// impersonators the members allowed to impersonate it.
	gsaRoles      []string
	impersonators []string
}

func (c *identities) load(ctx context.Context, id *v1alpha1.Identity) (*identityState, error) {
	st := &identityState{}
	var err error
	if st.principalRoles, err = c.p.grantedRoles(ctx, c.p.principal(id)); err != nil {
		return nil, err
	}
	st.gsa, err = c.p.observeServiceAccount(ctx, identityServiceAccountID(id), id)
	if err != nil && !wantsGSA(id) && errorCode(err) == 0 {
		// Someone else's account of that name: this Identity, wanting
		// none, has nothing to do with it.
		st.gsa, err = nil, nil
	}
	if err != nil || st.gsa == nil {
		return st, err
	}
	if st.gsaRoles, err = c.p.grantedRoles(ctx, "serviceAccount:"+st.gsa.Email); err != nil {
		return nil, err
	}
	pol, err := c.p.iam.GetServiceAccountPolicy(ctx, c.p.serviceAccountPath(identityServiceAccountID(id)))
	if err != nil {
		return nil, fmt.Errorf("service account %s IAM policy: %w", st.gsa.Email, err)
	}
	st.impersonators = bindingMembers(pol, workloadIdentityUser)
	return st, nil
}

// Observe reports the Identity as existing once its principal holds any
// role on the project, or its Google service account exists.
func (c *identities) Observe(ctx context.Context, id *v1alpha1.Identity) (provider.Observation, error) {
	st, err := c.load(ctx, id)
	if err != nil {
		return provider.Observation{}, err
	}
	id.Status.Principal = c.p.principal(id)
	id.Status.ServiceAccountAnnotations = nil
	if wantsGSA(id) {
		id.Status.Principal = c.p.serviceAccountEmail(identityServiceAccountID(id))
		id.Status.ServiceAccountAnnotations = map[string]string{annotationGSA: id.Status.Principal}
	}
	if len(st.principalRoles) == 0 && st.gsa == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true, ExternalID: id.Status.Principal}
	if drift := c.drift(id, st); len(drift) > 0 {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
		return obs, nil
	}
	obs.UpToDate = true
	cluster, err := c.p.clusterFor(ctx, c.p.regionOf(id), id.Spec.ClusterRef.Name)
	if err != nil {
		return obs, err
	}
	if msg := workloadIdentityProblem(c.p, cluster, id); msg != "" {
		obs.Message = msg
		return obs, nil
	}
	obs.Ready = true
	return obs, nil
}

func (c *identities) drift(id *v1alpha1.Identity, st *identityState) []string {
	want := wantRoles(id)
	if !wantsGSA(id) {
		var d []string
		if !sameSet(st.principalRoles, want) {
			d = append(d, fmt.Sprintf("principal has roles %v, want %v", st.principalRoles, want))
		}
		if st.gsa != nil {
			d = append(d, "Google service account "+st.gsa.Email+" not deleted yet")
		}
		return d
	}
	if st.gsa == nil {
		return []string{"Google service account missing"}
	}
	var d []string
	if !sameSet(st.gsaRoles, want) {
		d = append(d, fmt.Sprintf("Google service account has roles %v, want %v", st.gsaRoles, want))
	}
	if !slices.Equal(st.impersonators, []string{c.p.impersonator(id)}) {
		d = append(d, fmt.Sprintf("%s on the Google service account is %v, want %s",
			workloadIdentityUser, st.impersonators, c.p.impersonator(id)))
	}
	if len(st.principalRoles) > 0 {
		d = append(d, fmt.Sprintf("principal still has roles %v of its own", st.principalRoles))
	}
	return d
}

func (c *identities) Create(ctx context.Context, id *v1alpha1.Identity) error {
	return c.ensure(ctx, id)
}

func (c *identities) Update(ctx context.Context, id *v1alpha1.Identity) error {
	return c.ensure(ctx, id)
}

func (c *identities) ensure(ctx context.Context, id *v1alpha1.Identity) error {
	want := wantRoles(id)
	if len(want) == 0 {
		return fmt.Errorf("identity %s grants nothing on GCP: set spec.gcp.roles", id.Name)
	}
	cluster, err := c.p.clusterFor(ctx, c.p.regionOf(id), id.Spec.ClusterRef.Name)
	if err != nil {
		return err
	}
	if msg := workloadIdentityProblem(c.p, cluster, id); msg != "" {
		return fmt.Errorf("%s", msg)
	}
	if !wantsGSA(id) {
		if err := c.p.setRoles(ctx, c.p.principal(id), want); err != nil {
			return err
		}
		// Back from a Google service account: the principal holds the
		// roles again, so the account can go.
		st, err := c.load(ctx, id)
		if err != nil || st.gsa == nil {
			return err
		}
		return c.p.deleteServiceAccount(ctx, identityServiceAccountID(id), id)
	}

	sa, err := c.p.ensureServiceAccount(ctx, identityServiceAccountID(id),
		"crucible Identity "+id.Name, id, id.Spec.ClusterRef.Name)
	if err != nil {
		return err
	}
	if err := c.p.setRoles(ctx, "serviceAccount:"+sa.Email, want); err != nil {
		return err
	}
	if err := c.p.setImpersonators(ctx, identityServiceAccountID(id), []string{c.p.impersonator(id)}); err != nil {
		return err
	}
	// The principal's own roles would still apply beside the account's.
	return c.p.setRoles(ctx, c.p.principal(id), nil)
}

// Delete removes every unconditional project role from the principal, and
// deletes the Identity's Google service account, if it has one, with its
// roles.
func (c *identities) Delete(ctx context.Context, id *v1alpha1.Identity) error {
	if err := c.p.setRoles(ctx, c.p.principal(id), nil); err != nil {
		return err
	}
	st, err := c.load(ctx, id)
	if err != nil || st.gsa == nil {
		return err
	}
	return c.p.deleteServiceAccount(ctx, identityServiceAccountID(id), id)
}

// setImpersonators makes the members allowed to impersonate a service
// account crucible made exactly members. The account is crucible's, so
// its grants of roles/iam.workloadIdentityUser are too.
func (p *Provider) setImpersonators(ctx context.Context, accountID string, members []string) error {
	const attempts = 5
	name := p.serviceAccountPath(accountID)
	for i := 0; ; i++ {
		pol, err := p.iam.GetServiceAccountPolicy(ctx, name)
		if err != nil {
			return fmt.Errorf("service account %s IAM policy: %w", accountID, err)
		}
		if !setRoleMembers(pol, workloadIdentityUser, members) {
			return nil
		}
		err = retryPropagation(ctx, func() error { return p.iam.SetServiceAccountPolicy(ctx, name, pol) })
		if err == nil {
			return nil
		}
		if !isConflict(err) || i == attempts-1 {
			return fmt.Errorf("let %v impersonate service account %s: %w", members, accountID, err)
		}
	}
}

// workloadIdentityProblem says why the Identity's ServiceAccount can't use
// its principal yet, or "".
func workloadIdentityProblem(p *Provider, cluster *container.Cluster, id *v1alpha1.Identity) string {
	switch {
	case cluster == nil:
		return fmt.Sprintf("GKE cluster %s does not exist", id.Spec.ClusterRef.Name)
	case cluster.WorkloadIdentityConfig == nil || cluster.WorkloadIdentityConfig.WorkloadPool != p.workloadPool():
		return fmt.Sprintf("GKE cluster %s does not have Workload Identity on", id.Spec.ClusterRef.Name)
	}
	return ""
}
