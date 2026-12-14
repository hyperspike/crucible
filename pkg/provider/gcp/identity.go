package gcp

import (
	"context"
	"fmt"
	"slices"

	"google.golang.org/api/container/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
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
type identities struct{ p *Provider }

// principal is the ServiceAccount's Workload Identity principal.
func (p *Provider) principal(id *v1alpha1.Identity) string {
	return fmt.Sprintf("principal://iam.googleapis.com/projects/%s/locations/global/workloadIdentityPools/%s/subject/ns/%s/sa/%s",
		p.projectNumber, p.workloadPool(), id.Spec.ServiceAccount.Namespace, id.Spec.ServiceAccount.Name)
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

// Observe reports the Identity as existing once its principal holds any
// role on the project.
func (c *identities) Observe(ctx context.Context, id *v1alpha1.Identity) (provider.Observation, error) {
	member := c.p.principal(id)
	id.Status.Principal = member
	granted, err := c.p.grantedRoles(ctx, member)
	if err != nil {
		return provider.Observation{}, err
	}
	if len(granted) == 0 {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true, ExternalID: member}
	if want := wantRoles(id); !sameSet(granted, want) {
		obs.Message = fmt.Sprintf("out of date: principal has roles %v, want %v", granted, want)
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
	return c.p.setRoles(ctx, c.p.principal(id), want)
}

// Delete removes every unconditional project role from the principal.
func (c *identities) Delete(ctx context.Context, id *v1alpha1.Identity) error {
	return c.p.setRoles(ctx, c.p.principal(id), nil)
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
