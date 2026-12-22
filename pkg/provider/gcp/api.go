package gcp

import (
	"context"
	"fmt"
	"time"

	"golang.org/x/oauth2"
	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/container/v1"
	"google.golang.org/api/iam/v1"
	"google.golang.org/api/option"
)

// The Google API calls the provider makes, as interfaces, so tests can
// stand in for Google Cloud. The generated clients are call builders, not
// interfaces, so each is wrapped by a small adapter below.

// computeAPI is Compute Engine. Its mutating calls wait for their
// operation to finish: these are quick, and the next step (a subnet in a
// new network) can't start before they're done.
type computeAPI interface {
	GetNetwork(ctx context.Context, project, name string) (*compute.Network, error)
	InsertNetwork(ctx context.Context, project string, n *compute.Network) error
	DeleteNetwork(ctx context.Context, project, name string) error

	GetSubnetwork(ctx context.Context, project, region, name string) (*compute.Subnetwork, error)
	InsertSubnetwork(ctx context.Context, project, region string, s *compute.Subnetwork) error
	SetPrivateIPGoogleAccess(ctx context.Context, project, region, name string, on bool) error
	DeleteSubnetwork(ctx context.Context, project, region, name string) error

	GetRouter(ctx context.Context, project, region, name string) (*compute.Router, error)
	InsertRouter(ctx context.Context, project, region string, r *compute.Router) error
	PatchRouter(ctx context.Context, project, region, name string, r *compute.Router) error
	DeleteRouter(ctx context.Context, project, region, name string) error

	GetInstanceGroupManager(ctx context.Context, project, zone, name string) (*compute.InstanceGroupManager, error)
}

// containerAPI is GKE. Its mutating calls return once GKE has accepted
// them; clusters and node pools take minutes, and Observe reports their
// progress.
type containerAPI interface {
	GetCluster(ctx context.Context, name string) (*container.Cluster, error)
	CreateCluster(ctx context.Context, parent string, c *container.Cluster) error
	UpdateCluster(ctx context.Context, name string, u *container.ClusterUpdate) error
	DeleteCluster(ctx context.Context, name string) error

	GetNodePool(ctx context.Context, name string) (*container.NodePool, error)
	CreateNodePool(ctx context.Context, parent string, np *container.NodePool) error
	UpdateNodePool(ctx context.Context, name string, req *container.UpdateNodePoolRequest) error
	SetNodePoolAutoscaling(ctx context.Context, name string, a *container.NodePoolAutoscaling) error
	DeleteNodePool(ctx context.Context, name string) error
}

// iamAPI is IAM's service accounts.
type iamAPI interface {
	GetServiceAccount(ctx context.Context, name string) (*iam.ServiceAccount, error)
	CreateServiceAccount(ctx context.Context, project, accountID string, sa *iam.ServiceAccount) (*iam.ServiceAccount, error)
	DeleteServiceAccount(ctx context.Context, name string) error
	// The service account's own IAM policy: who may act as it. It is
	// returned as a project policy, whose format is the same.
	GetServiceAccountPolicy(ctx context.Context, name string) (*crm.Policy, error)
	// SetServiceAccountPolicy fails with 409 if the policy's etag is stale.
	SetServiceAccountPolicy(ctx context.Context, name string, p *crm.Policy) error
}

// projectsAPI is Resource Manager: the project and its IAM policy.
type projectsAPI interface {
	GetProject(ctx context.Context, name string) (*crm.Project, error)
	// GetIAMPolicy returns the project's policy at version 3, so
	// conditional bindings come back intact.
	GetIAMPolicy(ctx context.Context, resource string) (*crm.Policy, error)
	// SetIAMPolicy fails with 409 if the policy's etag is stale.
	SetIAMPolicy(ctx context.Context, resource string, p *crm.Policy) error
}

// newSDKProvider builds a Provider on the real Google APIs.
func newSDKProvider(ctx context.Context, ts oauth2.TokenSource) (*Provider, error) {
	opt := option.WithTokenSource(ts)
	cs, err := compute.NewService(ctx, opt)
	if err != nil {
		return nil, fmt.Errorf("compute client: %w", err)
	}
	gs, err := container.NewService(ctx, opt)
	if err != nil {
		return nil, fmt.Errorf("container client: %w", err)
	}
	is, err := iam.NewService(ctx, opt)
	if err != nil {
		return nil, fmt.Errorf("iam client: %w", err)
	}
	rs, err := crm.NewService(ctx, opt)
	if err != nil {
		return nil, fmt.Errorf("resource manager client: %w", err)
	}
	return &Provider{
		compute:   &sdkCompute{cs},
		container: &sdkContainer{gs.Projects.Locations.Clusters},
		iam:       &sdkIAM{is.Projects.ServiceAccounts},
		projects:  &sdkProjects{rs.Projects},
		tokens:    ts,
	}, nil
}

// --- Compute Engine ---

type sdkCompute struct{ s *compute.Service }

// opTimeout bounds the wait for one Compute Engine operation.
const opTimeout = 5 * time.Minute

// wait blocks until op is done, and returns its error if it failed.
// Operations.Wait itself returns after about two minutes whether or not
// the operation is done, so it's called in a loop.
func (c *sdkCompute) wait(ctx context.Context, project string, op *compute.Operation) error {
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	for op.Status != "DONE" {
		var err error
		switch {
		case op.Zone != "":
			op, err = c.s.ZoneOperations.Wait(project, lastSegment(op.Zone), op.Name).Context(ctx).Do()
		case op.Region != "":
			op, err = c.s.RegionOperations.Wait(project, lastSegment(op.Region), op.Name).Context(ctx).Do()
		default:
			op, err = c.s.GlobalOperations.Wait(project, op.Name).Context(ctx).Do()
		}
		if err != nil {
			return err
		}
	}
	if op.Error != nil && len(op.Error.Errors) > 0 {
		e := op.Error.Errors[0]
		return fmt.Errorf("%s: %s", e.Code, e.Message)
	}
	return nil
}

// lastSegment is the last part of a resource URL: a region URL's region.
func lastSegment(url string) string {
	for i := len(url) - 1; i >= 0; i-- {
		if url[i] == '/' {
			return url[i+1:]
		}
	}
	return url
}

func (c *sdkCompute) GetNetwork(ctx context.Context, project, name string) (*compute.Network, error) {
	return c.s.Networks.Get(project, name).Context(ctx).Do()
}

func (c *sdkCompute) InsertNetwork(ctx context.Context, project string, n *compute.Network) error {
	op, err := c.s.Networks.Insert(project, n).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) DeleteNetwork(ctx context.Context, project, name string) error {
	op, err := c.s.Networks.Delete(project, name).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) GetSubnetwork(ctx context.Context, project, region, name string) (*compute.Subnetwork, error) {
	return c.s.Subnetworks.Get(project, region, name).Context(ctx).Do()
}

func (c *sdkCompute) InsertSubnetwork(ctx context.Context, project, region string, s *compute.Subnetwork) error {
	op, err := c.s.Subnetworks.Insert(project, region, s).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) SetPrivateIPGoogleAccess(ctx context.Context, project, region, name string, on bool) error {
	op, err := c.s.Subnetworks.SetPrivateIpGoogleAccess(project, region, name, &compute.SubnetworksSetPrivateIpGoogleAccessRequest{
		PrivateIpGoogleAccess: on, ForceSendFields: []string{"PrivateIpGoogleAccess"},
	}).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) DeleteSubnetwork(ctx context.Context, project, region, name string) error {
	op, err := c.s.Subnetworks.Delete(project, region, name).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) GetRouter(ctx context.Context, project, region, name string) (*compute.Router, error) {
	return c.s.Routers.Get(project, region, name).Context(ctx).Do()
}

func (c *sdkCompute) InsertRouter(ctx context.Context, project, region string, r *compute.Router) error {
	op, err := c.s.Routers.Insert(project, region, r).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) PatchRouter(ctx context.Context, project, region, name string, r *compute.Router) error {
	op, err := c.s.Routers.Patch(project, region, name, r).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) DeleteRouter(ctx context.Context, project, region, name string) error {
	op, err := c.s.Routers.Delete(project, region, name).Context(ctx).Do()
	if err != nil {
		return err
	}
	return c.wait(ctx, project, op)
}

func (c *sdkCompute) GetInstanceGroupManager(ctx context.Context, project, zone, name string) (*compute.InstanceGroupManager, error) {
	return c.s.InstanceGroupManagers.Get(project, zone, name).Context(ctx).Do()
}

// --- GKE ---

type sdkContainer struct {
	s *container.ProjectsLocationsClustersService
}

func (c *sdkContainer) GetCluster(ctx context.Context, name string) (*container.Cluster, error) {
	return c.s.Get(name).Context(ctx).Do()
}

func (c *sdkContainer) CreateCluster(ctx context.Context, parent string, cl *container.Cluster) error {
	_, err := c.s.Create(parent, &container.CreateClusterRequest{Cluster: cl}).Context(ctx).Do()
	return err
}

func (c *sdkContainer) UpdateCluster(ctx context.Context, name string, u *container.ClusterUpdate) error {
	_, err := c.s.Update(name, &container.UpdateClusterRequest{Update: u}).Context(ctx).Do()
	return err
}

func (c *sdkContainer) DeleteCluster(ctx context.Context, name string) error {
	_, err := c.s.Delete(name).Context(ctx).Do()
	return err
}

func (c *sdkContainer) GetNodePool(ctx context.Context, name string) (*container.NodePool, error) {
	return c.s.NodePools.Get(name).Context(ctx).Do()
}

func (c *sdkContainer) CreateNodePool(ctx context.Context, parent string, np *container.NodePool) error {
	_, err := c.s.NodePools.Create(parent, &container.CreateNodePoolRequest{NodePool: np}).Context(ctx).Do()
	return err
}

func (c *sdkContainer) UpdateNodePool(ctx context.Context, name string, req *container.UpdateNodePoolRequest) error {
	_, err := c.s.NodePools.Update(name, req).Context(ctx).Do()
	return err
}

func (c *sdkContainer) SetNodePoolAutoscaling(ctx context.Context, name string, a *container.NodePoolAutoscaling) error {
	_, err := c.s.NodePools.SetAutoscaling(name, &container.SetNodePoolAutoscalingRequest{Autoscaling: a}).Context(ctx).Do()
	return err
}

func (c *sdkContainer) DeleteNodePool(ctx context.Context, name string) error {
	_, err := c.s.NodePools.Delete(name).Context(ctx).Do()
	return err
}

// --- IAM ---

type sdkIAM struct {
	s *iam.ProjectsServiceAccountsService
}

func (c *sdkIAM) GetServiceAccount(ctx context.Context, name string) (*iam.ServiceAccount, error) {
	return c.s.Get(name).Context(ctx).Do()
}

func (c *sdkIAM) CreateServiceAccount(ctx context.Context, project, accountID string, sa *iam.ServiceAccount) (*iam.ServiceAccount, error) {
	return c.s.Create("projects/"+project, &iam.CreateServiceAccountRequest{AccountId: accountID, ServiceAccount: sa}).Context(ctx).Do()
}

func (c *sdkIAM) DeleteServiceAccount(ctx context.Context, name string) error {
	_, err := c.s.Delete(name).Context(ctx).Do()
	return err
}

func (c *sdkIAM) GetServiceAccountPolicy(ctx context.Context, name string) (*crm.Policy, error) {
	p, err := c.s.GetIamPolicy(name).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	return convertPolicy[crm.Policy](p)
}

func (c *sdkIAM) SetServiceAccountPolicy(ctx context.Context, name string, p *crm.Policy) error {
	pol, err := convertPolicy[iam.Policy](p)
	if err != nil {
		return err
	}
	_, err = c.s.SetIamPolicy(name, &iam.SetIamPolicyRequest{Policy: pol}).Context(ctx).Do()
	return err
}

// --- Resource Manager ---

type sdkProjects struct{ s *crm.ProjectsService }

func (c *sdkProjects) GetProject(ctx context.Context, name string) (*crm.Project, error) {
	return c.s.Get(name).Context(ctx).Do()
}

func (c *sdkProjects) GetIAMPolicy(ctx context.Context, resource string) (*crm.Policy, error) {
	return c.s.GetIamPolicy(resource, &crm.GetIamPolicyRequest{
		Options: &crm.GetPolicyOptions{RequestedPolicyVersion: 3},
	}).Context(ctx).Do()
}

func (c *sdkProjects) SetIAMPolicy(ctx context.Context, resource string, p *crm.Policy) error {
	_, err := c.s.SetIamPolicy(resource, &crm.SetIamPolicyRequest{Policy: p}).Context(ctx).Do()
	return err
}
