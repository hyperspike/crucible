package digitalocean

import (
	"context"

	"github.com/digitalocean/godo"
)

// The DigitalOcean API calls the provider makes, as interfaces, so tests
// can stand in for DigitalOcean. sdkAPI adapts godo's client to them.

// networkAPI is VPCs and VPC NAT gateways. Both are created
// synchronously: a VPC is usable as soon as it exists, and a NAT
// gateway's state says when it's active.
type networkAPI interface {
	ListVPCs(ctx context.Context) ([]*godo.VPC, error)
	GetVPC(ctx context.Context, id string) (*godo.VPC, error)
	CreateVPC(ctx context.Context, req *godo.VPCCreateRequest) (*godo.VPC, error)
	DeleteVPC(ctx context.Context, id string) error

	// ListNATGateways lists the NAT gateways in a region.
	ListNATGateways(ctx context.Context, region string) ([]*godo.VPCNATGateway, error)
	CreateNATGateway(ctx context.Context, req *godo.VPCNATGatewayRequest) (*godo.VPCNATGateway, error)
	DeleteNATGateway(ctx context.Context, id string) error
}

// doksAPI is DigitalOcean Kubernetes. Its mutating calls return once DOKS
// has accepted them; the cluster's and nodes' states say when they're
// done.
type doksAPI interface {
	ListClusters(ctx context.Context) ([]*godo.KubernetesCluster, error)
	GetCluster(ctx context.Context, id string) (*godo.KubernetesCluster, error)
	CreateCluster(ctx context.Context, req *godo.KubernetesClusterCreateRequest) (*godo.KubernetesCluster, error)
	UpdateCluster(ctx context.Context, id string, req *godo.KubernetesClusterUpdateRequest) error
	UpgradeCluster(ctx context.Context, id, versionSlug string) error
	DeleteCluster(ctx context.Context, id string) error
	// Versions are the releases new clusters can run.
	Versions(ctx context.Context) ([]*godo.KubernetesVersion, error)
	// Upgrades are the releases a cluster can be upgraded to.
	Upgrades(ctx context.Context, id string) ([]*godo.KubernetesVersion, error)
	// Credentials are short-lived credentials for the cluster's API
	// server, as whoever calls the DigitalOcean API.
	Credentials(ctx context.Context, id string, expirySeconds int) (*godo.KubernetesClusterCredentials, error)

	ListNodePools(ctx context.Context, clusterID string) ([]*godo.KubernetesNodePool, error)
	CreateNodePool(ctx context.Context, clusterID string, req *godo.KubernetesNodePoolCreateRequest) (*godo.KubernetesNodePool, error)
	UpdateNodePool(ctx context.Context, clusterID, poolID string, req *godo.KubernetesNodePoolUpdateRequest) error
	DeleteNodePool(ctx context.Context, clusterID, poolID string) error
}

// sdkAPI is networkAPI and doksAPI over godo.
type sdkAPI struct{ c *godo.Client }

var (
	_ networkAPI = sdkAPI{}
	_ doksAPI    = sdkAPI{}
)

// pageSize is the most DigitalOcean returns in one page.
const pageSize = 200

// listAll gathers every page of a godo list call.
func listAll[T any](list func(opt godo.ListOptions) ([]T, *godo.Response, error)) ([]T, error) {
	var out []T
	opt := godo.ListOptions{Page: 1, PerPage: pageSize}
	for {
		items, resp, err := list(opt)
		if err != nil {
			return nil, err
		}
		out = append(out, items...)
		if resp == nil || resp.Links == nil || resp.Links.IsLastPage() {
			return out, nil
		}
		page, err := resp.Links.CurrentPage()
		if err != nil {
			return nil, err
		}
		opt.Page = page + 1
	}
}

func (a sdkAPI) ListVPCs(ctx context.Context) ([]*godo.VPC, error) {
	return listAll(func(opt godo.ListOptions) ([]*godo.VPC, *godo.Response, error) {
		return a.c.VPCs.List(ctx, &opt)
	})
}

func (a sdkAPI) GetVPC(ctx context.Context, id string) (*godo.VPC, error) {
	v, _, err := a.c.VPCs.Get(ctx, id)
	return v, err
}

func (a sdkAPI) CreateVPC(ctx context.Context, req *godo.VPCCreateRequest) (*godo.VPC, error) {
	v, _, err := a.c.VPCs.Create(ctx, req)
	return v, err
}

func (a sdkAPI) DeleteVPC(ctx context.Context, id string) error {
	_, err := a.c.VPCs.Delete(ctx, id)
	return err
}

func (a sdkAPI) ListNATGateways(ctx context.Context, region string) ([]*godo.VPCNATGateway, error) {
	return listAll(func(opt godo.ListOptions) ([]*godo.VPCNATGateway, *godo.Response, error) {
		return a.c.VPCNATGateways.List(ctx, &godo.VPCNATGatewaysListOptions{ListOptions: opt, Region: []string{region}})
	})
}

func (a sdkAPI) CreateNATGateway(ctx context.Context, req *godo.VPCNATGatewayRequest) (*godo.VPCNATGateway, error) {
	g, _, err := a.c.VPCNATGateways.Create(ctx, req)
	return g, err
}

func (a sdkAPI) DeleteNATGateway(ctx context.Context, id string) error {
	_, err := a.c.VPCNATGateways.Delete(ctx, id)
	return err
}

func (a sdkAPI) ListClusters(ctx context.Context) ([]*godo.KubernetesCluster, error) {
	return listAll(func(opt godo.ListOptions) ([]*godo.KubernetesCluster, *godo.Response, error) {
		return a.c.Kubernetes.List(ctx, &opt)
	})
}

func (a sdkAPI) GetCluster(ctx context.Context, id string) (*godo.KubernetesCluster, error) {
	c, _, err := a.c.Kubernetes.Get(ctx, id)
	return c, err
}

func (a sdkAPI) CreateCluster(ctx context.Context, req *godo.KubernetesClusterCreateRequest) (*godo.KubernetesCluster, error) {
	c, _, err := a.c.Kubernetes.Create(ctx, req)
	return c, err
}

func (a sdkAPI) UpdateCluster(ctx context.Context, id string, req *godo.KubernetesClusterUpdateRequest) error {
	_, _, err := a.c.Kubernetes.Update(ctx, id, req)
	return err
}

func (a sdkAPI) UpgradeCluster(ctx context.Context, id, versionSlug string) error {
	_, err := a.c.Kubernetes.Upgrade(ctx, id, &godo.KubernetesClusterUpgradeRequest{VersionSlug: versionSlug})
	return err
}

func (a sdkAPI) DeleteCluster(ctx context.Context, id string) error {
	_, err := a.c.Kubernetes.Delete(ctx, id)
	return err
}

func (a sdkAPI) Versions(ctx context.Context) ([]*godo.KubernetesVersion, error) {
	o, _, err := a.c.Kubernetes.GetOptions(ctx)
	if err != nil {
		return nil, err
	}
	return o.Versions, nil
}

func (a sdkAPI) Upgrades(ctx context.Context, id string) ([]*godo.KubernetesVersion, error) {
	v, _, err := a.c.Kubernetes.GetUpgrades(ctx, id)
	return v, err
}

func (a sdkAPI) Credentials(ctx context.Context, id string, expirySeconds int) (*godo.KubernetesClusterCredentials, error) {
	c, _, err := a.c.Kubernetes.GetCredentials(ctx, id, &godo.KubernetesClusterCredentialsGetRequest{ExpirySeconds: &expirySeconds})
	return c, err
}

func (a sdkAPI) ListNodePools(ctx context.Context, clusterID string) ([]*godo.KubernetesNodePool, error) {
	return listAll(func(opt godo.ListOptions) ([]*godo.KubernetesNodePool, *godo.Response, error) {
		return a.c.Kubernetes.ListNodePools(ctx, clusterID, &opt)
	})
}

func (a sdkAPI) CreateNodePool(ctx context.Context, clusterID string, req *godo.KubernetesNodePoolCreateRequest) (*godo.KubernetesNodePool, error) {
	p, _, err := a.c.Kubernetes.CreateNodePool(ctx, clusterID, req)
	return p, err
}

func (a sdkAPI) UpdateNodePool(ctx context.Context, clusterID, poolID string, req *godo.KubernetesNodePoolUpdateRequest) error {
	_, _, err := a.c.Kubernetes.UpdateNodePool(ctx, clusterID, poolID, req)
	return err
}

func (a sdkAPI) DeleteNodePool(ctx context.Context, clusterID, poolID string) error {
	_, err := a.c.Kubernetes.DeleteNodePool(ctx, clusterID, poolID)
	return err
}
