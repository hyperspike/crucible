package azure

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/authorization/armauthorization/v2"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/containerservice/armcontainerservice/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/msi/armmsi"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v3"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

// The Azure Resource Manager calls the provider makes, as interfaces, so
// tests can stand in for Azure. Each is a small adapter over the SDK's
// clients below.

// groupsAPI is resource groups.
type groupsAPI interface {
	GetGroup(ctx context.Context, name string) (*armresources.ResourceGroup, error)
	CreateGroup(ctx context.Context, name string, g armresources.ResourceGroup) error
	// RegionZones is the availability zones Microsoft.Compute offers
	// virtual machines in, in region, for this subscription. A region
	// without zones has none.
	RegionZones(ctx context.Context, region string) ([]string, error)
}

// networkAPI is Azure networking. Its mutating calls wait for their
// operation: these take seconds, and the next step (a NAT gateway on a
// new public IP) can't start before they're done.
type networkAPI interface {
	GetVNet(ctx context.Context, rg, name string) (*armnetwork.VirtualNetwork, error)
	PutVNet(ctx context.Context, rg, name string, v armnetwork.VirtualNetwork) error
	DeleteVNet(ctx context.Context, rg, name string) error

	GetSubnet(ctx context.Context, rg, vnet, name string) (*armnetwork.Subnet, error)
	PutSubnet(ctx context.Context, rg, vnet, name string, s armnetwork.Subnet) error

	GetNATGateway(ctx context.Context, rg, name string) (*armnetwork.NatGateway, error)
	PutNATGateway(ctx context.Context, rg, name string, g armnetwork.NatGateway) error
	DeleteNATGateway(ctx context.Context, rg, name string) error

	GetPublicIP(ctx context.Context, rg, name string) (*armnetwork.PublicIPAddress, error)
	PutPublicIP(ctx context.Context, rg, name string, ip armnetwork.PublicIPAddress) error
	DeletePublicIP(ctx context.Context, rg, name string) error
}

// aksAPI is AKS. Its mutating calls return once AKS has accepted them;
// clusters and agent pools take minutes, and Observe reports their
// progress through provisioningState.
type aksAPI interface {
	GetCluster(ctx context.Context, rg, name string) (*armcontainerservice.ManagedCluster, error)
	PutCluster(ctx context.Context, rg, name string, mc armcontainerservice.ManagedCluster) error
	DeleteCluster(ctx context.Context, rg, name string) error
	// UserKubeconfig is the cluster's user kubeconfig: its server and
	// certificate authority, with an Entra exec plugin crucible ignores.
	UserKubeconfig(ctx context.Context, rg, name string) ([]byte, error)

	GetAgentPool(ctx context.Context, rg, cluster, name string) (*armcontainerservice.AgentPool, error)
	ListAgentPools(ctx context.Context, rg, cluster string) ([]*armcontainerservice.AgentPool, error)
	PutAgentPool(ctx context.Context, rg, cluster, name string, ap armcontainerservice.AgentPool) error
	DeleteAgentPool(ctx context.Context, rg, cluster, name string) error
}

// msiAPI is managed identities and their federated credentials. These
// calls are synchronous in ARM.
type msiAPI interface {
	GetIdentity(ctx context.Context, rg, name string) (*armmsi.Identity, error)
	PutIdentity(ctx context.Context, rg, name string, id armmsi.Identity) (*armmsi.Identity, error)
	DeleteIdentity(ctx context.Context, rg, name string) error

	GetFederatedCredential(ctx context.Context, rg, identity, name string) (*armmsi.FederatedIdentityCredential, error)
	PutFederatedCredential(ctx context.Context, rg, identity, name string, c armmsi.FederatedIdentityCredential) error
	DeleteFederatedCredential(ctx context.Context, rg, identity, name string) error
}

// authzAPI is Azure RBAC.
type authzAPI interface {
	// ListRoleAssignments lists the principal's role assignments at, above
	// or below scope.
	ListRoleAssignments(ctx context.Context, scope, principalID string) ([]*armauthorization.RoleAssignment, error)
	CreateRoleAssignment(ctx context.Context, scope, name string, p armauthorization.RoleAssignmentProperties) error
	DeleteRoleAssignment(ctx context.Context, id string) error
	// RoleDefinitionID finds a role by its name, as seen from scope. It
	// returns "" if there is none.
	RoleDefinitionID(ctx context.Context, scope, roleName string) (string, error)
}

// tokenAPI makes Entra access tokens: the caller's own, for Kubeconfig.
type tokenAPI = azcore.TokenCredential

// probeFunc checks that kubeconfig's credentials may act on the cluster,
// and returns an error until they may.
type probeFunc func(ctx context.Context, kubeconfig []byte) error

// newSDKProvider builds a Provider on the real Azure APIs.
func newSDKProvider(subscription string, cred azcore.TokenCredential) (*Provider, error) {
	rg, err := armresources.NewResourceGroupsClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("resource groups client: %w", err)
	}
	nf, err := armnetwork.NewClientFactory(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("network client: %w", err)
	}
	mc, err := armcontainerservice.NewManagedClustersClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("AKS client: %w", err)
	}
	ap, err := armcontainerservice.NewAgentPoolsClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("AKS agent pools client: %w", err)
	}
	ids, err := armmsi.NewUserAssignedIdentitiesClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("managed identity client: %w", err)
	}
	fics, err := armmsi.NewFederatedIdentityCredentialsClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("federated credentials client: %w", err)
	}
	ras, err := armauthorization.NewRoleAssignmentsClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("role assignments client: %w", err)
	}
	rds, err := armauthorization.NewRoleDefinitionsClient(cred, nil)
	if err != nil {
		return nil, fmt.Errorf("role definitions client: %w", err)
	}
	providers, err := armresources.NewProvidersClient(subscription, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("resource providers client: %w", err)
	}
	return &Provider{
		groups: &sdkGroups{c: rg, providers: providers},
		network: &sdkNetwork{
			vnets: nf.NewVirtualNetworksClient(), subnets: nf.NewSubnetsClient(),
			nats: nf.NewNatGatewaysClient(), ips: nf.NewPublicIPAddressesClient(),
		},
		aks:      &sdkAKS{clusters: mc, pools: ap},
		msi:      &sdkMSI{ids: ids, fics: fics},
		authz:    &sdkAuthz{assignments: ras, definitions: rds},
		tokens:   cred,
		apiProbe: probeAPI,
	}, nil
}

// --- resource groups ---

type sdkGroups struct {
	c         *armresources.ResourceGroupsClient
	providers *armresources.ProvidersClient
}

func (g *sdkGroups) GetGroup(ctx context.Context, name string) (*armresources.ResourceGroup, error) {
	r, err := g.c.Get(ctx, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.ResourceGroup, nil
}

func (g *sdkGroups) CreateGroup(ctx context.Context, name string, rg armresources.ResourceGroup) error {
	_, err := g.c.CreateOrUpdate(ctx, name, rg, nil)
	return err
}

func (g *sdkGroups) RegionZones(ctx context.Context, region string) ([]string, error) {
	// Microsoft.Compute's virtualMachines zone mappings are this
	// subscription's logical zones in each region (the mapping to physical
	// zones differs between subscriptions, which is why it's asked here).
	r, err := g.providers.Get(ctx, "Microsoft.Compute", nil)
	if err != nil {
		return nil, err
	}
	for _, rt := range r.ResourceTypes {
		if rt == nil || !strings.EqualFold(deref(rt.ResourceType), "virtualMachines") {
			continue
		}
		for _, m := range rt.ZoneMappings {
			if m != nil && normalRegion(deref(m.Location)) == normalRegion(region) {
				return zoneStrings(m.Zones), nil
			}
		}
	}
	return nil, nil
}

// --- networking ---

type sdkNetwork struct {
	vnets   *armnetwork.VirtualNetworksClient
	subnets *armnetwork.SubnetsClient
	nats    *armnetwork.NatGatewaysClient
	ips     *armnetwork.PublicIPAddressesClient
}

// opTimeout bounds the wait for one networking operation.
const opTimeout = 5 * time.Minute

// wait polls a long-running operation until it's done.
func wait[T any](ctx context.Context, p *runtime.Poller[T], err error) error {
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	_, err = p.PollUntilDone(ctx, &runtime.PollUntilDoneOptions{Frequency: 2 * time.Second})
	return err
}

func (n *sdkNetwork) GetVNet(ctx context.Context, rg, name string) (*armnetwork.VirtualNetwork, error) {
	r, err := n.vnets.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.VirtualNetwork, nil
}

func (n *sdkNetwork) PutVNet(ctx context.Context, rg, name string, v armnetwork.VirtualNetwork) error {
	p, err := n.vnets.BeginCreateOrUpdate(ctx, rg, name, v, nil)
	return wait(ctx, p, err)
}

func (n *sdkNetwork) DeleteVNet(ctx context.Context, rg, name string) error {
	p, err := n.vnets.BeginDelete(ctx, rg, name, nil)
	return wait(ctx, p, err)
}

func (n *sdkNetwork) GetSubnet(ctx context.Context, rg, vnet, name string) (*armnetwork.Subnet, error) {
	r, err := n.subnets.Get(ctx, rg, vnet, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.Subnet, nil
}

func (n *sdkNetwork) PutSubnet(ctx context.Context, rg, vnet, name string, s armnetwork.Subnet) error {
	p, err := n.subnets.BeginCreateOrUpdate(ctx, rg, vnet, name, s, nil)
	return wait(ctx, p, err)
}

func (n *sdkNetwork) GetNATGateway(ctx context.Context, rg, name string) (*armnetwork.NatGateway, error) {
	r, err := n.nats.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.NatGateway, nil
}

func (n *sdkNetwork) PutNATGateway(ctx context.Context, rg, name string, g armnetwork.NatGateway) error {
	p, err := n.nats.BeginCreateOrUpdate(ctx, rg, name, g, nil)
	return wait(ctx, p, err)
}

func (n *sdkNetwork) DeleteNATGateway(ctx context.Context, rg, name string) error {
	p, err := n.nats.BeginDelete(ctx, rg, name, nil)
	return wait(ctx, p, err)
}

func (n *sdkNetwork) GetPublicIP(ctx context.Context, rg, name string) (*armnetwork.PublicIPAddress, error) {
	r, err := n.ips.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.PublicIPAddress, nil
}

func (n *sdkNetwork) PutPublicIP(ctx context.Context, rg, name string, ip armnetwork.PublicIPAddress) error {
	p, err := n.ips.BeginCreateOrUpdate(ctx, rg, name, ip, nil)
	return wait(ctx, p, err)
}

func (n *sdkNetwork) DeletePublicIP(ctx context.Context, rg, name string) error {
	p, err := n.ips.BeginDelete(ctx, rg, name, nil)
	return wait(ctx, p, err)
}

// --- AKS ---

type sdkAKS struct {
	clusters *armcontainerservice.ManagedClustersClient
	pools    *armcontainerservice.AgentPoolsClient
}

func (a *sdkAKS) GetCluster(ctx context.Context, rg, name string) (*armcontainerservice.ManagedCluster, error) {
	r, err := a.clusters.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.ManagedCluster, nil
}

func (a *sdkAKS) PutCluster(ctx context.Context, rg, name string, mc armcontainerservice.ManagedCluster) error {
	_, err := a.clusters.BeginCreateOrUpdate(ctx, rg, name, mc, nil)
	return err
}

func (a *sdkAKS) DeleteCluster(ctx context.Context, rg, name string) error {
	_, err := a.clusters.BeginDelete(ctx, rg, name, nil)
	return err
}

func (a *sdkAKS) UserKubeconfig(ctx context.Context, rg, name string) ([]byte, error) {
	r, err := a.clusters.ListClusterUserCredentials(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	for _, k := range r.Kubeconfigs {
		if k != nil && len(k.Value) > 0 {
			return k.Value, nil
		}
	}
	return nil, fmt.Errorf("AKS returned no kubeconfig for %s", name)
}

func (a *sdkAKS) GetAgentPool(ctx context.Context, rg, cluster, name string) (*armcontainerservice.AgentPool, error) {
	r, err := a.pools.Get(ctx, rg, cluster, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.AgentPool, nil
}

func (a *sdkAKS) ListAgentPools(ctx context.Context, rg, cluster string) ([]*armcontainerservice.AgentPool, error) {
	var out []*armcontainerservice.AgentPool
	pager := a.pools.NewListPager(rg, cluster, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Value...)
	}
	return out, nil
}

func (a *sdkAKS) PutAgentPool(ctx context.Context, rg, cluster, name string, ap armcontainerservice.AgentPool) error {
	_, err := a.pools.BeginCreateOrUpdate(ctx, rg, cluster, name, ap, nil)
	return err
}

func (a *sdkAKS) DeleteAgentPool(ctx context.Context, rg, cluster, name string) error {
	_, err := a.pools.BeginDelete(ctx, rg, cluster, name, nil)
	return err
}

// --- managed identities ---

type sdkMSI struct {
	ids  *armmsi.UserAssignedIdentitiesClient
	fics *armmsi.FederatedIdentityCredentialsClient
}

func (m *sdkMSI) GetIdentity(ctx context.Context, rg, name string) (*armmsi.Identity, error) {
	r, err := m.ids.Get(ctx, rg, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.Identity, nil
}

func (m *sdkMSI) PutIdentity(ctx context.Context, rg, name string, id armmsi.Identity) (*armmsi.Identity, error) {
	r, err := m.ids.CreateOrUpdate(ctx, rg, name, id, nil)
	if err != nil {
		return nil, err
	}
	return &r.Identity, nil
}

func (m *sdkMSI) DeleteIdentity(ctx context.Context, rg, name string) error {
	_, err := m.ids.Delete(ctx, rg, name, nil)
	return err
}

func (m *sdkMSI) GetFederatedCredential(ctx context.Context, rg, identity, name string) (*armmsi.FederatedIdentityCredential, error) {
	r, err := m.fics.Get(ctx, rg, identity, name, nil)
	if err != nil {
		return nil, err
	}
	return &r.FederatedIdentityCredential, nil
}

func (m *sdkMSI) PutFederatedCredential(ctx context.Context, rg, identity, name string, c armmsi.FederatedIdentityCredential) error {
	_, err := m.fics.CreateOrUpdate(ctx, rg, identity, name, c, nil)
	return err
}

func (m *sdkMSI) DeleteFederatedCredential(ctx context.Context, rg, identity, name string) error {
	_, err := m.fics.Delete(ctx, rg, identity, name, nil)
	return err
}

// --- RBAC ---

type sdkAuthz struct {
	assignments *armauthorization.RoleAssignmentsClient
	definitions *armauthorization.RoleDefinitionsClient
}

func (a *sdkAuthz) ListRoleAssignments(ctx context.Context, scope, principalID string) ([]*armauthorization.RoleAssignment, error) {
	var out []*armauthorization.RoleAssignment
	pager := a.assignments.NewListForScopePager(scope, &armauthorization.RoleAssignmentsClientListForScopeOptions{
		Filter: new(fmt.Sprintf("principalId eq '%s'", principalID)),
	})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, page.Value...)
	}
	return out, nil
}

func (a *sdkAuthz) CreateRoleAssignment(ctx context.Context, scope, name string, p armauthorization.RoleAssignmentProperties) error {
	_, err := a.assignments.Create(ctx, scope, name, armauthorization.RoleAssignmentCreateParameters{Properties: &p}, nil)
	return err
}

func (a *sdkAuthz) DeleteRoleAssignment(ctx context.Context, id string) error {
	_, err := a.assignments.DeleteByID(ctx, id, nil)
	return err
}

func (a *sdkAuthz) RoleDefinitionID(ctx context.Context, scope, roleName string) (string, error) {
	pager := a.definitions.NewListPager(scope, &armauthorization.RoleDefinitionsClientListOptions{
		Filter: new(fmt.Sprintf("roleName eq '%s'", roleName)),
	})
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return "", err
		}
		for _, d := range page.Value {
			if d != nil && d.ID != nil {
				return *d.ID, nil
			}
		}
	}
	return "", nil
}

// probeAPI lists namespaces with kubeconfig's credentials. Azure RBAC
// role assignments reach AKS's authorizer a few minutes after they are
// made, and until then the API server answers 403.
func probeAPI(ctx context.Context, kubeconfig []byte) error {
	cfg, err := clientcmd.RESTConfigFromKubeConfig(kubeconfig)
	if err != nil {
		return err
	}
	cs, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return err
	}
	_, err = cs.CoreV1().Namespaces().Get(ctx, "kube-system", metav1.GetOptions{})
	return err
}
