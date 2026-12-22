package digitalocean

import (
	"context"
	"fmt"
	"strings"

	"github.com/digitalocean/godo"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	// natType is a NAT gateway that gives a VPC a way to the internet.
	natType = "PUBLIC"
	// natSize is the NAT gateway's size, in DigitalOcean's units of
	// throughput and connections. One is plenty for system nodes and
	// whatever a small cluster pulls.
	natSize = 1
)

// networks manages a Network as a VPC and a VPC NAT gateway that is the
// VPC's default gateway. DOKS clusters in the VPC have isolated workers:
// nodes have no public addresses, and reach the internet through the NAT
// gateway and nothing else. VPCs are regional, so spec.zones has no part
// here.
//
// DigitalOcean can't tag a VPC or a NAT gateway. The VPC's description
// says crucible made it for the Network, and the NAT gateway is the
// Network's when it has the Network's NAT name and serves its VPC.
type networks struct{ p *Provider }

type netState struct {
	vpc *godo.VPC
	nat *godo.VPCNATGateway
}

func (c *networks) Observe(ctx context.Context, n *v1alpha1.Network) (provider.Observation, error) {
	st, err := c.p.loadNetwork(ctx, n)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.vpc == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true, ExternalID: st.vpc.ID}
	n.Status.SubnetIDs = nil
	var drift []string
	if st.vpc.IPRange != n.Spec.CIDR {
		drift = append(drift, fmt.Sprintf("IP range %s, want %s", st.vpc.IPRange, n.Spec.CIDR))
	}
	switch {
	case st.nat == nil:
		drift = append(drift, "NAT gateway missing")
	case !natActive(st.nat):
		obs.UpToDate = len(drift) == 0
		obs.Message = "NAT gateway is " + natState(st.nat)
		return obs, nil
	}
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

func (c *networks) Create(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

func (c *networks) Update(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

func (c *networks) ensure(ctx context.Context, n *v1alpha1.Network) error {
	st, err := c.p.loadNetwork(ctx, n)
	if err != nil {
		return err
	}
	region := c.p.regionOf(n)
	// VPCs belong to no project, but the NAT gateway is made in the
	// ProviderConfig's. Look it up first, so a project that can't be found
	// stops the Network before anything is made.
	projectID, err := c.p.project.ID(ctx)
	if err != nil {
		return err
	}
	if st.vpc == nil {
		vpc, err := c.p.network.CreateVPC(ctx, &godo.VPCCreateRequest{
			Name:        n.Name,
			RegionSlug:  region,
			Description: description(n),
			IPRange:     n.Spec.CIDR,
		})
		if err != nil {
			return fmt.Errorf("create VPC %s: %w", n.Name, err)
		}
		n.Status.ExternalID = vpc.ID
		st.vpc = vpc
	}
	if st.vpc.IPRange != n.Spec.CIDR {
		return fmt.Errorf("VPC %s has IP range %s, and a VPC's range can't change: set spec.cidr back, or create a new Network",
			st.vpc.Name, st.vpc.IPRange)
	}
	if st.nat == nil {
		_, err := c.p.network.CreateNATGateway(ctx, &godo.VPCNATGatewayRequest{
			Name:   natName(n.Name),
			Type:   natType,
			Region: region,
			Size:   natSize,
			VPCs:   []*godo.IngressVPC{{VpcUUID: st.vpc.ID, DefaultGateway: true}},
			// "" is the team's default project.
			ProjectID: projectID,
		})
		if err != nil {
			return fmt.Errorf("create NAT gateway for VPC %s: %w", st.vpc.Name, err)
		}
	}
	return nil
}

// Delete deletes the NAT gateway, then the VPC once the gateway is gone.
// DigitalOcean refuses to delete a VPC that still has members, such as a
// cluster's nodes, and says so.
func (c *networks) Delete(ctx context.Context, n *v1alpha1.Network) error {
	st, err := c.p.loadNetwork(ctx, n)
	if err != nil || st.vpc == nil {
		return err
	}
	if st.nat != nil {
		if natDeleting(st.nat) {
			return nil
		}
		if err := c.p.network.DeleteNATGateway(ctx, st.nat.ID); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete NAT gateway %s: %w", st.nat.Name, err)
		}
		return nil
	}
	if err := c.p.network.DeleteVPC(ctx, st.vpc.ID); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete VPC %s: %w", st.vpc.Name, err)
	}
	return nil
}

// loadNetwork finds a Network's VPC (by status.externalID, else by its
// description) and NAT gateway.
func (p *Provider) loadNetwork(ctx context.Context, n *v1alpha1.Network) (*netState, error) {
	st := &netState{}
	var err error
	if st.vpc, err = p.vpcFor(ctx, n); err != nil || st.vpc == nil {
		return st, err
	}
	nats, err := p.network.ListNATGateways(ctx, st.vpc.RegionSlug)
	if err != nil {
		return nil, fmt.Errorf("NAT gateways: %w", err)
	}
	for _, g := range nats {
		if g.Name == natName(n.Name) && servesVPC(g, st.vpc.ID) {
			st.nat = g
			break
		}
	}
	return st, nil
}

// vpcFor returns the VPC crucible made for the Network, or nil.
func (p *Provider) vpcFor(ctx context.Context, n *v1alpha1.Network) (*godo.VPC, error) {
	if id := n.Status.ExternalID; id != "" {
		vpc, err := p.network.GetVPC(ctx, id)
		switch {
		case isNotFound(err):
		case err != nil:
			return nil, fmt.Errorf("VPC %s: %w", id, err)
		case !ownsDescription(vpc.Description, n):
			return nil, fmt.Errorf("VPC %s's description doesn't say crucible made it for Network %s (want %q); crucible will not adopt it",
				id, n.Name, description(n))
		default:
			return vpc, nil
		}
	}
	vpcs, err := p.network.ListVPCs(ctx)
	if err != nil {
		return nil, fmt.Errorf("VPCs: %w", err)
	}
	region := p.regionOf(n)
	var found *godo.VPC
	for _, v := range vpcs {
		if v.RegionSlug != region || !ownsDescription(v.Description, n) {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("VPCs %s and %s in %s both say crucible made them for Network %s; delete the one that isn't in use",
				found.ID, v.ID, region, n.Name)
		}
		found = v
	}
	return found, nil
}

// vpcByName returns the VPC of the Network called name, which a Cluster
// names. It is found by description alone: a Cluster has no Network
// status to read the ID from.
func (p *Provider) vpcByName(ctx context.Context, name, region string) (*godo.VPC, error) {
	n := &v1alpha1.Network{}
	n.Name = name
	n.Spec.Region = region
	return p.vpcFor(ctx, n)
}

func natName(network string) string { return network + "-nat" }

func servesVPC(g *godo.VPCNATGateway, vpc string) bool {
	for _, v := range g.VPCs {
		if v != nil && v.VpcUUID == vpc {
			return true
		}
	}
	return false
}

// natState is a NAT gateway's state without its "STATE_" prefix:
// "ACTIVE", "NEW", "UPDATING", "DELETING".
func natState(g *godo.VPCNATGateway) string {
	return strings.TrimPrefix(strings.ToUpper(g.State), "STATE_")
}

func natActive(g *godo.VPCNATGateway) bool { return natState(g) == "ACTIVE" }

func natDeleting(g *godo.VPCNATGateway) bool { return natState(g) == "DELETING" }
