package azure

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v9"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v3"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// subnetName is the Network's one subnet, which its clusters' nodes use.
const subnetName = "nodes"

// natIdleTimeout is the NAT gateway's TCP idle timeout, in minutes.
const natIdleTimeout = 4

// networks manages a Network as a virtual network with one subnet for
// nodes, and a NAT gateway with a public IP that gives the subnet its way
// out. Azure subnets span every zone in the region, so spec.zones has no
// part here. The subnet's default outbound access is off: nodes reach the
// internet through the NAT gateway and nothing else.
//
// In a region with availability zones the NAT gateway is StandardV2,
// which is zone-redundant, with a zone-redundant StandardV2 public IP, so
// egress survives losing a zone. A Standard NAT gateway lives in one zone,
// and the alternative, one per zone, would need a subnet per zone and so
// an agent pool per zone, which a NodePool is not. In a region without
// zones there is nothing to be redundant across, and the gateway is
// Standard.
//
// The resource group is created here if it is missing, since a Network is
// the first thing a cluster needs. It is never deleted: other things may
// live in it.
type networks struct{ p *Provider }

type netState struct {
	vnet   *armnetwork.VirtualNetwork
	subnet *armnetwork.Subnet
	nat    *armnetwork.NatGateway
	ip     *armnetwork.PublicIPAddress
}

func (c *networks) Observe(ctx context.Context, n *v1alpha1.Network) (provider.Observation, error) {
	st, err := c.load(ctx, n)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.vnet == nil && st.nat == nil && st.ip == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	if st.vnet == nil {
		obs.Message = "virtual network missing"
		return obs, nil
	}
	obs.ExternalID = deref(st.vnet.ID)
	n.Status.SubnetIDs = nil
	if st.subnet != nil {
		n.Status.SubnetIDs = []string{deref(st.subnet.ID)}
	}
	nodes, err := planSubnet(n.Spec.CIDR)
	if err != nil {
		return obs, err
	}
	drift := c.drift(n, st, nodes)
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

func (c *networks) drift(n *v1alpha1.Network, st *netState, nodes string) []string {
	var d []string
	if have := addressSpace(st.vnet); !sameFold(have, []string{n.Spec.CIDR}) {
		d = append(d, fmt.Sprintf("address space %v, spec wants %s", have, n.Spec.CIDR))
	}
	switch {
	case st.ip == nil:
		d = append(d, "NAT public IP missing")
	case st.nat == nil:
		d = append(d, "NAT gateway missing")
	case !natUses(st.nat, deref(st.ip.ID)):
		d = append(d, "NAT gateway doesn't use its public IP")
	}
	switch {
	case st.subnet == nil:
		d = append(d, "subnet missing")
	case subnetPrefix(st.subnet) != nodes:
		d = append(d, fmt.Sprintf("subnet %s, spec wants %s", subnetPrefix(st.subnet), nodes))
	case st.nat != nil && !subnetUses(st.subnet, deref(st.nat.ID)):
		d = append(d, "subnet doesn't use the NAT gateway")
	}
	return d
}

func (c *networks) Create(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

func (c *networks) Update(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

// ensure creates whatever part of the Network is missing: the resource
// group, the public IP, the NAT gateway, then the virtual network with its
// subnet. Each call waits, so a later part can name an earlier one.
func (c *networks) ensure(ctx context.Context, n *v1alpha1.Network) error {
	region := c.p.regionOf(n)
	nodes, err := planSubnet(n.Spec.CIDR)
	if err != nil {
		return err
	}
	if err := c.p.ensureGroup(ctx, region); err != nil {
		return err
	}
	st, err := c.load(ctx, n)
	if err != nil {
		return err
	}
	if st.vnet != nil {
		if have := addressSpace(st.vnet); !sameFold(have, []string{n.Spec.CIDR}) {
			return fmt.Errorf("a Network's cidr can't change (its virtual network has %v, spec wants %s): create a new Network",
				have, n.Spec.CIDR)
		}
	}
	if st.subnet != nil && subnetPrefix(st.subnet) != nodes {
		return fmt.Errorf("subnet %s of virtual network %s is %s, not %s; crucible will not change it",
			subnetName, vnetName(n.Name), subnetPrefix(st.subnet), nodes)
	}
	rg := c.p.resourceGroup
	t := tags(n, "")

	ipName := publicIPName(n.Name)
	v2 := st.ip != nil && publicIPv2(st.ip)
	if st.ip == nil {
		zones, err := c.p.regionZones(ctx, region)
		if err != nil {
			return err
		}
		// StandardV2 where there are zones to be redundant across. The
		// public IP is in every zone, as the gateway is.
		v2 = len(zones) > 0
		sku := armnetwork.PublicIPAddressSKUNameStandard
		if v2 {
			sku = armnetwork.PublicIPAddressSKUNameStandardV2
		}
		if err := c.p.network.PutPublicIP(ctx, rg, ipName, armnetwork.PublicIPAddress{
			Location: &region,
			Tags:     t,
			Zones:    zonePointers(zones),
			SKU:      &armnetwork.PublicIPAddressSKU{Name: &sku},
			Properties: &armnetwork.PublicIPAddressPropertiesFormat{
				PublicIPAllocationMethod: new(armnetwork.IPAllocationMethodStatic),
				PublicIPAddressVersion:   new(armnetwork.IPVersionIPv4),
			},
		}); err != nil {
			return fmt.Errorf("create public IP %s: %w", ipName, err)
		}
	}

	natName := natGatewayName(n.Name)
	if st.nat == nil || !natUses(st.nat, c.p.publicIPID(ipName)) {
		// The gateway's SKU follows its public IP's: a StandardV2 gateway
		// takes only StandardV2 addresses, and a Standard one only
		// Standard. A Network made before crucible used StandardV2 keeps
		// its Standard IP, and so its gateway: Azure can't upgrade either
		// in place, and a new one would change the cluster's egress
		// address.
		sku := armnetwork.NatGatewaySKUNameStandard
		if v2 {
			sku = armnetwork.NatGatewaySKUNameStandardV2
		}
		g := armnetwork.NatGateway{
			Location: &region,
			Tags:     t,
			SKU:      &armnetwork.NatGatewaySKU{Name: &sku},
			Properties: &armnetwork.NatGatewayPropertiesFormat{
				IdleTimeoutInMinutes: new(int32(natIdleTimeout)),
			},
		}
		if st.nat != nil && st.nat.Properties != nil {
			// Keep whatever else someone attached.
			g = *st.nat
		}
		g.Properties.PublicIPAddresses = append(g.Properties.PublicIPAddresses, &armnetwork.SubResource{ID: new(c.p.publicIPID(ipName))})
		if err := c.p.network.PutNATGateway(ctx, rg, natName, g); err != nil {
			return fmt.Errorf("NAT gateway %s: %w", natName, err)
		}
	}

	name := vnetName(n.Name)
	subnet := armnetwork.Subnet{
		Name: new(subnetName),
		Properties: &armnetwork.SubnetPropertiesFormat{
			AddressPrefix:         &nodes,
			NatGateway:            &armnetwork.SubResource{ID: new(c.p.natGatewayID(natName))},
			DefaultOutboundAccess: new(false),
		},
	}
	switch {
	case st.vnet == nil:
		// The subnet goes in with the network, so there is never a window
		// where a node could land in a subnet without its NAT gateway.
		err := c.p.network.PutVNet(ctx, rg, name, armnetwork.VirtualNetwork{
			Location: &region,
			Tags:     t,
			Properties: &armnetwork.VirtualNetworkPropertiesFormat{
				AddressSpace: &armnetwork.AddressSpace{AddressPrefixes: []*string{new(n.Spec.CIDR)}},
				Subnets:      []*armnetwork.Subnet{&subnet},
			},
		})
		if err != nil {
			return fmt.Errorf("create virtual network %s: %w", name, err)
		}
	case st.subnet == nil:
		if err := c.p.network.PutSubnet(ctx, rg, name, subnetName, subnet); err != nil {
			return fmt.Errorf("create subnet %s: %w", subnetName, err)
		}
	case !subnetUses(st.subnet, c.p.natGatewayID(natName)):
		// Keep the subnet as it is (AKS may have put a route table or
		// security group on it) and only point it at the NAT gateway.
		s := *st.subnet
		s.Properties.NatGateway = subnet.Properties.NatGateway
		if err := c.p.network.PutSubnet(ctx, rg, name, subnetName, s); err != nil {
			return fmt.Errorf("attach NAT gateway to subnet %s: %w", subnetName, err)
		}
	}
	return nil
}

// Delete deletes the virtual network (with its subnet), then the NAT
// gateway, then its public IP. Each call waits, so all three go in one
// pass. A cluster's nodes are in the subnet: delete the Cluster first, or
// the network's deletion fails and says what's still in it.
func (c *networks) Delete(ctx context.Context, n *v1alpha1.Network) error {
	st, err := c.load(ctx, n)
	if err != nil {
		return err
	}
	rg := c.p.resourceGroup
	if st.vnet != nil {
		if err := c.p.network.DeleteVNet(ctx, rg, deref(st.vnet.Name)); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete virtual network %s: %w", deref(st.vnet.Name), err)
		}
	}
	if st.nat != nil {
		if err := c.p.network.DeleteNATGateway(ctx, rg, deref(st.nat.Name)); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete NAT gateway %s: %w", deref(st.nat.Name), err)
		}
	}
	if st.ip != nil {
		if err := c.p.network.DeletePublicIP(ctx, rg, deref(st.ip.Name)); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete public IP %s: %w", deref(st.ip.Name), err)
		}
	}
	return nil
}

// load finds the Network's parts by their names, refusing any that
// crucible didn't make for n. The subnet has no tags of its own: it is
// crucible's if its virtual network is.
func (c *networks) load(ctx context.Context, n *v1alpha1.Network) (*netState, error) {
	st := &netState{}
	rg := c.p.resourceGroup
	var err error
	if st.vnet, err = c.p.vnet(ctx, n); err != nil {
		return nil, err
	}
	if st.vnet != nil {
		s, err := c.p.network.GetSubnet(ctx, rg, deref(st.vnet.Name), subnetName)
		switch {
		case isNotFound(err):
		case err != nil:
			return nil, fmt.Errorf("subnet %s: %w", subnetName, err)
		default:
			st.subnet = s
		}
	}
	natName := natGatewayName(n.Name)
	g, err := c.p.network.GetNATGateway(ctx, rg, natName)
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("NAT gateway %s: %w", natName, err)
	case !owns(g.Tags, n):
		return nil, errNotOurs("NAT gateway", natName, n)
	default:
		st.nat = g
	}
	ipName := publicIPName(n.Name)
	ip, err := c.p.network.GetPublicIP(ctx, rg, ipName)
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("public IP %s: %w", ipName, err)
	case !owns(ip.Tags, n):
		return nil, errNotOurs("public IP", ipName, n)
	default:
		st.ip = ip
	}
	return st, nil
}

// vnet returns the Network's virtual network, or nil.
func (p *Provider) vnet(ctx context.Context, n *v1alpha1.Network) (*armnetwork.VirtualNetwork, error) {
	name := vnetName(n.Name)
	v, err := p.network.GetVNet(ctx, p.resourceGroup, name)
	switch {
	case isNotFound(err):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("virtual network %s: %w", name, err)
	case !owns(v.Tags, n):
		return nil, errNotOurs("virtual network", name, n)
	}
	return v, nil
}

// ensureGroup creates the resource group if it doesn't exist. One that
// exists is used as it is, whoever made it.
func (p *Provider) ensureGroup(ctx context.Context, region string) error {
	_, err := p.groups.GetGroup(ctx, p.resourceGroup)
	if err == nil {
		return nil
	}
	if !isNotFound(err) {
		return fmt.Errorf("resource group %s: %w", p.resourceGroup, err)
	}
	if err := p.groups.CreateGroup(ctx, p.resourceGroup, armresources.ResourceGroup{
		Location: &region,
		Tags:     map[string]*string{tagManagedBy: new(managedBy)},
	}); err != nil {
		return fmt.Errorf("create resource group %s: %w", p.resourceGroup, err)
	}
	return nil
}

// planSubnet is the nodes subnet: the lower half of cidr. AKS's pods and
// Services take addresses from outside the network (Azure CNI Overlay), so
// nodes need far less than the whole range, and the upper half is left
// for whatever else joins the network later, such as private endpoints.
func planSubnet(cidr string) (string, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", fmt.Errorf("cidr %q: %w", cidr, err)
	}
	if !pfx.Addr().Is4() {
		return "", fmt.Errorf("cidr %s: only IPv4 is supported", cidr)
	}
	if pfx.Masked() != pfx {
		return "", fmt.Errorf("cidr %s has host bits set; did you mean %s?", cidr, pfx.Masked())
	}
	// A /24 leaves nodes a /25: 123 addresses once Azure takes its five.
	if pfx.Bits() > 24 {
		return "", fmt.Errorf("cidr %s is too small for AKS: use a /24 or larger", cidr)
	}
	return netip.PrefixFrom(pfx.Addr(), pfx.Bits()+1).String(), nil
}

func addressSpace(v *armnetwork.VirtualNetwork) []string {
	var out []string
	if v.Properties != nil && v.Properties.AddressSpace != nil {
		for _, p := range v.Properties.AddressSpace.AddressPrefixes {
			out = append(out, deref(p))
		}
	}
	return out
}

func subnetPrefix(s *armnetwork.Subnet) string {
	if s.Properties == nil {
		return ""
	}
	if s.Properties.AddressPrefix != nil {
		return *s.Properties.AddressPrefix
	}
	if len(s.Properties.AddressPrefixes) == 1 {
		return deref(s.Properties.AddressPrefixes[0])
	}
	return ""
}

func subnetUses(s *armnetwork.Subnet, natID string) bool {
	return s.Properties != nil && s.Properties.NatGateway != nil && strings.EqualFold(deref(s.Properties.NatGateway.ID), natID)
}

// publicIPv2 reports whether ip is a StandardV2 public IP, which only a
// StandardV2 NAT gateway can use.
func publicIPv2(ip *armnetwork.PublicIPAddress) bool {
	return ip.SKU != nil && deref(ip.SKU.Name) == armnetwork.PublicIPAddressSKUNameStandardV2
}

func natUses(g *armnetwork.NatGateway, ipID string) bool {
	if g.Properties == nil {
		return false
	}
	for _, ip := range g.Properties.PublicIPAddresses {
		if ip != nil && strings.EqualFold(deref(ip.ID), ipID) {
			return true
		}
	}
	return false
}

// overlaps reports whether two CIDR ranges share an address.
func overlaps(a, b string) (bool, error) {
	pa, err := netip.ParsePrefix(a)
	if err != nil {
		return false, fmt.Errorf("cidr %q: %w", a, err)
	}
	pb, err := netip.ParsePrefix(b)
	if err != nil {
		return false, fmt.Errorf("cidr %q: %w", b, err)
	}
	return pa.Overlaps(pb), nil
}
