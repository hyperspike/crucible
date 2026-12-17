package aws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

const (
	tierPublic  = "public"
	tierPrivate = "private"
	// defaultZones is how many zones a Network spreads over when its spec
	// doesn't list them.
	defaultZones = 3
)

// networks manages a Network as a VPC with a public and a private subnet
// in each zone, an internet gateway, and one NAT gateway that the private
// subnets route through. Nodes and the EKS control plane's interfaces
// live in the private subnets; the public ones are for load balancers.
type networks struct{ p *Provider }

// netState is what exists in the cloud for one Network.
type netState struct {
	vpc          *ec2types.Vpc
	dnsHostnames bool
	igw          *ec2types.InternetGateway
	// subnets by subnetKey(tier, zone).
	subnets map[string]ec2types.Subnet
	// routeTables by tier.
	routeTables map[string]ec2types.RouteTable
	nat         *ec2types.NatGateway
	natDeleting bool
	eip         *ec2types.Address
}

func subnetKey(tier, zone string) string { return tier + "/" + zone }

// subnetPlan is one subnet the Network should have.
type subnetPlan struct {
	tier, zone, cidr string
}

func (c *networks) Observe(ctx context.Context, n *v1alpha1.Network) (provider.Observation, error) {
	r, _ := c.p.in(n)
	st, err := c.load(ctx, r, n)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.vpc == nil && st.eip == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	if st.vpc == nil {
		obs.Message = "VPC missing"
		return obs, nil
	}
	obs.ExternalID = aws.ToString(st.vpc.VpcId)
	plan, err := c.plan(ctx, r, n, st)
	if err != nil {
		return obs, err
	}
	n.Status.SubnetIDs = subnetIDs(st, plan)

	missing := st.missing(plan)
	obs.UpToDate = len(missing) == 0 && aws.ToString(st.vpc.CidrBlock) == n.Spec.CIDR
	switch {
	case aws.ToString(st.vpc.CidrBlock) != n.Spec.CIDR:
		obs.Message = fmt.Sprintf("VPC CIDR is %s, spec says %s", aws.ToString(st.vpc.CidrBlock), n.Spec.CIDR)
	case len(missing) > 0:
		obs.Message = "missing " + strings.Join(missing, ", ")
	case st.vpc.State != ec2types.VpcStateAvailable:
		obs.Message = "VPC is " + string(st.vpc.State)
	case st.nat.State != ec2types.NatGatewayStateAvailable:
		obs.Message = "NAT gateway is " + string(st.nat.State)
	default:
		obs.Ready = true
	}
	return obs, nil
}

func (c *networks) Create(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

func (c *networks) Update(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

// ensure creates whatever part of the Network is missing. Create and
// Update are the same, so a run interrupted half-way is finished by the
// next one.
func (c *networks) ensure(ctx context.Context, n *v1alpha1.Network) error {
	r, _ := c.p.in(n)
	if _, err := splitCIDR(n.Spec.CIDR, 1); err != nil {
		return err
	}
	st, err := c.load(ctx, r, n)
	if err != nil {
		return err
	}
	if st.vpc != nil && aws.ToString(st.vpc.CidrBlock) != n.Spec.CIDR {
		return fmt.Errorf("a VPC's CIDR can't change (it is %s, spec says %s): create a new Network",
			aws.ToString(st.vpc.CidrBlock), n.Spec.CIDR)
	}
	t := tags(n, "")

	if st.vpc == nil {
		out, err := r.ec2.CreateVpc(ctx, &ec2.CreateVpcInput{
			CidrBlock:         aws.String(n.Spec.CIDR),
			TagSpecifications: tagSpec(ec2types.ResourceTypeVpc, t, n.Name),
		})
		if err != nil {
			return fmt.Errorf("create VPC: %w", err)
		}
		st.vpc = out.Vpc
	}
	vpcID := st.vpc.VpcId
	if !st.dnsHostnames {
		// EKS nodes register by their private DNS names.
		if _, err := r.ec2.ModifyVpcAttribute(ctx, &ec2.ModifyVpcAttributeInput{
			VpcId: vpcID, EnableDnsHostnames: &ec2types.AttributeBooleanValue{Value: aws.Bool(true)},
		}); err != nil {
			return fmt.Errorf("enable DNS hostnames: %w", err)
		}
	}

	if st.igw == nil {
		out, err := r.ec2.CreateInternetGateway(ctx, &ec2.CreateInternetGatewayInput{
			TagSpecifications: tagSpec(ec2types.ResourceTypeInternetGateway, t, n.Name),
		})
		if err != nil {
			return fmt.Errorf("create internet gateway: %w", err)
		}
		st.igw = out.InternetGateway
	}
	if !attachedTo(st.igw, vpcID) {
		if _, err := r.ec2.AttachInternetGateway(ctx, &ec2.AttachInternetGatewayInput{
			InternetGatewayId: st.igw.InternetGatewayId, VpcId: vpcID,
		}); err != nil {
			return fmt.Errorf("attach internet gateway: %w", err)
		}
	}

	plan, err := c.plan(ctx, r, n, st)
	if err != nil {
		return err
	}
	for _, sp := range plan {
		if _, ok := st.subnets[subnetKey(sp.tier, sp.zone)]; ok {
			continue
		}
		// The load balancer controller picks subnets by these role tags.
		lbRole := "kubernetes.io/role/internal-elb"
		if sp.tier == tierPublic {
			lbRole = "kubernetes.io/role/elb"
		}
		out, err := r.ec2.CreateSubnet(ctx, &ec2.CreateSubnetInput{
			VpcId:            vpcID,
			CidrBlock:        aws.String(sp.cidr),
			AvailabilityZone: aws.String(sp.zone),
			TagSpecifications: tagSpec(ec2types.ResourceTypeSubnet,
				merge(t, map[string]string{tagTier: sp.tier, lbRole: "1"}),
				n.Name+"-"+sp.tier+"-"+sp.zone),
		})
		if err != nil {
			return fmt.Errorf("create %s subnet in %s: %w", sp.tier, sp.zone, err)
		}
		st.subnets[subnetKey(sp.tier, sp.zone)] = *out.Subnet
	}

	if st.eip == nil {
		out, err := r.ec2.AllocateAddress(ctx, &ec2.AllocateAddressInput{
			Domain:            ec2types.DomainTypeVpc,
			TagSpecifications: tagSpec(ec2types.ResourceTypeElasticIp, t, n.Name+"-nat"),
		})
		if err != nil {
			return fmt.Errorf("allocate NAT address: %w", err)
		}
		st.eip = &ec2types.Address{AllocationId: out.AllocationId}
	}
	if st.nat == nil {
		// One NAT gateway, in the first zone's public subnet.
		pub := st.subnets[subnetKey(tierPublic, plan[0].zone)]
		out, err := r.ec2.CreateNatGateway(ctx, &ec2.CreateNatGatewayInput{
			SubnetId:          pub.SubnetId,
			AllocationId:      st.eip.AllocationId,
			ClientToken:       aws.String(clientToken(resourceTag(n), aws.ToString(vpcID), aws.ToString(st.eip.AllocationId))),
			TagSpecifications: tagSpec(ec2types.ResourceTypeNatgateway, t, n.Name),
		})
		if err != nil {
			return fmt.Errorf("create NAT gateway: %w", err)
		}
		st.nat = out.NatGateway
	}

	for _, tier := range []string{tierPublic, tierPrivate} {
		if err := c.ensureRoutes(ctx, r, n, st, plan, tier); err != nil {
			return err
		}
	}
	return nil
}

// ensureRoutes makes a tier's route table, its default route (to the
// internet gateway for public, the NAT gateway for private), and its
// subnet associations.
func (c *networks) ensureRoutes(ctx context.Context, r *regional, n *v1alpha1.Network, st *netState, plan []subnetPlan, tier string) error {
	rt, ok := st.routeTables[tier]
	if !ok {
		out, err := r.ec2.CreateRouteTable(ctx, &ec2.CreateRouteTableInput{
			VpcId:             st.vpc.VpcId,
			TagSpecifications: tagSpec(ec2types.ResourceTypeRouteTable, tags(n, "", tagTier, tier), n.Name+"-"+tier),
		})
		if err != nil {
			return fmt.Errorf("create %s route table: %w", tier, err)
		}
		rt = *out.RouteTable
		st.routeTables[tier] = rt
	}
	switch route := defaultRoute(rt); {
	case route == nil:
		in := &ec2.CreateRouteInput{RouteTableId: rt.RouteTableId, DestinationCidrBlock: aws.String("0.0.0.0/0")}
		if tier == tierPublic {
			in.GatewayId = st.igw.InternetGatewayId
		} else {
			in.NatGatewayId = st.nat.NatGatewayId
		}
		if _, err := r.ec2.CreateRoute(ctx, in); err != nil {
			return fmt.Errorf("default route for %s subnets: %w", tier, err)
		}
	case !st.routesOK(rt, tier):
		// The route points somewhere else, such as a NAT gateway that was
		// deleted and replaced.
		in := &ec2.ReplaceRouteInput{RouteTableId: rt.RouteTableId, DestinationCidrBlock: aws.String("0.0.0.0/0")}
		if tier == tierPublic {
			in.GatewayId = st.igw.InternetGatewayId
		} else {
			in.NatGatewayId = st.nat.NatGatewayId
		}
		if _, err := r.ec2.ReplaceRoute(ctx, in); err != nil {
			return fmt.Errorf("default route for %s subnets: %w", tier, err)
		}
	}
	for _, sp := range plan {
		if sp.tier != tier {
			continue
		}
		sub := st.subnets[subnetKey(tier, sp.zone)]
		if associated(rt, aws.ToString(sub.SubnetId)) {
			continue
		}
		if _, err := r.ec2.AssociateRouteTable(ctx, &ec2.AssociateRouteTableInput{
			RouteTableId: rt.RouteTableId, SubnetId: sub.SubnetId,
		}); err != nil && !isCode(err, "Resource.AlreadyAssociated") {
			return fmt.Errorf("associate %s subnet %s: %w", tier, aws.ToString(sub.SubnetId), err)
		}
	}
	return nil
}

// Delete tears the Network down in the order AWS allows. A NAT gateway
// takes a minute or two to go, and its address and subnet can't be
// released until it has, so Delete returns early while it waits; the
// reconciler calls it again.
func (c *networks) Delete(ctx context.Context, n *v1alpha1.Network) error {
	r, _ := c.p.in(n)
	st, err := c.load(ctx, r, n)
	if err != nil {
		return err
	}
	if st.nat != nil {
		_, err := r.ec2.DeleteNatGateway(ctx, &ec2.DeleteNatGatewayInput{NatGatewayId: st.nat.NatGatewayId})
		if err != nil && !isCode(err, "NatGatewayNotFound") {
			return fmt.Errorf("delete NAT gateway: %w", err)
		}
		return nil
	}
	if st.natDeleting {
		return nil
	}
	if st.eip != nil {
		if _, err := r.ec2.ReleaseAddress(ctx, &ec2.ReleaseAddressInput{AllocationId: st.eip.AllocationId}); err != nil &&
			!isCode(err, "InvalidAllocationID.NotFound") {
			return fmt.Errorf("release NAT address: %w", err)
		}
	}
	if st.vpc == nil {
		return nil
	}
	for _, rt := range st.routeTables {
		for _, a := range rt.Associations {
			if aws.ToBool(a.Main) {
				continue
			}
			if _, err := r.ec2.DisassociateRouteTable(ctx, &ec2.DisassociateRouteTableInput{
				AssociationId: a.RouteTableAssociationId,
			}); err != nil && !isCode(err, "InvalidAssociationID.NotFound") {
				return fmt.Errorf("disassociate route table: %w", err)
			}
		}
		if _, err := r.ec2.DeleteRouteTable(ctx, &ec2.DeleteRouteTableInput{RouteTableId: rt.RouteTableId}); err != nil &&
			!isCode(err, "InvalidRouteTableID.NotFound") {
			return fmt.Errorf("delete route table: %w", err)
		}
	}
	for _, s := range st.subnets {
		if _, err := r.ec2.DeleteSubnet(ctx, &ec2.DeleteSubnetInput{SubnetId: s.SubnetId}); err != nil &&
			!isCode(err, "InvalidSubnetID.NotFound") {
			return fmt.Errorf("delete subnet %s (load balancers or nodes left in it?): %w", aws.ToString(s.SubnetId), err)
		}
	}
	if st.igw != nil {
		if attachedTo(st.igw, st.vpc.VpcId) {
			if _, err := r.ec2.DetachInternetGateway(ctx, &ec2.DetachInternetGatewayInput{
				InternetGatewayId: st.igw.InternetGatewayId, VpcId: st.vpc.VpcId,
			}); err != nil && !isCode(err, "Gateway.NotAttached") {
				return fmt.Errorf("detach internet gateway: %w", err)
			}
		}
		if _, err := r.ec2.DeleteInternetGateway(ctx, &ec2.DeleteInternetGatewayInput{
			InternetGatewayId: st.igw.InternetGatewayId,
		}); err != nil && !isCode(err, "InvalidInternetGatewayID.NotFound") {
			return fmt.Errorf("delete internet gateway: %w", err)
		}
	}
	if _, err := r.ec2.DeleteVpc(ctx, &ec2.DeleteVpcInput{VpcId: st.vpc.VpcId}); err != nil &&
		!isCode(err, "InvalidVpcID.NotFound") {
		return fmt.Errorf("delete VPC (security groups or interfaces left in it?): %w", err)
	}
	return nil
}

// load finds the Network's resources by status.externalID or by tags.
func (c *networks) load(ctx context.Context, r *regional, n *v1alpha1.Network) (*netState, error) {
	st := &netState{subnets: map[string]ec2types.Subnet{}, routeTables: map[string]ec2types.RouteTable{}}
	own := ownFilters(n)

	var vpcs []ec2types.Vpc
	if id := n.Status.ExternalID; id != "" {
		out, err := r.ec2.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{VpcIds: []string{id}})
		if err != nil && !isCode(err, "InvalidVpcID.NotFound") {
			return nil, fmt.Errorf("describe VPC %s: %w", id, err)
		}
		if out != nil {
			for _, v := range out.Vpcs {
				if owns(ec2TagMap(v.Tags), n) {
					vpcs = append(vpcs, v)
				}
			}
		}
	}
	if len(vpcs) == 0 {
		out, err := r.ec2.DescribeVpcs(ctx, &ec2.DescribeVpcsInput{Filters: own})
		if err != nil {
			return nil, fmt.Errorf("describe VPCs: %w", err)
		}
		vpcs = out.Vpcs
	}
	if len(vpcs) > 1 {
		ids := make([]string, len(vpcs))
		for i, v := range vpcs {
			ids[i] = aws.ToString(v.VpcId)
		}
		return nil, fmt.Errorf("%d VPCs are tagged as %s: %v", len(vpcs), resourceTag(n), ids)
	}

	eips, err := r.ec2.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{Filters: own})
	if err != nil {
		return nil, fmt.Errorf("describe addresses: %w", err)
	}
	if len(eips.Addresses) > 0 {
		st.eip = &eips.Addresses[0]
	}
	if len(vpcs) == 0 {
		return st, nil
	}
	st.vpc = &vpcs[0]
	vpcID := st.vpc.VpcId
	inVPC := append([]ec2types.Filter{{Name: aws.String("vpc-id"), Values: []string{aws.ToString(vpcID)}}}, own...)

	attr, err := r.ec2.DescribeVpcAttribute(ctx, &ec2.DescribeVpcAttributeInput{
		VpcId: vpcID, Attribute: ec2types.VpcAttributeNameEnableDnsHostnames,
	})
	if err != nil {
		return nil, fmt.Errorf("describe VPC attribute: %w", err)
	}
	st.dnsHostnames = attr.EnableDnsHostnames != nil && aws.ToBool(attr.EnableDnsHostnames.Value)

	igws, err := r.ec2.DescribeInternetGateways(ctx, &ec2.DescribeInternetGatewaysInput{Filters: own})
	if err != nil {
		return nil, fmt.Errorf("describe internet gateways: %w", err)
	}
	if len(igws.InternetGateways) > 0 {
		st.igw = &igws.InternetGateways[0]
	}

	subnets, err := r.ec2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{Filters: inVPC})
	if err != nil {
		return nil, fmt.Errorf("describe subnets: %w", err)
	}
	for _, s := range subnets.Subnets {
		tier := ec2TagMap(s.Tags)[tagTier]
		st.subnets[subnetKey(tier, aws.ToString(s.AvailabilityZone))] = s
	}

	rts, err := r.ec2.DescribeRouteTables(ctx, &ec2.DescribeRouteTablesInput{Filters: inVPC})
	if err != nil {
		return nil, fmt.Errorf("describe route tables: %w", err)
	}
	for _, rt := range rts.RouteTables {
		st.routeTables[ec2TagMap(rt.Tags)[tagTier]] = rt
	}

	nats, err := r.ec2.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{Filter: inVPC})
	if err != nil {
		return nil, fmt.Errorf("describe NAT gateways: %w", err)
	}
	for _, g := range nats.NatGateways {
		switch g.State {
		case ec2types.NatGatewayStatePending, ec2types.NatGatewayStateAvailable:
			st.nat = &g
		case ec2types.NatGatewayStateDeleting:
			st.natDeleting = true
		}
		// A failed or deleted gateway is ignored; ensure makes a new one.
	}
	return st, nil
}

// plan lists the subnets the Network should have. Without zones in the
// spec, an existing Network keeps the zones it was made with, so a region
// gaining a zone doesn't look like drift.
func (c *networks) plan(ctx context.Context, r *regional, n *v1alpha1.Network, st *netState) ([]subnetPlan, error) {
	zones := slices.Clone(n.Spec.Zones)
	if len(zones) == 0 {
		for _, s := range st.subnets {
			if ec2TagMap(s.Tags)[tagTier] == tierPrivate {
				zones = append(zones, aws.ToString(s.AvailabilityZone))
			}
		}
		slices.Sort(zones)
	}
	if len(zones) == 0 {
		out, err := r.ec2.DescribeAvailabilityZones(ctx, &ec2.DescribeAvailabilityZonesInput{
			Filters: []ec2types.Filter{
				{Name: aws.String("zone-type"), Values: []string{"availability-zone"}},
				{Name: aws.String("state"), Values: []string{"available"}},
				{Name: aws.String("opt-in-status"), Values: []string{"opt-in-not-required"}},
			},
		})
		if err != nil {
			return nil, fmt.Errorf("describe availability zones: %w", err)
		}
		for _, z := range out.AvailabilityZones {
			zones = append(zones, aws.ToString(z.ZoneName))
		}
		slices.Sort(zones)
		zones = zones[:min(defaultZones, len(zones))]
	}
	if len(zones) < 2 {
		return nil, fmt.Errorf("EKS needs subnets in at least two zones, have %v", zones)
	}
	return planSubnets(n.Spec.CIDR, zones)
}

// planSubnets carves cidr into a private and a public subnet per zone.
// The range is split in eight: private subnets take the first parts, one
// per zone, and the last part is split in eight again for the public
// subnets. A /16 gives /19 private subnets (8,190 addresses each, room
// for pods on the VPC CNI) and /22 public ones.
func planSubnets(cidr string, zones []string) ([]subnetPlan, error) {
	if len(zones) > 7 {
		return nil, fmt.Errorf("at most 7 zones, have %d", len(zones))
	}
	parts, err := splitCIDR(cidr, 3)
	if err != nil {
		return nil, err
	}
	public, err := splitCIDR(parts[7].String(), 3)
	if err != nil {
		return nil, err
	}
	out := make([]subnetPlan, 0, 2*len(zones))
	for i, z := range zones {
		out = append(out, subnetPlan{tier: tierPrivate, zone: z, cidr: parts[i].String()})
	}
	for i, z := range zones {
		out = append(out, subnetPlan{tier: tierPublic, zone: z, cidr: public[i].String()})
	}
	return out, nil
}

// splitCIDR splits an IPv4 prefix into 2^bits equal parts. The public
// subnets are split twice, six bits in all, and AWS's smallest subnet is
// a /28, so the Network's range can be at most a /22.
func splitCIDR(cidr string, bits int) ([]netip.Prefix, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil || !p.Addr().Is4() {
		return nil, fmt.Errorf("cidr %q is not an IPv4 range", cidr)
	}
	if p.Masked() != p {
		return nil, fmt.Errorf("cidr %q has host bits set; did you mean %s?", cidr, p.Masked())
	}
	if p.Bits()+bits > 28 || p.Bits() > 22 {
		return nil, fmt.Errorf("cidr %q is too small: use a /22 or larger", cidr)
	}
	base := p.Addr().As4()
	start := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
	size := uint32(1) << (32 - p.Bits() - bits)
	out := make([]netip.Prefix, 1<<bits)
	for i := range out {
		a := start + uint32(i)*size
		out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(a >> 24), byte(a >> 16), byte(a >> 8), byte(a)}), p.Bits()+bits) //nolint:gosec // each byte of the address
	}
	return out, nil
}

// missing names the parts of the Network that don't exist yet.
func (st *netState) missing(plan []subnetPlan) []string {
	var m []string
	if !st.dnsHostnames {
		m = append(m, "DNS hostnames")
	}
	if st.igw == nil || !attachedTo(st.igw, st.vpc.VpcId) {
		m = append(m, "internet gateway")
	}
	for _, sp := range plan {
		if _, ok := st.subnets[subnetKey(sp.tier, sp.zone)]; !ok {
			m = append(m, sp.tier+" subnet in "+sp.zone)
		}
	}
	if st.eip == nil {
		m = append(m, "NAT address")
	}
	if st.nat == nil {
		m = append(m, "NAT gateway")
	}
	for _, tier := range []string{tierPublic, tierPrivate} {
		rt, ok := st.routeTables[tier]
		if !ok || !st.routesOK(rt, tier) {
			m = append(m, tier+" route table")
			continue
		}
		for _, sp := range plan {
			if sub, ok := st.subnets[subnetKey(tier, sp.zone)]; ok && sp.tier == tier && !associated(rt, aws.ToString(sub.SubnetId)) {
				m = append(m, tier+" route table association in "+sp.zone)
			}
		}
	}
	return m
}

// subnetIDs lists the subnets in plan order: private, then public.
func subnetIDs(st *netState, plan []subnetPlan) []string {
	var ids []string
	for _, sp := range plan {
		if s, ok := st.subnets[subnetKey(sp.tier, sp.zone)]; ok {
			ids = append(ids, aws.ToString(s.SubnetId))
		}
	}
	return ids
}

// privateSubnets finds a Network's private subnets by tag, for the
// Cluster and its node groups. They're found the same way whether the
// Network was made by a seed or by the cluster's own operator.
func privateSubnets(ctx context.Context, r *regional, network string) ([]ec2types.Subnet, error) {
	out, err := r.ec2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{Filters: []ec2types.Filter{
		tagFilter(v1alpha1.TagManagedBy, managedBy),
		tagFilter(v1alpha1.TagResource, "Network/"+network),
		tagFilter(tagTier, tierPrivate),
	}})
	if err != nil {
		return nil, fmt.Errorf("describe subnets of Network %s: %w", network, err)
	}
	if len(out.Subnets) < 2 {
		return nil, fmt.Errorf("network %s has %d private subnets, EKS needs at least two", network, len(out.Subnets))
	}
	slices.SortFunc(out.Subnets, func(a, b ec2types.Subnet) int {
		return strings.Compare(aws.ToString(a.AvailabilityZone), aws.ToString(b.AvailabilityZone))
	})
	return out.Subnets, nil
}

func ownFilters(obj v1alpha1.Managed) []ec2types.Filter {
	return []ec2types.Filter{
		tagFilter(v1alpha1.TagManagedBy, managedBy),
		tagFilter(v1alpha1.TagResource, resourceTag(obj)),
	}
}

func tagFilter(key, value string) ec2types.Filter {
	return ec2types.Filter{Name: aws.String("tag:" + key), Values: []string{value}}
}

func tagSpec(rt ec2types.ResourceType, t map[string]string, name string) []ec2types.TagSpecification {
	return []ec2types.TagSpecification{{ResourceType: rt, Tags: ec2Tags(merge(t, map[string]string{tagName: name}))}}
}

func ec2Tags(m map[string]string) []ec2types.Tag {
	out := make([]ec2types.Tag, 0, len(m))
	for _, k := range sortedKeys(m) {
		out = append(out, ec2types.Tag{Key: aws.String(k), Value: aws.String(m[k])})
	}
	return out
}

func ec2TagMap(ts []ec2types.Tag) map[string]string {
	m := make(map[string]string, len(ts))
	for _, t := range ts {
		m[aws.ToString(t.Key)] = aws.ToString(t.Value)
	}
	return m
}

func merge(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		maps.Copy(out, m)
	}
	return out
}

func attachedTo(igw *ec2types.InternetGateway, vpcID *string) bool {
	for _, a := range igw.Attachments {
		if aws.ToString(a.VpcId) == aws.ToString(vpcID) {
			return true
		}
	}
	return false
}

func defaultRoute(rt ec2types.RouteTable) *ec2types.Route {
	for _, r := range rt.Routes {
		if aws.ToString(r.DestinationCidrBlock) == "0.0.0.0/0" {
			return &r
		}
	}
	return nil
}

// routesOK reports whether a tier's default route goes where it should:
// the internet gateway for public subnets, the NAT gateway for private.
func (st *netState) routesOK(rt ec2types.RouteTable, tier string) bool {
	r := defaultRoute(rt)
	if r == nil {
		return false
	}
	if tier == tierPublic {
		return st.igw != nil && aws.ToString(r.GatewayId) == aws.ToString(st.igw.InternetGatewayId)
	}
	return st.nat != nil && aws.ToString(r.NatGatewayId) == aws.ToString(st.nat.NatGatewayId)
}

func associated(rt ec2types.RouteTable, subnetID string) bool {
	for _, a := range rt.Associations {
		if aws.ToString(a.SubnetId) == subnetID {
			return true
		}
	}
	return false
}

// clientToken is a stable idempotency token, so a retried create returns
// the first request's resource instead of making a second.
func clientToken(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}
