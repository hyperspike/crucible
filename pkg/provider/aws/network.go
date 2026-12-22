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
// in each zone, an internet gateway, and a NAT gateway in each zone that
// the zone's private subnet routes through, so losing a zone cuts off
// only that zone. Nodes and the EKS control plane's interfaces live in
// the private subnets; the public ones are for load balancers.
type networks struct{ p *Provider }

// netState is what exists in the cloud for one Network.
type netState struct {
	vpc          *ec2types.Vpc
	dnsHostnames bool
	igw          *ec2types.InternetGateway
	// subnets by subnetKey(tier, zone).
	subnets map[string]ec2types.Subnet
	// routeTables by routeKey(tier, zone): one for the public subnets, and
	// one per zone for the private ones. Before NAT gateways were per zone
	// the private subnets shared one, which has no zone tag and is kept
	// under routeKey(tierPrivate, "") until ensure gives it the first zone.
	routeTables map[string]ec2types.RouteTable
	// nats are the live (pending or available) NAT gateways, by the zone
	// of their subnet.
	nats        map[string]ec2types.NatGateway
	natDeleting bool
	// eips by zone: the zone tag, or else the zone of the NAT gateway
	// using the address. An address with neither, from before NAT gateways
	// were per zone, is kept under "".
	eips map[string]ec2types.Address
}

func subnetKey(tier, zone string) string { return tier + "/" + zone }

// routeKey is a route table's key in netState.routeTables. Public subnets
// share one table; each zone's private subnet has its own.
func routeKey(tier, zone string) string {
	if tier == tierPublic {
		return tierPublic
	}
	return tierPrivate + "/" + zone
}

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
	if st.vpc == nil && len(st.eips) == 0 {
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
	case st.natPending(plan) != "":
		obs.Message = "NAT gateway in " + st.natPending(plan) + " is pending"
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

	for i, zone := range zonesOf(plan) {
		if err := c.ensureNAT(ctx, r, n, st, zone, i == 0); err != nil {
			return err
		}
	}

	if err := c.ensureRoutes(ctx, r, n, st, plan, tierPublic, ""); err != nil {
		return err
	}
	for _, zone := range zonesOf(plan) {
		if err := c.ensureRoutes(ctx, r, n, st, plan, tierPrivate, zone); err != nil {
			return err
		}
	}
	return nil
}

// ensureNAT makes a zone's Elastic IP and its NAT gateway, in the zone's
// public subnet. A Network made when it had one NAT gateway has it, and
// its address, in the first zone: first is set for that zone, so the
// untagged address is adopted there and tagged with the zone.
func (c *networks) ensureNAT(ctx context.Context, r *regional, n *v1alpha1.Network, st *netState, zone string, first bool) error {
	t := tags(n, "", tagZone, zone)
	eip, ok := st.eips[zone]
	if old, legacy := st.eips[""]; !ok && legacy && first {
		if _, err := r.ec2.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{aws.ToString(old.AllocationId)},
			Tags:      ec2Tags(map[string]string{tagZone: zone}),
		}); err != nil {
			return fmt.Errorf("tag NAT address with its zone: %w", err)
		}
		eip, ok = old, true
		delete(st.eips, "")
		st.eips[zone] = eip
	}
	if !ok {
		out, err := r.ec2.AllocateAddress(ctx, &ec2.AllocateAddressInput{
			Domain:            ec2types.DomainTypeVpc,
			TagSpecifications: tagSpec(ec2types.ResourceTypeElasticIp, t, n.Name+"-nat-"+zone),
		})
		if err != nil {
			return fmt.Errorf("allocate NAT address in %s: %w", zone, err)
		}
		eip = ec2types.Address{AllocationId: out.AllocationId}
		st.eips[zone] = eip
	}
	if _, ok := st.nats[zone]; ok {
		return nil
	}
	pub := st.subnets[subnetKey(tierPublic, zone)]
	out, err := r.ec2.CreateNatGateway(ctx, &ec2.CreateNatGatewayInput{
		SubnetId:          pub.SubnetId,
		AllocationId:      eip.AllocationId,
		ClientToken:       aws.String(clientToken(resourceTag(n), aws.ToString(st.vpc.VpcId), aws.ToString(eip.AllocationId))),
		TagSpecifications: tagSpec(ec2types.ResourceTypeNatgateway, t, n.Name+"-"+zone),
	})
	if err != nil {
		return fmt.Errorf("create NAT gateway in %s: %w", zone, err)
	}
	st.nats[zone] = *out.NatGateway
	return nil
}

// ensureRoutes makes a route table, its default route (to the internet
// gateway for the public subnets, the zone's NAT gateway for a private
// one), and its subnet associations. zone is empty for the public table,
// which every public subnet shares.
func (c *networks) ensureRoutes(ctx context.Context, r *regional, n *v1alpha1.Network, st *netState, plan []subnetPlan, tier, zone string) error {
	key := routeKey(tier, zone)
	rt, ok := st.routeTables[key]
	if legacy, found := st.routeTables[routeKey(tierPrivate, "")]; !ok && tier == tierPrivate && found {
		// The private subnets' shared table, from before NAT gateways were
		// per zone, becomes the first zone's to get here. Its subnets in
		// other zones are moved to their own tables below.
		if _, err := r.ec2.CreateTags(ctx, &ec2.CreateTagsInput{
			Resources: []string{aws.ToString(legacy.RouteTableId)},
			Tags:      ec2Tags(map[string]string{tagZone: zone, tagName: n.Name + "-" + tier + "-" + zone}),
		}); err != nil {
			return fmt.Errorf("tag private route table with its zone: %w", err)
		}
		rt, ok = legacy, true
		delete(st.routeTables, routeKey(tierPrivate, ""))
		st.routeTables[key] = rt
	}
	if !ok {
		t, name := tags(n, "", tagTier, tier), n.Name+"-"+tier
		if zone != "" {
			t[tagZone], name = zone, name+"-"+zone
		}
		out, err := r.ec2.CreateRouteTable(ctx, &ec2.CreateRouteTableInput{
			VpcId:             st.vpc.VpcId,
			TagSpecifications: tagSpec(ec2types.ResourceTypeRouteTable, t, name),
		})
		if err != nil {
			return fmt.Errorf("create %s route table: %w", key, err)
		}
		rt = *out.RouteTable
		st.routeTables[key] = rt
	}
	var gw, natGW *string
	if tier == tierPublic {
		gw = st.igw.InternetGatewayId
	} else {
		natGW = st.nats[zone].NatGatewayId
	}
	switch route := defaultRoute(rt); {
	case route == nil:
		if _, err := r.ec2.CreateRoute(ctx, &ec2.CreateRouteInput{
			RouteTableId: rt.RouteTableId, DestinationCidrBlock: aws.String("0.0.0.0/0"), GatewayId: gw, NatGatewayId: natGW,
		}); err != nil {
			return fmt.Errorf("default route for %s subnets: %w", key, err)
		}
	case !st.routesOK(rt, tier, zone):
		// The route points somewhere else, such as a NAT gateway that was
		// deleted and replaced, or another zone's.
		if _, err := r.ec2.ReplaceRoute(ctx, &ec2.ReplaceRouteInput{
			RouteTableId: rt.RouteTableId, DestinationCidrBlock: aws.String("0.0.0.0/0"), GatewayId: gw, NatGatewayId: natGW,
		}); err != nil {
			return fmt.Errorf("default route for %s subnets: %w", key, err)
		}
	}
	for _, sp := range plan {
		if sp.tier != tier || (zone != "" && sp.zone != zone) {
			continue
		}
		sub := st.subnets[subnetKey(tier, sp.zone)]
		if associated(rt, aws.ToString(sub.SubnetId)) {
			continue
		}
		// A subnet has one route table; one associated with another of
		// the Network's tables is moved.
		if assoc := st.association(aws.ToString(sub.SubnetId)); assoc != "" {
			if _, err := r.ec2.ReplaceRouteTableAssociation(ctx, &ec2.ReplaceRouteTableAssociationInput{
				AssociationId: aws.String(assoc), RouteTableId: rt.RouteTableId,
			}); err != nil {
				return fmt.Errorf("move %s subnet %s to its route table: %w", tier, aws.ToString(sub.SubnetId), err)
			}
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

// association finds the association of a subnet with any of the Network's
// route tables.
func (st *netState) association(subnetID string) string {
	for _, rt := range st.routeTables {
		for _, a := range rt.Associations {
			if aws.ToString(a.SubnetId) == subnetID {
				return aws.ToString(a.RouteTableAssociationId)
			}
		}
	}
	return ""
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
	for _, zone := range slices.Sorted(maps.Keys(st.nats)) {
		g := st.nats[zone]
		_, err := r.ec2.DeleteNatGateway(ctx, &ec2.DeleteNatGatewayInput{NatGatewayId: g.NatGatewayId})
		if err != nil && !isCode(err, "NatGatewayNotFound") {
			return fmt.Errorf("delete NAT gateway %s: %w", aws.ToString(g.NatGatewayId), err)
		}
	}
	if len(st.nats) > 0 || st.natDeleting {
		return nil
	}
	for _, zone := range slices.Sorted(maps.Keys(st.eips)) {
		eip := st.eips[zone]
		if _, err := r.ec2.ReleaseAddress(ctx, &ec2.ReleaseAddressInput{AllocationId: eip.AllocationId}); err != nil &&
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
	st := &netState{
		subnets: map[string]ec2types.Subnet{}, routeTables: map[string]ec2types.RouteTable{},
		nats: map[string]ec2types.NatGateway{}, eips: map[string]ec2types.Address{},
	}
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
	// Addresses without a zone tag are sorted out once the NAT gateways
	// are known.
	var untagged []ec2types.Address
	for _, a := range eips.Addresses {
		if zone := ec2TagMap(a.Tags)[tagZone]; zone != "" {
			st.eips[zone] = a
		} else {
			untagged = append(untagged, a)
		}
	}
	if len(vpcs) == 0 {
		for _, a := range untagged {
			st.eips[aws.ToString(a.AllocationId)] = a
		}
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
		tm := ec2TagMap(rt.Tags)
		st.routeTables[routeKey(tm[tagTier], tm[tagZone])] = rt
	}

	nats, err := r.ec2.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{Filter: inVPC})
	if err != nil {
		return nil, fmt.Errorf("describe NAT gateways: %w", err)
	}
	st.sortNATs(nats.NatGateways, untagged)
	return st, nil
}

// sortNATs files the live NAT gateways by the zone of their subnet, and
// the addresses without a zone tag by the gateway that uses them.
func (st *netState) sortNATs(nats []ec2types.NatGateway, untagged []ec2types.Address) {
	zoneOf := map[string]string{}
	for _, s := range st.subnets {
		zoneOf[aws.ToString(s.SubnetId)] = aws.ToString(s.AvailabilityZone)
	}
	for _, g := range nats {
		switch g.State {
		case ec2types.NatGatewayStatePending, ec2types.NatGatewayStateAvailable:
			zone, ok := zoneOf[aws.ToString(g.SubnetId)]
			if !ok {
				// Not in one of the Network's subnets: keep it apart, so
				// Delete still finds it.
				zone = aws.ToString(g.SubnetId)
			}
			if _, dup := st.nats[zone]; dup {
				zone = aws.ToString(g.NatGatewayId)
			}
			st.nats[zone] = g
			for _, a := range g.NatGatewayAddresses {
				for i, u := range untagged {
					if aws.ToString(u.AllocationId) == aws.ToString(a.AllocationId) {
						if _, taken := st.eips[zone]; !taken {
							st.eips[zone] = u
							untagged = slices.Delete(untagged, i, i+1)
						}
						break
					}
				}
			}
		case ec2types.NatGatewayStateDeleting:
			st.natDeleting = true
		}
		// A failed or deleted gateway is ignored; ensure makes a new one.
	}
	// An untagged address no gateway uses is the one NAT gateway's, from
	// before they were per zone, whose gateway failed; ensure adopts it
	// for the first zone. Any more are kept apart, so Delete finds them.
	for i, a := range untagged {
		key := ""
		if i > 0 {
			key = aws.ToString(a.AllocationId)
		}
		st.eips[key] = a
	}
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
	zones := zonesOf(plan)
	for _, zone := range zones {
		if _, ok := st.eips[zone]; !ok {
			m = append(m, "NAT address in "+zone)
		}
		if _, ok := st.nats[zone]; !ok {
			m = append(m, "NAT gateway in "+zone)
		}
	}
	if rt, ok := st.routeTables[routeKey(tierPublic, "")]; !ok || !st.routesOK(rt, tierPublic, "") {
		m = append(m, "public route table")
	} else {
		for _, zone := range zones {
			if sub, ok := st.subnets[subnetKey(tierPublic, zone)]; ok && !associated(rt, aws.ToString(sub.SubnetId)) {
				m = append(m, "public route table association in "+zone)
			}
		}
	}
	for _, zone := range zones {
		rt, ok := st.routeTables[routeKey(tierPrivate, zone)]
		if !ok || !st.routesOK(rt, tierPrivate, zone) {
			m = append(m, "private route table in "+zone)
			continue
		}
		if sub, ok := st.subnets[subnetKey(tierPrivate, zone)]; ok && !associated(rt, aws.ToString(sub.SubnetId)) {
			m = append(m, "private route table association in "+zone)
		}
	}
	return m
}

// natPending names the first zone whose NAT gateway isn't available yet.
func (st *netState) natPending(plan []subnetPlan) string {
	for _, zone := range zonesOf(plan) {
		if st.nats[zone].State != ec2types.NatGatewayStateAvailable {
			return zone
		}
	}
	return ""
}

// zonesOf lists the plan's zones, in order.
func zonesOf(plan []subnetPlan) []string {
	var zones []string
	for _, sp := range plan {
		if sp.tier == tierPrivate {
			zones = append(zones, sp.zone)
		}
	}
	return zones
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

// routesOK reports whether a route table's default route goes where it
// should: the internet gateway for public subnets, the zone's NAT gateway
// for a private one.
func (st *netState) routesOK(rt ec2types.RouteTable, tier, zone string) bool {
	r := defaultRoute(rt)
	if r == nil {
		return false
	}
	if tier == tierPublic {
		return st.igw != nil && aws.ToString(r.GatewayId) == aws.ToString(st.igw.InternetGatewayId)
	}
	g, ok := st.nats[zone]
	return ok && aws.ToString(r.NatGatewayId) == aws.ToString(g.NatGatewayId)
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
