package gcp

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"google.golang.org/api/compute/v1"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// Names inside a Network.
const (
	// podsRange and servicesRange are the subnet's secondary ranges, for
	// GKE's VPC-native pod and Service addresses.
	podsRange     = "pods"
	servicesRange = "services"
	// natName is the Cloud NAT config on the network's router.
	natName = "crucible-nat"
)

// networks manages a Network as a custom-mode VPC network with one subnet
// in the region, and a Cloud Router with Cloud NAT so that private nodes
// can reach the internet. GCP networks are global and their subnets are
// regional, spanning every zone, so spec.zones has no part here.
type networks struct{ p *Provider }

// netState is what exists in the cloud for one Network.
type netState struct {
	net    *compute.Network
	subnet *compute.Subnetwork
	router *compute.Router
}

// rangePlan is the subnet's address ranges, carved from spec.cidr.
type rangePlan struct {
	nodes, pods, services string
}

func (c *networks) Observe(ctx context.Context, n *v1alpha1.Network) (provider.Observation, error) {
	region := c.p.regionOf(n)
	st, err := c.load(ctx, n, region)
	if err != nil {
		return provider.Observation{}, err
	}
	if st.net == nil && st.subnet == nil && st.router == nil {
		return provider.Observation{}, nil
	}
	obs := provider.Observation{Exists: true}
	if st.net == nil {
		obs.Message = "VPC network missing"
		return obs, nil
	}
	obs.ExternalID = c.p.networkPath(st.net.Name)
	n.Status.SubnetIDs = nil
	if st.subnet != nil {
		n.Status.SubnetIDs = []string{c.p.subnetPath(region, st.subnet.Name)}
	}
	plan, err := planRanges(n.Spec.CIDR)
	if err != nil {
		return obs, err
	}
	drift := st.drift(plan)
	obs.UpToDate = len(drift) == 0
	obs.Ready = obs.UpToDate
	if !obs.UpToDate {
		obs.Message = "out of date: " + strings.Join(drift, ", ")
	}
	return obs, nil
}

func (st *netState) drift(plan rangePlan) []string {
	var d []string
	switch {
	case st.subnet == nil:
		d = append(d, "subnet missing")
	case !plan.matches(st.subnet):
		d = append(d, fmt.Sprintf("subnet ranges are %s, spec wants %s", describeRanges(st.subnet), plan))
	case !st.subnet.PrivateIpGoogleAccess:
		d = append(d, "Private Google Access off")
	}
	switch {
	case st.router == nil:
		d = append(d, "Cloud Router missing")
	case !hasNAT(st.router):
		d = append(d, "Cloud NAT missing")
	}
	return d
}

func (c *networks) Create(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

func (c *networks) Update(ctx context.Context, n *v1alpha1.Network) error { return c.ensure(ctx, n) }

// ensure creates whatever part of the Network is missing. Create and
// Update are the same, so a run interrupted half-way is finished by the
// next one. Each Compute Engine call waits for its operation, so the
// network exists before its subnet is made.
func (c *networks) ensure(ctx context.Context, n *v1alpha1.Network) error {
	region := c.p.regionOf(n)
	plan, err := planRanges(n.Spec.CIDR)
	if err != nil {
		return err
	}
	st, err := c.load(ctx, n, region)
	if err != nil {
		return err
	}
	if st.subnet != nil && !plan.matches(st.subnet) {
		return fmt.Errorf("a Network's cidr can't change (its subnet has %s, spec wants %s): create a new Network",
			describeRanges(st.subnet), plan)
	}
	name := networkName(n.Name)
	desc := description(n, "")

	if st.net == nil {
		err := c.p.compute.InsertNetwork(ctx, c.p.project, &compute.Network{
			Name:                  name,
			Description:           desc,
			AutoCreateSubnetworks: false,
			RoutingConfig:         &compute.NetworkRoutingConfig{RoutingMode: "REGIONAL"},
			ForceSendFields:       []string{"AutoCreateSubnetworks"},
		})
		if err != nil && !isConflict(err) {
			return fmt.Errorf("create VPC network %s: %w", name, err)
		}
	}

	switch {
	case st.subnet == nil:
		err := c.p.compute.InsertSubnetwork(ctx, c.p.project, region, &compute.Subnetwork{
			Name:        name,
			Description: desc,
			Network:     c.p.networkPath(name),
			IpCidrRange: plan.nodes,
			SecondaryIpRanges: []*compute.SubnetworkSecondaryRange{
				{RangeName: podsRange, IpCidrRange: plan.pods},
				{RangeName: servicesRange, IpCidrRange: plan.services},
			},
			// Private nodes reach Google APIs (Artifact Registry, the
			// metadata server's token exchange) without going through NAT.
			PrivateIpGoogleAccess: true,
		})
		if err != nil && !isConflict(err) {
			return fmt.Errorf("create subnet %s: %w", name, err)
		}
	case !st.subnet.PrivateIpGoogleAccess:
		if err := c.p.compute.SetPrivateIPGoogleAccess(ctx, c.p.project, region, name, true); err != nil {
			return fmt.Errorf("enable Private Google Access on subnet %s: %w", name, err)
		}
	}

	switch rname := routerName(n.Name); {
	case st.router == nil:
		err := c.p.compute.InsertRouter(ctx, c.p.project, region, &compute.Router{
			Name:        rname,
			Description: desc,
			Network:     c.p.networkPath(name),
			Nats:        []*compute.RouterNat{nat()},
		})
		if err != nil && !isConflict(err) {
			return fmt.Errorf("create Cloud Router %s: %w", rname, err)
		}
	case !hasNAT(st.router):
		// A patch replaces the list, so keep any NAT someone else added.
		if err := c.p.compute.PatchRouter(ctx, c.p.project, region, rname, &compute.Router{
			Nats: append(slices.Clone(st.router.Nats), nat()),
		}); err != nil {
			return fmt.Errorf("add Cloud NAT to router %s: %w", rname, err)
		}
	}
	return nil
}

// nat is the Cloud NAT config: every subnet's ranges, through addresses
// Google allocates.
func nat() *compute.RouterNat {
	return &compute.RouterNat{
		Name:                          natName,
		NatIpAllocateOption:           "AUTO_ONLY",
		SourceSubnetworkIpRangesToNat: "ALL_SUBNETWORKS_ALL_IP_RANGES",
	}
}

func hasNAT(r *compute.Router) bool {
	return slices.ContainsFunc(r.Nats, func(n *compute.RouterNat) bool { return n.Name == natName })
}

// Delete deletes the router, the subnet, then the network. Each call
// waits for its operation, so all three go in one pass. GKE's firewall
// rules and load balancers live in the network too: delete the Cluster
// first, or the network's deletion fails and says what's still in it.
func (c *networks) Delete(ctx context.Context, n *v1alpha1.Network) error {
	region := c.p.regionOf(n)
	st, err := c.load(ctx, n, region)
	if err != nil {
		return err
	}
	if st.router != nil {
		if err := c.p.compute.DeleteRouter(ctx, c.p.project, region, st.router.Name); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete Cloud Router %s: %w", st.router.Name, err)
		}
	}
	if st.subnet != nil {
		if err := c.p.compute.DeleteSubnetwork(ctx, c.p.project, region, st.subnet.Name); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete subnet %s: %w", st.subnet.Name, err)
		}
	}
	if st.net != nil {
		if err := c.p.compute.DeleteNetwork(ctx, c.p.project, st.net.Name); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete VPC network %s: %w", st.net.Name, err)
		}
	}
	return nil
}

// load finds the Network's parts by their names, refusing any that
// crucible didn't make for n.
func (c *networks) load(ctx context.Context, n *v1alpha1.Network, region string) (*netState, error) {
	st := &netState{}
	name := networkName(n.Name)
	net, err := c.p.compute.GetNetwork(ctx, c.p.project, name)
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("VPC network %s: %w", name, err)
	case !ownsDescription(net.Description, n):
		return nil, errNotOurs("VPC network", name, n)
	default:
		st.net = net
	}
	if st.subnet, err = c.p.subnet(ctx, n, region); err != nil {
		return nil, err
	}
	rname := routerName(n.Name)
	r, err := c.p.compute.GetRouter(ctx, c.p.project, region, rname)
	switch {
	case isNotFound(err):
	case err != nil:
		return nil, fmt.Errorf("router %s: %w", rname, err)
	case !ownsDescription(r.Description, n):
		return nil, errNotOurs("Cloud Router", rname, n)
	default:
		st.router = r
	}
	return st, nil
}

// subnet returns the Network's subnet in region, or nil.
func (p *Provider) subnet(ctx context.Context, n *v1alpha1.Network, region string) (*compute.Subnetwork, error) {
	name := networkName(n.Name)
	s, err := p.compute.GetSubnetwork(ctx, p.project, region, name)
	switch {
	case isNotFound(err):
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("subnet %s: %w", name, err)
	case !ownsDescription(s.Description, n):
		return nil, errNotOurs("subnet", name, n)
	}
	return s, nil
}

// planRanges carves the subnet's ranges from cidr. Pods get the upper
// half, since each node takes a /24 of it; nodes and Services each get a
// sixteenth. A /16 gives nodes a /20, Services a /20 and pods a /17,
// enough for 128 nodes.
func planRanges(cidr string) (rangePlan, error) {
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return rangePlan{}, fmt.Errorf("cidr %q: %w", cidr, err)
	}
	if !pfx.Addr().Is4() {
		return rangePlan{}, fmt.Errorf("cidr %s: only IPv4 is supported", cidr)
	}
	if pfx.Masked() != pfx {
		return rangePlan{}, fmt.Errorf("cidr %s has host bits set; did you mean %s?", cidr, pfx.Masked())
	}
	// A /20 leaves pods a /21: eight nodes at a /24 each.
	if pfx.Bits() > 20 {
		return rangePlan{}, fmt.Errorf("cidr %s is too small for GKE: use a /20 or larger", cidr)
	}
	sixteenths, halves := split(pfx, 4), split(pfx, 1)
	return rangePlan{
		nodes:    sixteenths[0].String(),
		services: sixteenths[1].String(),
		pods:     halves[1].String(),
	}, nil
}

// split divides pfx into 2^bits equal parts.
func split(pfx netip.Prefix, bits int) []netip.Prefix {
	size := pfx.Bits() + bits
	step := uint32(1) << (32 - size)
	a := pfx.Addr().As4()
	base := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	out := make([]netip.Prefix, 0, 1<<bits)
	for i := range uint32(1) << bits {
		v := base + i*step
		out = append(out, netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), size)) //nolint:gosec // each byte of the address
	}
	return out
}

func (r rangePlan) String() string {
	return fmt.Sprintf("nodes %s, pods %s, services %s", r.nodes, r.pods, r.services)
}

func (r rangePlan) matches(s *compute.Subnetwork) bool {
	return s.IpCidrRange == r.nodes && secondary(s, podsRange) == r.pods && secondary(s, servicesRange) == r.services
}

func describeRanges(s *compute.Subnetwork) string {
	return rangePlan{nodes: s.IpCidrRange, pods: secondary(s, podsRange), services: secondary(s, servicesRange)}.String()
}

func secondary(s *compute.Subnetwork, name string) string {
	for _, r := range s.SecondaryIpRanges {
		if r.RangeName == name {
			return r.IpCidrRange
		}
	}
	return ""
}
