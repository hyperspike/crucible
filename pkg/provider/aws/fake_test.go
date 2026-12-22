package aws

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go"
)

// In-memory stand-ins for the AWS APIs the tests exercise. Each embeds
// its interface, so a call the fake doesn't implement panics, which
// shows up at once in a test.

// testRegion is the fake account's region.
const testRegion = "us-east-1"

func apiErr(code string) error { return &smithy.GenericAPIError{Code: code, Message: code} }

type fakeAWS struct {
	ec2 *fakeEC2
	eks *fakeEKS
	iam *fakeIAM
}

func newFakeAWS() *fakeAWS {
	return &fakeAWS{
		ec2: &fakeEC2{vpcs: map[string]*ec2types.Vpc{}, dns: map[string]bool{}, igws: map[string]*ec2types.InternetGateway{},
			subnets: map[string]*ec2types.Subnet{}, rts: map[string]*ec2types.RouteTable{},
			eips: map[string]*ec2types.Address{}, nats: map[string]*ec2types.NatGateway{}},
		eks: &fakeEKS{clusters: map[string]*ekstypes.Cluster{}, assocs: map[string]*ekstypes.PodIdentityAssociation{}},
		iam: &fakeIAM{roles: map[string]*fakeRole{}},
	}
}

func testProvider() *Provider { return newFakeAWS().provider() }

// provider returns a fresh Provider on the same fake account, as a seed
// and then the cluster's own operator would each build.
func (f *fakeAWS) provider() *Provider {
	p := &Provider{region: testRegion, account: "111111111111", partition: "aws", iam: f.iam}
	p.newRegional = func(string) *regional { return &regional{ec2: f.ec2, eks: f.eks} }
	return p
}

// --- IAM ---

type fakeRole struct {
	role     iamtypes.Role
	attached []string
	inline   map[string]string
}

type fakeIAM struct {
	iamAPI
	mu    sync.Mutex
	roles map[string]*fakeRole
}

func (f *fakeIAM) get(name string) (*fakeRole, error) {
	r, ok := f.roles[name]
	if !ok {
		return nil, apiErr("NoSuchEntity")
	}
	return r, nil
}

func (f *fakeIAM) GetRole(_ context.Context, in *iam.GetRoleInput, _ ...func(*iam.Options)) (*iam.GetRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	role := r.role
	return &iam.GetRoleOutput{Role: &role}, nil
}

func (f *fakeIAM) CreateRole(_ context.Context, in *iam.CreateRoleInput, _ ...func(*iam.Options)) (*iam.CreateRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.roles[*in.RoleName]; ok {
		return nil, apiErr("EntityAlreadyExists")
	}
	r := &fakeRole{role: iamtypes.Role{
		RoleName: in.RoleName, Arn: aws.String("arn:aws:iam::111111111111:role/" + *in.RoleName),
		// IAM returns policy documents URL-encoded.
		AssumeRolePolicyDocument: aws.String(url.QueryEscape(*in.AssumeRolePolicyDocument)),
		Tags:                     in.Tags,
	}, inline: map[string]string{}}
	f.roles[*in.RoleName] = r
	return &iam.CreateRoleOutput{Role: &r.role}, nil
}

func (f *fakeIAM) UpdateAssumeRolePolicy(_ context.Context, in *iam.UpdateAssumeRolePolicyInput, _ ...func(*iam.Options)) (*iam.UpdateAssumeRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	r.role.AssumeRolePolicyDocument = aws.String(url.QueryEscape(*in.PolicyDocument))
	return &iam.UpdateAssumeRolePolicyOutput{}, nil
}

func (f *fakeIAM) DeleteRole(_ context.Context, in *iam.DeleteRoleInput, _ ...func(*iam.Options)) (*iam.DeleteRoleOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	if len(r.attached) > 0 || len(r.inline) > 0 {
		return nil, apiErr("DeleteConflict")
	}
	delete(f.roles, *in.RoleName)
	return &iam.DeleteRoleOutput{}, nil
}

func (f *fakeIAM) AttachRolePolicy(_ context.Context, in *iam.AttachRolePolicyInput, _ ...func(*iam.Options)) (*iam.AttachRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(r.attached, *in.PolicyArn) {
		r.attached = append(r.attached, *in.PolicyArn)
	}
	return &iam.AttachRolePolicyOutput{}, nil
}

func (f *fakeIAM) DetachRolePolicy(_ context.Context, in *iam.DetachRolePolicyInput, _ ...func(*iam.Options)) (*iam.DetachRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	r.attached = slices.DeleteFunc(r.attached, func(a string) bool { return a == *in.PolicyArn })
	return &iam.DetachRolePolicyOutput{}, nil
}

func (f *fakeIAM) ListAttachedRolePolicies(_ context.Context, in *iam.ListAttachedRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	out := &iam.ListAttachedRolePoliciesOutput{}
	for _, a := range r.attached {
		out.AttachedPolicies = append(out.AttachedPolicies, iamtypes.AttachedPolicy{PolicyArn: aws.String(a)})
	}
	return out, nil
}

func (f *fakeIAM) ListRolePolicies(_ context.Context, in *iam.ListRolePoliciesInput, _ ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	return &iam.ListRolePoliciesOutput{PolicyNames: sortedKeys(r.inline)}, nil
}

func (f *fakeIAM) GetRolePolicy(_ context.Context, in *iam.GetRolePolicyInput, _ ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	doc, ok := r.inline[*in.PolicyName]
	if !ok {
		return nil, apiErr("NoSuchEntity")
	}
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.QueryEscape(doc))}, nil
}

func (f *fakeIAM) PutRolePolicy(_ context.Context, in *iam.PutRolePolicyInput, _ ...func(*iam.Options)) (*iam.PutRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	r.inline[*in.PolicyName] = *in.PolicyDocument
	return &iam.PutRolePolicyOutput{}, nil
}

func (f *fakeIAM) DeleteRolePolicy(_ context.Context, in *iam.DeleteRolePolicyInput, _ ...func(*iam.Options)) (*iam.DeleteRolePolicyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, err := f.get(*in.RoleName)
	if err != nil {
		return nil, err
	}
	delete(r.inline, *in.PolicyName)
	return &iam.DeleteRolePolicyOutput{}, nil
}

func (f *fakeIAM) ListInstanceProfilesForRole(context.Context, *iam.ListInstanceProfilesForRoleInput, ...func(*iam.Options)) (*iam.ListInstanceProfilesForRoleOutput, error) {
	return &iam.ListInstanceProfilesForRoleOutput{}, nil
}

// --- EKS: Pod Identity associations only ---

type fakeEKS struct {
	eksAPI
	mu       sync.Mutex
	clusters map[string]*ekstypes.Cluster
	assocs   map[string]*ekstypes.PodIdentityAssociation
	nextID   int
	// entries are access entries by cluster and principal, each with the
	// access policies associated with it.
	entries map[string][]string
}

func (f *fakeEKS) ListPodIdentityAssociations(_ context.Context, in *eks.ListPodIdentityAssociationsInput, _ ...func(*eks.Options)) (*eks.ListPodIdentityAssociationsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.clusters[*in.ClusterName]; !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	out := &eks.ListPodIdentityAssociationsOutput{}
	for _, a := range f.assocs {
		if *a.ClusterName == *in.ClusterName && *a.Namespace == *in.Namespace && *a.ServiceAccount == *in.ServiceAccount {
			out.Associations = append(out.Associations, ekstypes.PodIdentityAssociationSummary{
				ClusterName: a.ClusterName, AssociationId: a.AssociationId,
			})
		}
	}
	return out, nil
}

func (f *fakeEKS) DescribePodIdentityAssociation(_ context.Context, in *eks.DescribePodIdentityAssociationInput, _ ...func(*eks.Options)) (*eks.DescribePodIdentityAssociationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.assocs[*in.AssociationId]
	if !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	cp := *a
	return &eks.DescribePodIdentityAssociationOutput{Association: &cp}, nil
}

func (f *fakeEKS) CreatePodIdentityAssociation(_ context.Context, in *eks.CreatePodIdentityAssociationInput, _ ...func(*eks.Options)) (*eks.CreatePodIdentityAssociationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.assocs {
		if *a.ClusterName == *in.ClusterName && *a.Namespace == *in.Namespace && *a.ServiceAccount == *in.ServiceAccount {
			return nil, apiErr("ResourceInUseException")
		}
	}
	f.nextID++
	id := fmt.Sprintf("a-%d", f.nextID)
	a := &ekstypes.PodIdentityAssociation{
		AssociationId: aws.String(id), AssociationArn: aws.String("arn:aws:eks:assoc/" + id),
		ClusterName: in.ClusterName, Namespace: in.Namespace, ServiceAccount: in.ServiceAccount,
		RoleArn: in.RoleArn, Tags: in.Tags,
	}
	f.assocs[id] = a
	return &eks.CreatePodIdentityAssociationOutput{Association: a}, nil
}

func (f *fakeEKS) UpdatePodIdentityAssociation(_ context.Context, in *eks.UpdatePodIdentityAssociationInput, _ ...func(*eks.Options)) (*eks.UpdatePodIdentityAssociationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.assocs[*in.AssociationId]
	if !ok {
		return nil, apiErr("ResourceNotFoundException")
	}
	a.RoleArn = in.RoleArn
	return &eks.UpdatePodIdentityAssociationOutput{}, nil
}

func (f *fakeEKS) DeletePodIdentityAssociation(_ context.Context, in *eks.DeletePodIdentityAssociationInput, _ ...func(*eks.Options)) (*eks.DeletePodIdentityAssociationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.assocs, *in.AssociationId)
	return &eks.DeletePodIdentityAssociationOutput{}, nil
}

// --- EC2: what a Network uses ---

type fakeEC2 struct {
	ec2API
	mu      sync.Mutex
	next    int
	vpcs    map[string]*ec2types.Vpc
	dns     map[string]bool
	igws    map[string]*ec2types.InternetGateway
	subnets map[string]*ec2types.Subnet
	rts     map[string]*ec2types.RouteTable
	eips    map[string]*ec2types.Address
	nats    map[string]*ec2types.NatGateway
	// calls counts mutating calls, to check that a second Ensure is a
	// no-op.
	calls int
}

func (f *fakeEC2) id(prefix string) string {
	f.next++
	f.calls++
	return fmt.Sprintf("%s-%04d", prefix, f.next)
}

func tagsOf(specs []ec2types.TagSpecification) []ec2types.Tag {
	if len(specs) == 0 {
		return nil
	}
	return specs[0].Tags
}

// matches applies the filters the provider uses: tags and vpc-id.
func matches(filters []ec2types.Filter, tags []ec2types.Tag, vpcID string) bool {
	tm := ec2TagMap(tags)
	for _, flt := range filters {
		name := aws.ToString(flt.Name)
		switch {
		case strings.HasPrefix(name, "tag:"):
			if !slices.Contains(flt.Values, tm[strings.TrimPrefix(name, "tag:")]) {
				return false
			}
		case name == "vpc-id":
			if !slices.Contains(flt.Values, vpcID) {
				return false
			}
		}
	}
	return true
}

func (f *fakeEC2) DescribeVpcs(_ context.Context, in *ec2.DescribeVpcsInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeVpcsOutput{}
	for _, id := range in.VpcIds {
		if _, ok := f.vpcs[id]; !ok {
			return nil, apiErr("InvalidVpcID.NotFound")
		}
	}
	for _, id := range sortedKeys(mapKeys(f.vpcs)) {
		v := f.vpcs[id]
		if (len(in.VpcIds) == 0 || slices.Contains(in.VpcIds, id)) && matches(in.Filters, v.Tags, id) {
			out.Vpcs = append(out.Vpcs, *v)
		}
	}
	return out, nil
}

func (f *fakeEC2) CreateVpc(_ context.Context, in *ec2.CreateVpcInput, _ ...func(*ec2.Options)) (*ec2.CreateVpcOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := &ec2types.Vpc{VpcId: aws.String(f.id("vpc")), CidrBlock: in.CidrBlock, State: ec2types.VpcStateAvailable, Tags: tagsOf(in.TagSpecifications)}
	f.vpcs[*v.VpcId] = v
	return &ec2.CreateVpcOutput{Vpc: v}, nil
}

func (f *fakeEC2) DescribeVpcAttribute(_ context.Context, in *ec2.DescribeVpcAttributeInput, _ ...func(*ec2.Options)) (*ec2.DescribeVpcAttributeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return &ec2.DescribeVpcAttributeOutput{EnableDnsHostnames: &ec2types.AttributeBooleanValue{Value: aws.Bool(f.dns[*in.VpcId])}}, nil
}

func (f *fakeEC2) ModifyVpcAttribute(_ context.Context, in *ec2.ModifyVpcAttributeInput, _ ...func(*ec2.Options)) (*ec2.ModifyVpcAttributeOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	f.dns[*in.VpcId] = aws.ToBool(in.EnableDnsHostnames.Value)
	return &ec2.ModifyVpcAttributeOutput{}, nil
}

func (f *fakeEC2) DeleteVpc(_ context.Context, in *ec2.DeleteVpcInput, _ ...func(*ec2.Options)) (*ec2.DeleteVpcOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, s := range f.subnets {
		if *s.VpcId == *in.VpcId {
			return nil, apiErr("DependencyViolation")
		}
	}
	delete(f.vpcs, *in.VpcId)
	return &ec2.DeleteVpcOutput{}, nil
}

func (f *fakeEC2) DescribeAvailabilityZones(context.Context, *ec2.DescribeAvailabilityZonesInput, ...func(*ec2.Options)) (*ec2.DescribeAvailabilityZonesOutput, error) {
	out := &ec2.DescribeAvailabilityZonesOutput{}
	for _, z := range []string{"us-east-1d", zoneA, zoneC, zoneB} {
		out.AvailabilityZones = append(out.AvailabilityZones, ec2types.AvailabilityZone{ZoneName: aws.String(z)})
	}
	return out, nil
}

func (f *fakeEC2) DescribeInternetGateways(_ context.Context, in *ec2.DescribeInternetGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeInternetGatewaysOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeInternetGatewaysOutput{}
	for _, g := range f.igws {
		if matches(in.Filters, g.Tags, "") {
			out.InternetGateways = append(out.InternetGateways, *g)
		}
	}
	return out, nil
}

func (f *fakeEC2) CreateInternetGateway(_ context.Context, in *ec2.CreateInternetGatewayInput, _ ...func(*ec2.Options)) (*ec2.CreateInternetGatewayOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := &ec2types.InternetGateway{InternetGatewayId: aws.String(f.id("igw")), Tags: tagsOf(in.TagSpecifications)}
	f.igws[*g.InternetGatewayId] = g
	cp := *g
	return &ec2.CreateInternetGatewayOutput{InternetGateway: &cp}, nil
}

func (f *fakeEC2) AttachInternetGateway(_ context.Context, in *ec2.AttachInternetGatewayInput, _ ...func(*ec2.Options)) (*ec2.AttachInternetGatewayOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	g := f.igws[*in.InternetGatewayId]
	g.Attachments = append(g.Attachments, ec2types.InternetGatewayAttachment{VpcId: in.VpcId})
	return &ec2.AttachInternetGatewayOutput{}, nil
}

func (f *fakeEC2) DetachInternetGateway(_ context.Context, in *ec2.DetachInternetGatewayInput, _ ...func(*ec2.Options)) (*ec2.DetachInternetGatewayOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.igws[*in.InternetGatewayId].Attachments = nil
	return &ec2.DetachInternetGatewayOutput{}, nil
}

func (f *fakeEC2) DeleteInternetGateway(_ context.Context, in *ec2.DeleteInternetGatewayInput, _ ...func(*ec2.Options)) (*ec2.DeleteInternetGatewayOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.igws, *in.InternetGatewayId)
	return &ec2.DeleteInternetGatewayOutput{}, nil
}

func (f *fakeEC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeSubnetsOutput{}
	for _, id := range sortedKeys(mapKeys(f.subnets)) {
		s := f.subnets[id]
		if matches(in.Filters, s.Tags, *s.VpcId) {
			out.Subnets = append(out.Subnets, *s)
		}
	}
	return out, nil
}

func (f *fakeEC2) CreateSubnet(_ context.Context, in *ec2.CreateSubnetInput, _ ...func(*ec2.Options)) (*ec2.CreateSubnetOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := &ec2types.Subnet{SubnetId: aws.String(f.id("subnet")), VpcId: in.VpcId, CidrBlock: in.CidrBlock,
		AvailabilityZone: in.AvailabilityZone, Tags: tagsOf(in.TagSpecifications)}
	f.subnets[*s.SubnetId] = s
	return &ec2.CreateSubnetOutput{Subnet: s}, nil
}

func (f *fakeEC2) DeleteSubnet(_ context.Context, in *ec2.DeleteSubnetInput, _ ...func(*ec2.Options)) (*ec2.DeleteSubnetOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, n := range f.nats {
		if *n.SubnetId == *in.SubnetId {
			return nil, apiErr("DependencyViolation")
		}
	}
	delete(f.subnets, *in.SubnetId)
	return &ec2.DeleteSubnetOutput{}, nil
}

func (f *fakeEC2) DescribeRouteTables(_ context.Context, in *ec2.DescribeRouteTablesInput, _ ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeRouteTablesOutput{}
	for _, rt := range f.rts {
		if matches(in.Filters, rt.Tags, *rt.VpcId) {
			out.RouteTables = append(out.RouteTables, *rt)
		}
	}
	return out, nil
}

func (f *fakeEC2) CreateRouteTable(_ context.Context, in *ec2.CreateRouteTableInput, _ ...func(*ec2.Options)) (*ec2.CreateRouteTableOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt := &ec2types.RouteTable{RouteTableId: aws.String(f.id("rtb")), VpcId: in.VpcId, Tags: tagsOf(in.TagSpecifications)}
	f.rts[*rt.RouteTableId] = rt
	cp := *rt
	return &ec2.CreateRouteTableOutput{RouteTable: &cp}, nil
}

func (f *fakeEC2) CreateRoute(_ context.Context, in *ec2.CreateRouteInput, _ ...func(*ec2.Options)) (*ec2.CreateRouteOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	rt := f.rts[*in.RouteTableId]
	if defaultRoute(*rt) != nil {
		return nil, apiErr("RouteAlreadyExists")
	}
	rt.Routes = append(rt.Routes, ec2types.Route{DestinationCidrBlock: in.DestinationCidrBlock,
		GatewayId: in.GatewayId, NatGatewayId: in.NatGatewayId, State: ec2types.RouteStateActive})
	return &ec2.CreateRouteOutput{}, nil
}

func (f *fakeEC2) ReplaceRoute(_ context.Context, in *ec2.ReplaceRouteInput, _ ...func(*ec2.Options)) (*ec2.ReplaceRouteOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	rt := f.rts[*in.RouteTableId]
	rt.Routes = []ec2types.Route{{DestinationCidrBlock: in.DestinationCidrBlock,
		GatewayId: in.GatewayId, NatGatewayId: in.NatGatewayId, State: ec2types.RouteStateActive}}
	return &ec2.ReplaceRouteOutput{}, nil
}

func (f *fakeEC2) AssociateRouteTable(_ context.Context, in *ec2.AssociateRouteTableInput, _ ...func(*ec2.Options)) (*ec2.AssociateRouteTableOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rt := f.rts[*in.RouteTableId]
	rt.Associations = append(rt.Associations, ec2types.RouteTableAssociation{
		RouteTableAssociationId: aws.String(f.id("rtbassoc")), SubnetId: in.SubnetId, Main: aws.Bool(false)})
	return &ec2.AssociateRouteTableOutput{}, nil
}

func (f *fakeEC2) ReplaceRouteTableAssociation(_ context.Context, in *ec2.ReplaceRouteTableAssociationInput, _ ...func(*ec2.Options)) (*ec2.ReplaceRouteTableAssociationOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	var moved *ec2types.RouteTableAssociation
	for _, rt := range f.rts {
		var keep []ec2types.RouteTableAssociation
		for _, a := range rt.Associations {
			if *a.RouteTableAssociationId == *in.AssociationId {
				moved = &a
				continue
			}
			keep = append(keep, a)
		}
		rt.Associations = keep
	}
	if moved == nil {
		return nil, apiErr("InvalidAssociationID.NotFound")
	}
	to := f.rts[*in.RouteTableId]
	to.Associations = append(slices.Clone(to.Associations), ec2types.RouteTableAssociation{
		RouteTableAssociationId: aws.String(f.id("rtbassoc")), SubnetId: moved.SubnetId, Main: aws.Bool(false)})
	return &ec2.ReplaceRouteTableAssociationOutput{}, nil
}

// CreateTags tags the route tables and addresses a Network migrates.
func (f *fakeEC2) CreateTags(_ context.Context, in *ec2.CreateTagsInput, _ ...func(*ec2.Options)) (*ec2.CreateTagsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	set := func(ts []ec2types.Tag) []ec2types.Tag {
		m := ec2TagMap(ts)
		maps.Copy(m, ec2TagMap(in.Tags))
		return ec2Tags(m)
	}
	for _, id := range in.Resources {
		switch {
		case f.rts[id] != nil:
			f.rts[id].Tags = set(f.rts[id].Tags)
		case f.eips[id] != nil:
			f.eips[id].Tags = set(f.eips[id].Tags)
		default:
			return nil, fmt.Errorf("fake CreateTags: unknown resource %s", id)
		}
	}
	return &ec2.CreateTagsOutput{}, nil
}

func (f *fakeEC2) DisassociateRouteTable(_ context.Context, in *ec2.DisassociateRouteTableInput, _ ...func(*ec2.Options)) (*ec2.DisassociateRouteTableOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Build new slices: Describe's copies share the old ones.
	for _, rt := range f.rts {
		var keep []ec2types.RouteTableAssociation
		for _, a := range rt.Associations {
			if *a.RouteTableAssociationId != *in.AssociationId {
				keep = append(keep, a)
			}
		}
		rt.Associations = keep
	}
	return &ec2.DisassociateRouteTableOutput{}, nil
}

func (f *fakeEC2) DeleteRouteTable(_ context.Context, in *ec2.DeleteRouteTableInput, _ ...func(*ec2.Options)) (*ec2.DeleteRouteTableOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.rts, *in.RouteTableId)
	return &ec2.DeleteRouteTableOutput{}, nil
}

func (f *fakeEC2) DescribeAddresses(_ context.Context, in *ec2.DescribeAddressesInput, _ ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeAddressesOutput{}
	for _, a := range f.eips {
		if matches(in.Filters, a.Tags, "") {
			out.Addresses = append(out.Addresses, *a)
		}
	}
	return out, nil
}

func (f *fakeEC2) AllocateAddress(_ context.Context, in *ec2.AllocateAddressInput, _ ...func(*ec2.Options)) (*ec2.AllocateAddressOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a := &ec2types.Address{AllocationId: aws.String(f.id("eipalloc")), Tags: tagsOf(in.TagSpecifications)}
	f.eips[*a.AllocationId] = a
	return &ec2.AllocateAddressOutput{AllocationId: a.AllocationId}, nil
}

func (f *fakeEC2) ReleaseAddress(_ context.Context, in *ec2.ReleaseAddressInput, _ ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.eips, *in.AllocationId)
	return &ec2.ReleaseAddressOutput{}, nil
}

// DescribeNatGateways moves each gateway one state along per call:
// pending becomes available, deleting becomes deleted (and is dropped).
func (f *fakeEC2) DescribeNatGateways(_ context.Context, in *ec2.DescribeNatGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := &ec2.DescribeNatGatewaysOutput{}
	for id, n := range f.nats {
		if !matches(in.Filter, n.Tags, *n.VpcId) {
			continue
		}
		out.NatGateways = append(out.NatGateways, *n)
		switch n.State {
		case ec2types.NatGatewayStatePending:
			n.State = ec2types.NatGatewayStateAvailable
		case ec2types.NatGatewayStateDeleting:
			delete(f.nats, id)
		}
	}
	return out, nil
}

func (f *fakeEC2) CreateNatGateway(_ context.Context, in *ec2.CreateNatGatewayInput, _ ...func(*ec2.Options)) (*ec2.CreateNatGatewayOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sub := f.subnets[*in.SubnetId]
	n := &ec2types.NatGateway{NatGatewayId: aws.String(f.id("nat")), SubnetId: in.SubnetId, VpcId: sub.VpcId,
		State: ec2types.NatGatewayStatePending, Tags: tagsOf(in.TagSpecifications),
		NatGatewayAddresses: []ec2types.NatGatewayAddress{{AllocationId: in.AllocationId}}}
	f.nats[*n.NatGatewayId] = n
	cp := *n
	return &ec2.CreateNatGatewayOutput{NatGateway: &cp}, nil
}

func (f *fakeEC2) DeleteNatGateway(_ context.Context, in *ec2.DeleteNatGatewayInput, _ ...func(*ec2.Options)) (*ec2.DeleteNatGatewayOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nats[*in.NatGatewayId].State = ec2types.NatGatewayStateDeleting
	return &ec2.DeleteNatGatewayOutput{}, nil
}

func mapKeys[V any](m map[string]V) map[string]string {
	out := make(map[string]string, len(m))
	for k := range m {
		out[k] = k
	}
	return out
}
