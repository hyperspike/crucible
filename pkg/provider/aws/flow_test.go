package aws

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	ekstypes "github.com/aws/aws-sdk-go-v2/service/eks/types"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// ensureReady calls Ensure until the resource is Ready, as the seed and
// the reconciler do.
func ensureReady[T v1alpha1.Managed](t *testing.T, c provider.ExternalClient[T], obj T) provider.Observation {
	t.Helper()
	for range 10 {
		obs, err := provider.Ensure(context.Background(), c, obj)
		if err != nil {
			t.Fatalf("ensure: %v", err)
		}
		if obs.Ready {
			return obs
		}
	}
	t.Fatal("not Ready after 10 rounds")
	return provider.Observation{}
}

// deleteAll calls Delete until Observe finds nothing, as the reconciler's
// finalizer does.
func deleteAll[T v1alpha1.Managed](t *testing.T, c provider.ExternalClient[T], obj T) {
	t.Helper()
	ctx := context.Background()
	for range 10 {
		obs, err := c.Observe(ctx, obj)
		if err != nil {
			t.Fatalf("observe: %v", err)
		}
		if !obs.Exists {
			return
		}
		if err := c.Delete(ctx, obj); err != nil {
			t.Fatalf("delete: %v", err)
		}
	}
	t.Fatal("still exists after 10 deletes")
}

func network() *v1alpha1.Network {
	return &v1alpha1.Network{
		Name: "main", Namespace: testNamespace,
		Spec: v1alpha1.NetworkSpec{CIDR: "10.20.0.0/16"},
	}
}

func TestNetworkLifecycle(t *testing.T) {
	f := newFakeAWS()
	// A VPC someone else made, with no crucible tags. It must be left alone.
	f.ec2.vpcs["vpc-theirs"] = &ec2types.Vpc{VpcId: aws.String("vpc-theirs"), CidrBlock: aws.String("10.20.0.0/16"),
		Tags: []ec2types.Tag{{Key: aws.String(tagName), Value: aws.String("main")}}}

	n := network()
	seed := f.provider().Networks()
	checkNetworkCreated(t, f, seed, n)
	checkNetworkAdopted(t, f, n)
	checkNATReplaced(t, f, seed, n)

	changed := network()
	changed.Spec.CIDR = "10.30.0.0/16"
	changed.Status = n.Status
	if _, err := provider.Ensure(context.Background(), seed, changed); err == nil || !strings.Contains(err.Error(), "can't change") {
		t.Errorf("changing the CIDR: %v", err)
	}

	deleteAll(t, seed, n)
	if len(f.ec2.vpcs) != 1 || f.ec2.vpcs["vpc-theirs"] == nil ||
		len(f.ec2.subnets)+len(f.ec2.igws)+len(f.ec2.rts)+len(f.ec2.eips)+len(f.ec2.nats) != 0 {
		t.Errorf("left behind: %d VPCs, %d subnets, %d gateways, %d route tables, %d addresses, %d NAT gateways",
			len(f.ec2.vpcs), len(f.ec2.subnets), len(f.ec2.igws), len(f.ec2.rts), len(f.ec2.eips), len(f.ec2.nats))
	}
}

func checkNetworkCreated(t *testing.T, f *fakeAWS, seed provider.ExternalClient[*v1alpha1.Network], n *v1alpha1.Network) {
	t.Helper()
	obs := ensureReady(t, seed, n)
	if obs.ExternalID == "" || obs.ExternalID == "vpc-theirs" {
		t.Fatalf("external ID %q", obs.ExternalID)
	}
	// A NAT gateway, its address and a private route table per zone, and
	// one public route table.
	if len(f.ec2.vpcs) != 2 || len(f.ec2.subnets) != 6 || len(f.ec2.nats) != 3 || len(f.ec2.rts) != 4 || len(f.ec2.eips) != 3 {
		t.Fatalf("made %d VPCs, %d subnets, %d NAT gateways, %d route tables, %d addresses",
			len(f.ec2.vpcs), len(f.ec2.subnets), len(f.ec2.nats), len(f.ec2.rts), len(f.ec2.eips))
	}
	if len(n.Status.SubnetIDs) != 6 {
		t.Errorf("status lists %d subnets", len(n.Status.SubnetIDs))
	}
	if !f.ec2.dns[obs.ExternalID] {
		t.Error("DNS hostnames not enabled")
	}
	zones := map[string]bool{}
	for _, s := range f.ec2.subnets {
		zones[aws.ToString(s.AvailabilityZone)] = true
	}
	if !zones[zoneA] || !zones[zoneB] || !zones[zoneC] || zones["us-east-1d"] {
		t.Errorf("zones %v, want the first three", zones)
	}
	checkZonalRoutes(t, f)

	calls := f.ec2.calls
	if obs := ensureReady(t, seed, n); f.ec2.calls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.ec2.calls-calls)
	}
}

// checkNetworkAdopted: the cluster's own operator starts with no status
// and a provider of its own, and adopts the seed's VPC by its tags.
func checkNetworkAdopted(t *testing.T, f *fakeAWS, n *v1alpha1.Network) {
	t.Helper()
	obs, err := f.provider().Networks().Observe(context.Background(), network())
	if err != nil {
		t.Fatal(err)
	}
	if !obs.Exists || !obs.UpToDate || !obs.Ready || obs.ExternalID != n.Status.ExternalID {
		t.Fatalf("adoption: %+v", obs)
	}
}

// checkZonalRoutes: each private subnet routes through the NAT gateway in
// its own zone, and only its subnet uses that route table.
func checkZonalRoutes(t *testing.T, f *fakeAWS) {
	t.Helper()
	zoneOfSubnet := map[string]string{}
	for id, s := range f.ec2.subnets {
		zoneOfSubnet[id] = aws.ToString(s.AvailabilityZone)
	}
	natZone := map[string]string{}
	for id, g := range f.ec2.nats {
		if g.State == ec2types.NatGatewayStateAvailable {
			natZone[id] = zoneOfSubnet[aws.ToString(g.SubnetId)]
		}
	}
	private := 0
	for id, rt := range f.ec2.rts {
		if ec2TagMap(rt.Tags)[tagTier] != tierPrivate {
			continue
		}
		private++
		zone := natZone[aws.ToString(defaultRoute(*rt).NatGatewayId)]
		if zone == "" || ec2TagMap(rt.Tags)[tagZone] != zone {
			t.Errorf("route table %s (zone %q) routes through %s", id, ec2TagMap(rt.Tags)[tagZone], aws.ToString(defaultRoute(*rt).NatGatewayId))
		}
		if len(rt.Associations) != 1 || zoneOfSubnet[aws.ToString(rt.Associations[0].SubnetId)] != zone {
			t.Errorf("route table %s in %s has associations %+v", id, zone, rt.Associations)
		}
	}
	if private != 3 {
		t.Errorf("%d private route tables, want one per zone", private)
	}
}

// checkNATReplaced: one zone's NAT gateway fails and AWS drops it. A new
// one is made in that zone and the zone's private route moved to it; the
// other zones are left alone.
func checkNATReplaced(t *testing.T, f *fakeAWS, seed provider.ExternalClient[*v1alpha1.Network], n *v1alpha1.Network) {
	t.Helper()
	var failed string
	for _, id := range sortedKeys(mapKeys(f.ec2.nats)) {
		f.ec2.nats[id].State = ec2types.NatGatewayStateFailed
		failed = id
		break
	}
	if obs, _ := seed.Observe(context.Background(), n); obs.UpToDate {
		t.Fatal("a failed NAT gateway went unnoticed")
	}
	ensureReady(t, seed, n)
	if len(f.ec2.nats) != 4 || len(f.ec2.eips) != 3 {
		t.Errorf("%d NAT gateways (one failed), %d addresses", len(f.ec2.nats), len(f.ec2.eips))
	}
	for _, rt := range f.ec2.rts {
		if aws.ToString(defaultRoute(*rt).NatGatewayId) == failed {
			t.Error("private route still points at the failed gateway")
		}
	}
	delete(f.ec2.nats, failed)
	checkZonalRoutes(t, f)
}

// TestNetworkMigratesToZonalNAT: a Network made when it had one NAT
// gateway, in the first zone, with one private route table for all of its
// private subnets. ensure keeps that gateway, its address and the table
// for the first zone, and gives the other zones their own.
func TestNetworkMigratesToZonalNAT(t *testing.T) {
	f := newFakeAWS()
	n := network()
	c := f.provider().Networks()
	ensureReady(t, c, n)

	// Undo the per-zone parts but the first zone's.
	var keepNAT, keepRT string
	zoneOfSubnet := map[string]string{}
	for id, s := range f.ec2.subnets {
		zoneOfSubnet[id] = aws.ToString(s.AvailabilityZone)
	}
	for id, g := range f.ec2.nats {
		if zoneOfSubnet[aws.ToString(g.SubnetId)] == zoneA {
			keepNAT = id
		} else {
			delete(f.ec2.nats, id)
		}
	}
	for id, a := range f.ec2.eips {
		tm := ec2TagMap(a.Tags)
		if tm[tagZone] != zoneA {
			delete(f.ec2.eips, id)
			continue
		}
		delete(tm, tagZone)
		a.Tags = ec2Tags(tm)
	}
	var moved []ec2types.RouteTableAssociation
	for id, rt := range f.ec2.rts {
		tm := ec2TagMap(rt.Tags)
		if tm[tagTier] != tierPrivate {
			continue
		}
		if tm[tagZone] == zoneA {
			keepRT = id
			delete(tm, tagZone)
			rt.Tags = ec2Tags(tm)
			continue
		}
		moved = append(moved, rt.Associations...)
		delete(f.ec2.rts, id)
	}
	f.ec2.rts[keepRT].Associations = append(f.ec2.rts[keepRT].Associations, moved...)

	if obs, err := c.Observe(context.Background(), network()); err != nil || obs.UpToDate {
		t.Fatalf("a Network with one NAT gateway is up to date: %+v, %v", obs, err)
	}
	ensureReady(t, c, n)
	if f.ec2.nats[keepNAT] == nil || f.ec2.rts[keepRT] == nil {
		t.Error("the first zone's NAT gateway or route table was replaced")
	}
	if len(f.ec2.nats) != 3 || len(f.ec2.eips) != 3 || len(f.ec2.rts) != 4 {
		t.Errorf("%d NAT gateways, %d addresses, %d route tables", len(f.ec2.nats), len(f.ec2.eips), len(f.ec2.rts))
	}
	checkZonalRoutes(t, f)
	calls := f.ec2.calls
	if obs := ensureReady(t, c, n); f.ec2.calls != calls || !obs.UpToDate {
		t.Errorf("a second Ensure changed things (%d calls)", f.ec2.calls-calls)
	}
	deleteAll(t, c, n)
	if len(f.ec2.vpcs)+len(f.ec2.eips)+len(f.ec2.nats)+len(f.ec2.rts) != 0 {
		t.Errorf("left behind: %d VPCs, %d addresses, %d NAT gateways, %d route tables",
			len(f.ec2.vpcs), len(f.ec2.eips), len(f.ec2.nats), len(f.ec2.rts))
	}
}

const (
	testNamespace = "crucible-system"
	testCluster   = "prod"
	karpenter     = "karpenter"
)

func identity() *v1alpha1.Identity {
	return &v1alpha1.Identity{
		Name: karpenter, Namespace: testNamespace,
		Spec: v1alpha1.IdentitySpec{
			ClusterRef:     v1alpha1.LocalReference{Name: testCluster},
			ServiceAccount: v1alpha1.ServiceAccountReference{Namespace: "kube-system", Name: karpenter},
			AWS: &v1alpha1.AWSIdentity{
				PolicyARNs:      []string{"arn:aws:iam::111111111111:policy/extra"},
				BuiltinPolicies: []v1alpha1.AWSBuiltinPolicy{v1alpha1.AWSPolicyKarpenter},
			},
		},
	}
}

func TestIdentityLifecycle(t *testing.T) {
	ctx := context.Background()
	f := newFakeAWS()
	f.eks.clusters["prod"] = &ekstypes.Cluster{Name: aws.String("prod")}

	id := identity()
	c := f.provider().Identities()
	ensureReady(t, c, id)

	const roleARN = "arn:aws:iam::111111111111:role/crucible-prod-id-karpenter"
	if id.Status.Principal != roleARN {
		t.Errorf("principal %q", id.Status.Principal)
	}
	role := f.iam.roles["crucible-prod-id-karpenter"]
	if role == nil {
		t.Fatal("no role")
	}
	if !strings.Contains(*role.role.AssumeRolePolicyDocument, "pods.eks.amazonaws.com") {
		t.Error("role is not assumable by EKS Pod Identity")
	}
	if _, ok := role.inline["crucible-Karpenter"]; !ok {
		t.Error("no Karpenter policy")
	}
	if len(f.eks.assocs) != 1 {
		t.Fatalf("%d associations", len(f.eks.assocs))
	}
	for _, a := range f.eks.assocs {
		if *a.RoleArn != roleARN || *a.Namespace != "kube-system" || *a.ServiceAccount != karpenter {
			t.Errorf("association %+v", a)
		}
	}

	// Adopted by a fresh operator.
	obs, err := f.provider().Identities().Observe(ctx, identity())
	if err != nil || !obs.Ready {
		t.Fatalf("adoption: %+v, %v", obs, err)
	}

	// Someone attaches a policy by hand; crucible takes it off again.
	role.attached = append(role.attached, "arn:aws:iam::aws:policy/AdministratorAccess")
	if obs, _ := c.Observe(ctx, id); obs.UpToDate {
		t.Fatal("a hand-attached policy went unnoticed")
	}
	ensureReady(t, c, id)
	if len(role.attached) != 1 {
		t.Errorf("attached: %v", role.attached)
	}

	// Dropping the built-in policy from the spec removes it.
	id.Spec.AWS.BuiltinPolicies = nil
	ensureReady(t, c, id)
	if _, ok := role.inline["crucible-Karpenter"]; ok {
		t.Error("Karpenter policy left after it was removed from the spec")
	}

	deleteAll(t, c, id)
	if len(f.iam.roles) != 0 || len(f.eks.assocs) != 0 {
		t.Errorf("left %d roles, %d associations", len(f.iam.roles), len(f.eks.assocs))
	}
}

func TestIdentityRefusesWhatItDidNotMake(t *testing.T) {
	ctx := context.Background()

	t.Run("role", func(t *testing.T) {
		f := newFakeAWS()
		f.eks.clusters["prod"] = &ekstypes.Cluster{}
		f.iam.roles["crucible-prod-id-karpenter"] = &fakeRole{role: iamtypes.Role{
			RoleName: aws.String("crucible-prod-id-karpenter"), Arn: aws.String("arn:aws:iam::111111111111:role/x"),
			AssumeRolePolicyDocument: aws.String("{}"),
		}, inline: map[string]string{}}
		_, err := f.provider().Identities().Observe(ctx, identity())
		if err == nil || !strings.Contains(err.Error(), "will not adopt") {
			t.Errorf("observe: %v", err)
		}
	})

	t.Run("association", func(t *testing.T) {
		f := newFakeAWS()
		f.eks.clusters["prod"] = &ekstypes.Cluster{}
		f.eks.assocs["a-0"] = &ekstypes.PodIdentityAssociation{
			AssociationId: aws.String("a-0"), ClusterName: aws.String("prod"),
			Namespace: aws.String("kube-system"), ServiceAccount: aws.String(karpenter),
			RoleArn: aws.String("arn:aws:iam::111111111111:role/theirs"),
		}
		_, err := provider.Ensure(ctx, f.provider().Identities(), identity())
		if err == nil || !strings.Contains(err.Error(), "will not adopt") {
			t.Errorf("ensure: %v", err)
		}
		if *f.eks.assocs["a-0"].RoleArn != "arn:aws:iam::111111111111:role/theirs" {
			t.Error("someone else's association was changed")
		}
	})
}
