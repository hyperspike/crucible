// Package aws is crucible's provider for Amazon Web Services: a VPC, an
// EKS control plane, EKS managed node groups for system nodes, and IAM
// roles bound to ServiceAccounts with EKS Pod Identity.
//
// Two choices shape it:
//
//   - No EKS add-ons. Clusters are created with
//     bootstrapSelfManagedAddons=false and crucible never calls
//     CreateAddon. The CNI, CoreDNS, kube-proxy (if any) and the EKS Pod
//     Identity agent are installed as manifests, so git owns them.
//   - Karpenter owns workload nodes. A Cluster with spec.aws.karpenter gets
//     the node role, access entry, interruption queue and discovery tags
//     Karpenter needs; an Identity with the Karpenter built-in policy gives
//     Karpenter's controller its permissions.
//
// Every resource crucible makes carries the crucible tags. Resources with
// fixed names (EKS clusters, node groups, IAM roles) are looked up by name
// and then refused unless their tags say crucible made them for this
// object, so nothing is adopted by name alone.
package aws

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/eks"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

func init() {
	provider.Register(v1alpha1.ProviderAWS, New)
}

// Tags crucible adds on AWS, beyond the provider-neutral ones in
// v1alpha1.
const (
	// tagTier is "public" or "private" on a Network's subnets and route
	// tables.
	tagTier = "crucible.hyperspike.io/tier"
	// tagZone is the availability zone of a Network's private route
	// tables, NAT gateways and their addresses, one of each per zone.
	tagZone = "crucible.hyperspike.io/zone"
	// tagRole says which of a resource's several IAM roles or EventBridge
	// rules this is, such as "control-plane" or "karpenter-node".
	tagRole = "crucible.hyperspike.io/role"
	// tagKarpenterDiscovery is the tag Karpenter's EC2NodeClass selects
	// subnets and security groups by, by convention.
	tagKarpenterDiscovery = "karpenter.sh/discovery"
	// tagName is the EC2 console's name tag.
	tagName = "Name"
	// managedBy is TagManagedBy's value on everything crucible makes.
	managedBy = "crucible"
	// tagOwned is the value of kubernetes.io/cluster/<name> on resources
	// that belong to that cluster alone.
	tagOwned = "owned"
)

// Provider is an AWS account, authenticated.
type Provider struct {
	cfg       aws.Config
	region    string
	account   string
	partition string
	// caller is the ARN of the credentials' identity.
	caller string

	iam iamAPI

	mu      sync.Mutex
	clients map[string]*regional
	// newRegional builds a region's clients. Tests replace it.
	newRegional func(region string) *regional
}

// regional holds the clients for one region.
type regional struct {
	ec2    ec2API
	eks    eksAPI
	sqs    sqsAPI
	events eventsAPI
	// presign makes the STS URL an EKS token is built from.
	presign stsPresignAPI
}

var _ provider.Provider = (*Provider)(nil)

// New builds the AWS provider for a ProviderConfig. It uses the SDK's
// default credential chain, which covers both sources AWS supports:
// Environment (variables, a CLI profile, a Lambda execution role) and
// WorkloadIdentity (EKS Pod Identity, whose agent the chain finds through
// AWS_CONTAINER_CREDENTIALS_FULL_URI). It refuses credentials that
// belong to another account than spec.aws.accountID.
func New(ctx context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (provider.Provider, error) {
	if pc.Spec.AWS == nil {
		return nil, fmt.Errorf("providerConfig %s: spec.aws is required for AWS", pc.Name)
	}
	if creds.Source == v1alpha1.CredentialsSecret {
		return nil, fmt.Errorf("providerConfig %s: AWS does not take a token from a Secret; use WorkloadIdentity or Environment", pc.Name)
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(pc.Spec.Region))
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	id, err := sts.NewFromConfig(cfg).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return nil, fmt.Errorf("aws credentials: %w", err)
	}
	if got := aws.ToString(id.Account); got != pc.Spec.AWS.AccountID {
		return nil, fmt.Errorf("providerConfig %s is for account %s, but the credentials are for account %s",
			pc.Name, pc.Spec.AWS.AccountID, got)
	}
	p := &Provider{
		cfg:       cfg,
		region:    pc.Spec.Region,
		account:   pc.Spec.AWS.AccountID,
		partition: partitionOf(aws.ToString(id.Arn)),
		caller:    aws.ToString(id.Arn),
		iam:       iam.NewFromConfig(cfg),
	}
	p.newRegional = p.sdkRegional
	return p, nil
}

func (p *Provider) sdkRegional(region string) *regional {
	cfg := p.cfg.Copy()
	cfg.Region = region
	return &regional{
		ec2:     ec2.NewFromConfig(cfg),
		eks:     eks.NewFromConfig(cfg),
		sqs:     sqs.NewFromConfig(cfg),
		events:  eventbridge.NewFromConfig(cfg),
		presign: sts.NewPresignClient(sts.NewFromConfig(cfg)),
	}
}

// in returns the clients for obj's region.
func (p *Provider) in(obj v1alpha1.Managed) (*regional, string) {
	region := p.regionOf(obj)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.clients == nil {
		p.clients = map[string]*regional{}
	}
	r, ok := p.clients[region]
	if !ok {
		r = p.newRegional(region)
		p.clients[region] = r
	}
	return r, region
}

func (p *Provider) regionOf(obj v1alpha1.Managed) string {
	if r := obj.Managed().Region; r != "" {
		return r
	}
	return p.region
}

// Networks implements provider.Provider.
func (p *Provider) Networks() provider.ExternalClient[*v1alpha1.Network] { return &networks{p} }

// Clusters implements provider.Provider.
func (p *Provider) Clusters() provider.ExternalClient[*v1alpha1.Cluster] { return &clusters{p} }

// NodePools implements provider.Provider.
func (p *Provider) NodePools() provider.ExternalClient[*v1alpha1.NodePool] { return &nodePools{p} }

// Identities implements provider.Provider.
func (p *Provider) Identities() provider.ExternalClient[*v1alpha1.Identity] { return &identities{p} }

// partitionOf reads the partition ("aws", "aws-cn", "aws-us-gov") from an
// ARN.
func partitionOf(arn string) string {
	if parts := strings.SplitN(arn, ":", 3); len(parts) == 3 && parts[0] == "arn" && parts[1] != "" {
		return parts[1]
	}
	return "aws"
}

func (p *Provider) roleARN(name string) string {
	return fmt.Sprintf("arn:%s:iam::%s:role/%s", p.partition, p.account, name)
}

func (p *Provider) policyARN(name string) string {
	return fmt.Sprintf("arn:%s:iam::aws:policy/%s", p.partition, name)
}

// servicePrincipal is an AWS service principal in the provider's partition:
// China's end in .com.cn.
func (p *Provider) servicePrincipal(service string) string {
	if p.partition == "aws-cn" {
		return service + ".amazonaws.com.cn"
	}
	return service + ".amazonaws.com"
}

// tags are the crucible tags for a resource owned by obj. cluster may be
// empty for a resource that belongs to no cluster, such as a Network.
func tags(obj v1alpha1.Managed, cluster string, extra ...string) map[string]string {
	t := map[string]string{
		v1alpha1.TagManagedBy: managedBy,
		v1alpha1.TagResource:  resourceTag(obj),
	}
	if cluster != "" {
		t[v1alpha1.TagCluster] = cluster
	}
	for i := 0; i+1 < len(extra); i += 2 {
		t[extra[i]] = extra[i+1]
	}
	return t
}

// resourceTag is TagResource's value: the object's kind and name.
func resourceTag(obj v1alpha1.Managed) string {
	return kindOf(obj) + "/" + obj.GetName()
}

func kindOf(obj v1alpha1.Managed) string {
	switch obj.(type) {
	case *v1alpha1.Network:
		return "Network"
	case *v1alpha1.Cluster:
		return "Cluster"
	case *v1alpha1.NodePool:
		return "NodePool"
	case *v1alpha1.Identity:
		return "Identity"
	}
	return fmt.Sprintf("%T", obj)
}

// owns reports whether a resource's tags say crucible made it for obj.
func owns(t map[string]string, obj v1alpha1.Managed) bool {
	return t[v1alpha1.TagManagedBy] == managedBy && t[v1alpha1.TagResource] == resourceTag(obj)
}

// errNotOurs is returned when a resource with the name crucible would
// use exists but wasn't made by crucible for this object. crucible won't
// adopt it, and can't create its own beside it.
func errNotOurs(what, name string, obj v1alpha1.Managed) error {
	return fmt.Errorf("%s %s exists but is not tagged %s=crucible, %s=%s; crucible will not adopt it",
		what, name, v1alpha1.TagManagedBy, v1alpha1.TagResource, resourceTag(obj))
}

// limitName fits name into max characters. A name that's too long keeps
// its start and gets a hash of the whole, so it stays unique and stable.
func limitName(name string, max int) string {
	if len(name) <= max {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	h := hex.EncodeToString(sum[:])[:8]
	return name[:max-9] + "-" + h
}

// IAM role names are at most 64 characters.
func roleName(parts ...string) string {
	return limitName("crucible-"+strings.Join(parts, "-"), 64)
}

// controlPlaneRoleName is the role the EKS control plane runs as.
func controlPlaneRoleName(cluster string) string { return roleName(cluster, "control-plane") }

// karpenterNodeRoleName is the role Karpenter's nodes run as.
func karpenterNodeRoleName(cluster string) string { return roleName(cluster, "karpenter-node") }

// nodeGroupRoleName is the role a NodePool's nodes run as.
func nodeGroupRoleName(cluster, pool string) string { return roleName(cluster, "pool", pool) }

// identityRoleName is the role an Identity's ServiceAccount assumes.
func identityRoleName(cluster, identity string) string { return roleName(cluster, "id", identity) }

// interruptionQueueName is Karpenter's SQS queue. SQS names are at most
// 80 characters.
func interruptionQueueName(cluster string) string {
	return limitName("crucible-"+cluster+"-karpenter", 80)
}

// apiErrorCode is the AWS error code of err, or "".
func apiErrorCode(err error) string {
	if ae, ok := errors.AsType[smithy.APIError](err); ok {
		return ae.ErrorCode()
	}
	return ""
}

func isCode(err error, codes ...string) bool {
	return err != nil && slices.Contains(codes, apiErrorCode(err))
}

// sortedKeys returns m's keys in order, so requests built from a map are
// stable.
func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
