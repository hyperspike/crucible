// Package gcp is crucible's provider for Google Cloud: a custom-mode VPC
// network with Cloud NAT, a regional GKE Standard cluster with private
// nodes, GKE node pools for system nodes, and project roles granted to
// Kubernetes ServiceAccounts through Workload Identity Federation for GKE.
//
// Three choices shape it:
//
//   - crucible owns the Kubernetes version. Clusters are enrolled in no
//     release channel, node auto-upgrade is off, and node pools follow the
//     control plane when spec.version changes.
//   - No Google service account per workload, unless it needs one. An
//     Identity grants roles directly to the ServiceAccount's federated
//     principal, so like EKS Pod Identity nothing is annotated in the
//     cluster. One for a Google API that doesn't take federated principals
//     can have a Google service account its ServiceAccount impersonates.
//   - Nodes run as a least-privilege service account crucible makes for
//     each Cluster, never the Compute Engine default service account.
//
// GKE clusters and node pools carry crucible's labels, rewritten into the
// form GCP accepts (see labels). Networks, subnets, routers and service
// accounts have no labels, so crucible writes its tags into their
// description instead. Every resource has a fixed name; Observe looks it
// up by that name and refuses it unless its labels or description say
// crucible made it for this object, so nothing is adopted by name alone.
package gcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"google.golang.org/api/googleapi"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

func init() {
	provider.Register(v1alpha1.ProviderGCP, New)
}

// cloudPlatformScope is the OAuth scope every API call is made with.
// What the caller may actually do is up to IAM.
const cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

// Labels crucible puts on GKE clusters and node pools. GCP label keys
// can't hold "." or "/", so v1alpha1's tag keys are rewritten.
const (
	labelManagedBy = "crucible-managed-by"
	labelCluster   = "crucible-cluster"
	labelResource  = "crucible-resource"
	// labelRole says which of a Cluster's node pools this is: only the
	// bootstrap pool has one.
	labelRole = "crucible-role"
	// managedBy is the managed-by label's and tag's value.
	managedBy = "crucible"
)

// Provider is a Google Cloud project, authenticated.
type Provider struct {
	project string
	// projectNumber is part of every Workload Identity principal.
	projectNumber string
	region        string

	compute   computeAPI
	container containerAPI
	iam       iamAPI
	projects  projectsAPI
	// tokens makes the access token Kubeconfig hands the seed.
	tokens oauth2.TokenSource
}

var _ provider.Provider = (*Provider)(nil)

// New builds the GCP provider for a ProviderConfig. It uses Application
// Default Credentials, which cover both sources GCP supports: Environment
// (gcloud's credentials, GOOGLE_APPLICATION_CREDENTIALS, or the service
// account a Cloud Run job runs as) and WorkloadIdentity (the GKE metadata
// server). It refuses Secret: a service account key is exactly the kind
// of long-lived credential crucible avoids.
//
// New reads the project, which checks that the credentials can see it
// and learns its number.
func New(ctx context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (provider.Provider, error) {
	if pc.Spec.GCP == nil {
		return nil, fmt.Errorf("providerConfig %s: spec.gcp is required for GCP", pc.Name)
	}
	if creds.Source == v1alpha1.CredentialsSecret {
		return nil, fmt.Errorf("providerConfig %s: GCP does not take a key from a Secret; use WorkloadIdentity or Environment", pc.Name)
	}
	ts, err := google.DefaultTokenSource(ctx, cloudPlatformScope)
	if err != nil {
		return nil, fmt.Errorf("gcp credentials: %w", err)
	}
	p, err := newSDKProvider(ctx, ts)
	if err != nil {
		return nil, err
	}
	p.project = pc.Spec.GCP.Project
	p.region = pc.Spec.Region
	proj, err := p.projects.GetProject(ctx, "projects/"+p.project)
	if err != nil {
		return nil, fmt.Errorf("providerConfig %s: project %s: %w", pc.Name, p.project, err)
	}
	p.projectNumber = strings.TrimPrefix(proj.Name, "projects/")
	return p, nil
}

// Networks implements provider.Provider.
func (p *Provider) Networks() provider.ExternalClient[*v1alpha1.Network] { return &networks{p} }

// Clusters implements provider.Provider.
func (p *Provider) Clusters() provider.ExternalClient[*v1alpha1.Cluster] { return &clusters{p} }

// NodePools implements provider.Provider.
func (p *Provider) NodePools() provider.ExternalClient[*v1alpha1.NodePool] { return &nodePools{p} }

// Identities implements provider.Provider.
func (p *Provider) Identities() provider.ExternalClient[*v1alpha1.Identity] { return &identities{p} }

func (p *Provider) regionOf(obj v1alpha1.Managed) string {
	if r := obj.Managed().Region; r != "" {
		return r
	}
	return p.region
}

// workloadPool is the project's Workload Identity pool. Every GKE cluster
// in the project shares it.
func (p *Provider) workloadPool() string { return p.project + ".svc.id.goog" }

// Resource names, in the forms the APIs take.

func (p *Provider) locationPath(region string) string {
	return "projects/" + p.project + "/locations/" + region
}

func (p *Provider) clusterPath(region, cluster string) string {
	return p.locationPath(region) + "/clusters/" + cluster
}

func (p *Provider) nodePoolPath(region, cluster, pool string) string {
	return p.clusterPath(region, cluster) + "/nodePools/" + pool
}

func (p *Provider) networkPath(network string) string {
	return "projects/" + p.project + "/global/networks/" + network
}

func (p *Provider) subnetPath(region, subnet string) string {
	return "projects/" + p.project + "/regions/" + region + "/subnetworks/" + subnet
}

// --- ownership ---

// labels are the crucible labels for a GKE resource owned by obj.
func labels(obj v1alpha1.Managed, cluster string, extra ...string) map[string]string {
	l := map[string]string{
		labelManagedBy: managedBy,
		labelResource:  resourceLabel(obj),
	}
	if cluster != "" {
		l[labelCluster] = labelValue(cluster)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		l[extra[i]] = extra[i+1]
	}
	return l
}

// resourceLabel is the resource label's value: the object's kind and
// name, such as "nodepool-system".
func resourceLabel(obj v1alpha1.Managed) string {
	return labelValue(strings.ToLower(kindOf(obj)) + "-" + obj.GetName())
}

// labelValue fits s into a GCP label value: at most 63 lowercase letters,
// digits, "_" and "-". Kubernetes names may also hold ".", which becomes
// "_"; names can't contain "_", so the mapping stays one-to-one.
func labelValue(s string) string {
	return limitName(strings.ReplaceAll(strings.ToLower(s), ".", "_"), 63)
}

// ownsLabels reports whether a GKE resource's labels say crucible made it
// for obj.
func ownsLabels(l map[string]string, obj v1alpha1.Managed) bool {
	return l[labelManagedBy] == managedBy && l[labelResource] == resourceLabel(obj)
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

// description carries crucible's tags on a resource that has no labels:
// a VPC network, subnet, router or service account. Descriptions can't be
// changed after creation on most of these, which suits a mark of
// ownership.
func description(obj v1alpha1.Managed, cluster string) string {
	parts := []string{
		"Managed by crucible.",
		v1alpha1.TagManagedBy + "=" + managedBy,
		v1alpha1.TagResource + "=" + resourceTag(obj),
	}
	if cluster != "" {
		parts = append(parts, v1alpha1.TagCluster+"="+cluster)
	}
	return strings.Join(parts, " ")
}

// descriptionTags reads the tags description wrote.
func descriptionTags(desc string) map[string]string {
	t := map[string]string{}
	for f := range strings.FieldsSeq(desc) {
		if k, v, ok := strings.Cut(f, "="); ok {
			t[k] = v
		}
	}
	return t
}

// ownsDescription reports whether a resource's description says crucible
// made it for obj.
func ownsDescription(desc string, obj v1alpha1.Managed) bool {
	t := descriptionTags(desc)
	return t[v1alpha1.TagManagedBy] == managedBy && t[v1alpha1.TagResource] == resourceTag(obj)
}

// errNotOurs is returned when a resource with the name crucible would use
// exists but wasn't made by crucible for this object. crucible won't adopt
// it, and can't create its own beside it.
func errNotOurs(what, name string, obj v1alpha1.Managed) error {
	return fmt.Errorf("%s %s exists but is not marked %s=crucible, %s=%s; crucible will not adopt it",
		what, name, v1alpha1.TagManagedBy, v1alpha1.TagResource, resourceTag(obj))
}

// --- names ---

// gkeName matches what GKE accepts for cluster and node pool names.
var gkeName = regexp.MustCompile(`^[a-z]([-a-z0-9]{0,38}[a-z0-9])?$`)

// checkGKEName refuses a name GKE won't take. Clusters and node pools are
// named after their objects, so a name that doesn't fit is the user's to
// change rather than crucible's to rewrite.
func checkGKEName(kind, name string) error {
	if !gkeName.MatchString(name) {
		return fmt.Errorf("%s name %q can't be used on GKE: it must be at most 40 lowercase letters, digits and hyphens, starting with a letter", kind, name)
	}
	return nil
}

// gceName matches a Compute Engine resource name (RFC 1035).
var gceName = regexp.MustCompile(`^[a-z]([-a-z0-9]*[a-z0-9])?$`)

// fitName makes name a valid Compute Engine or IAM name of at most max
// characters. A name that is already valid is kept. Otherwise invalid
// characters become "-", the result is cut short, and a hash of the
// original is added, so it stays unique and stable.
func fitName(name string, max int) string {
	if len(name) <= max && gceName.MatchString(name) {
		return name
	}
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			return r
		case r >= 'A' && r <= 'Z':
			return r + ('a' - 'A')
		}
		return '-'
	}, name)
	if clean == "" || clean[0] < 'a' || clean[0] > 'z' {
		clean = "x" + clean
	}
	if keep := max - 9; len(clean) > keep {
		clean = clean[:keep]
	}
	return strings.TrimRight(clean, "-") + "-" + shortHash(name)
}

// limitName fits name into max characters, keeping its start and adding a
// hash of the whole if it's too long.
func limitName(name string, max int) string {
	if len(name) <= max {
		return name
	}
	return name[:max-9] + "-" + shortHash(name)
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

// networkName is the VPC network's name, and its subnet's.
func networkName(network string) string { return fitName(network, 63) }

// routerName is the Cloud Router that holds the network's Cloud NAT.
func routerName(network string) string { return fitName(network+"-nat", 63) }

// nodeServiceAccountID is the account ID of the service account a
// Cluster's nodes run as. Account IDs are 6 to 30 characters.
func nodeServiceAccountID(cluster string) string {
	return fitName("crucible-"+cluster+"-nodes", 30)
}

func (p *Provider) serviceAccountEmail(accountID string) string {
	return accountID + "@" + p.project + ".iam.gserviceaccount.com"
}

// --- errors ---

// errorCode is the HTTP status of a Google API error, or 0.
func errorCode(err error) int {
	if e, ok := errors.AsType[*googleapi.Error](err); ok {
		return e.Code
	}
	return 0
}

func isNotFound(err error) bool { return errorCode(err) == 404 }

func isConflict(err error) bool { return errorCode(err) == 409 }

// propagationDelay is how long to wait before retrying a call that failed
// because IAM hasn't caught up yet. Tests shorten it.
var propagationDelay = 5 * time.Second

// retryPropagation retries fn while Google says a service account it was
// just given doesn't exist. IAM is eventually consistent: a service
// account made a moment ago is often unknown to other APIs for a few
// seconds.
func retryPropagation(ctx context.Context, fn func() error) error {
	const attempts = 12
	for i := 0; ; i++ {
		err := fn()
		if err == nil || i == attempts-1 || !isPropagation(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(propagationDelay):
		}
	}
}

func isPropagation(err error) bool {
	if c := errorCode(err); c != 400 && c != 404 {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "service account") && strings.Contains(msg, "does not exist")
}

// sameSet reports whether a and b hold the same strings, in any order.
func sameSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}
