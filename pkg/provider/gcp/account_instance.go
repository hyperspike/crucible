package gcp

import (
	"context"
	"fmt"
	"slices"
	"strings"

	crm "google.golang.org/api/cloudresourcemanager/v3"
	"google.golang.org/api/compute/v1"
	"google.golang.org/api/iam/v1"

	"hyperspike.io/crucible/api/v1alpha1"
)

// The seed instance's network: a small custom-mode VPC of its own, apart
// from any cluster's, with no firewall rules, so nothing can reach the
// instance. It reaches Google's APIs and the clusters' public endpoints
// through an ephemeral external address.
const seedSubnetCIDR = "192.168.255.0/28"

// secretVersionAdder lets the hub add a payload, and not read one.
const secretVersionAdder = "roles/secretmanager.secretVersionAdder"

// The custom roles on the seed instance. Predefined roles that can start
// an instance can also delete it, or change what it runs.
var (
	// launcherPermissions are the hub's: read the instance, and start it.
	launcherPermissions = []string{"compute.instances.get", "compute.instances.start"}
	// reporterPermissions are the seed's, on its own instance: record the
	// launch it took up and how it went.
	reporterPermissions = []string{"compute.instances.get", "compute.instances.setLabels"}
)

// rolesAPI is IAM's custom roles, in a project.
type rolesAPI interface {
	GetRole(ctx context.Context, name string) (*iam.Role, error)
	CreateRole(ctx context.Context, project, id string, r *iam.Role) error
	// PatchRole updates a role's title, description and permissions.
	PatchRole(ctx context.Context, name string, r *iam.Role) error
	UndeleteRole(ctx context.Context, name, etag string) error
}

// seedInstance makes, or brings in line, the seed instance and what it
// needs: its network, its payload secret, and the custom roles the hub
// and the seed hold on it. It returns the instance's full name.
func (a *accountInit) seedInstance(ctx context.Context, opts AccountOptions, owner, seedMember, seedEmail, keySecret string) (string, error) {
	subnet, err := a.seedNetwork(ctx, opts.Job, opts.Region, owner)
	if err != nil {
		return "", err
	}
	payload, err := a.ensureSecret(ctx, opts.Job+"-payload", owner)
	if err != nil {
		return "", err
	}
	if err := a.exclusive(ctx, "secret "+payload, a.secrets.GetSecretPolicy, a.secrets.SetSecretPolicy, payload,
		map[string][]string{secretAccessor: {seedMember}, secretVersionAdder: {opts.HubPrincipal}}); err != nil {
		return "", err
	}
	prefix := strings.ReplaceAll(opts.Job, "-", "_")
	launcher, err := a.customRole(ctx, prefix+"_launcher", "crucible seed launcher", owner, launcherPermissions)
	if err != nil {
		return "", err
	}
	reporter, err := a.customRole(ctx, prefix+"_reporter", "crucible seed reporter", owner, reporterPermissions)
	if err != nil {
		return "", err
	}

	ref := instanceRef{project: a.p.project, zone: opts.InstanceZone, name: opts.Job}
	want := a.instanceSpec(opts, ref, owner, seedEmail, subnet, payload, keySecret)
	if err := a.ensureInstance(ctx, ref, owner, want); err != nil {
		return "", err
	}
	get := func(ctx context.Context, _ string) (*crm.Policy, error) {
		return a.instances.GetInstancePolicy(ctx, ref.project, ref.zone, ref.name)
	}
	set := func(ctx context.Context, _ string, p *crm.Policy) error {
		return a.instances.SetInstancePolicy(ctx, ref.project, ref.zone, ref.name, p)
	}
	if err := a.exclusive(ctx, "instance "+ref.name, get, set, ref.String(),
		map[string][]string{launcher: {opts.HubPrincipal}, reporter: {seedMember}}); err != nil {
		return "", err
	}
	return ref.String(), nil
}

// seedNetwork makes the seed instance's network and subnet, named after
// the job, and returns the subnet's path.
func (a *accountInit) seedNetwork(ctx context.Context, name, region, owner string) (string, error) {
	project, desc := a.p.project, accountDescription(owner)
	owns := func(d string) bool {
		t := descriptionTags(d)
		return t[v1alpha1.TagManagedBy] == managedBy && t[v1alpha1.TagResource] == owner
	}
	n, err := a.p.compute.GetNetwork(ctx, project, name)
	switch {
	case isNotFound(err):
		err = a.p.compute.InsertNetwork(ctx, project, &compute.Network{
			Name: name, Description: desc, AutoCreateSubnetworks: false,
			ForceSendFields: []string{"AutoCreateSubnetworks"},
		})
		if err != nil && !isConflict(err) {
			return "", fmt.Errorf("create network %s: %w", name, err)
		}
	case err != nil:
		return "", fmt.Errorf("network %s: %w", name, err)
	case !owns(n.Description):
		return "", notOurs("network", name, owner)
	}
	path := a.p.subnetPath(region, name)
	sn, err := a.p.compute.GetSubnetwork(ctx, project, region, name)
	switch {
	case isNotFound(err):
		err = a.p.compute.InsertSubnetwork(ctx, project, region, &compute.Subnetwork{
			Name: name, Description: desc, Network: a.p.networkPath(name),
			IpCidrRange: seedSubnetCIDR, PrivateIpGoogleAccess: true,
		})
		if err != nil && !isConflict(err) {
			return "", fmt.Errorf("create subnet %s: %w", name, err)
		}
	case err != nil:
		return "", fmt.Errorf("subnet %s: %w", name, err)
	case !owns(sn.Description):
		return "", notOurs("subnet", name, owner)
	}
	return path, nil
}

// customRole makes, or brings in line, a custom role in the project with
// exactly perms, and returns its name.
func (a *accountInit) customRole(ctx context.Context, id, title, owner string, perms []string) (string, error) {
	name := "projects/" + a.p.project + "/roles/" + id
	desc := accountDescription(owner)
	want := &iam.Role{Title: title, Description: desc, IncludedPermissions: perms, Stage: "GA"}
	r, err := a.roles.GetRole(ctx, name)
	switch {
	case isNotFound(err):
		if err := a.roles.CreateRole(ctx, a.p.project, id, want); err != nil && !isConflict(err) {
			return "", fmt.Errorf("create role %s: %w", id, err)
		}
		return name, nil
	case err != nil:
		return "", fmt.Errorf("role %s: %w", id, err)
	case r.Description != desc:
		return "", notOurs("role", name, owner)
	}
	if r.Deleted {
		// A deleted custom role keeps its ID for weeks; bring it back.
		if err := a.roles.UndeleteRole(ctx, name, r.Etag); err != nil {
			return "", fmt.Errorf("undelete role %s: %w", id, err)
		}
	}
	if !sameSet(r.IncludedPermissions, perms) || r.Title != title {
		want.Etag = r.Etag
		if err := a.roles.PatchRole(ctx, name, want); err != nil {
			return "", fmt.Errorf("update role %s: %w", id, err)
		}
	}
	return name, nil
}

// instanceSpec is the seed instance account init wants.
func (a *accountInit) instanceSpec(opts AccountOptions, ref instanceRef, owner, seedEmail, subnet, payload, keySecret string) *compute.Instance {
	mt := opts.MachineType
	if mt == "" {
		mt = DefaultSeedMachineType
	}
	item := func(k, v string) *compute.MetadataItems { return &compute.MetadataItems{Key: k, Value: &v} }
	return &compute.Instance{
		Name:        ref.name,
		Description: accountDescription(owner),
		Labels:      accountLabels(owner),
		MachineType: "zones/" + ref.zone + "/machineTypes/" + mt,
		Disks: []*compute.AttachedDisk{{
			Boot: true, AutoDelete: true,
			InitializeParams: &compute.AttachedDiskInitializeParams{SourceImage: opts.InstanceImage, DiskSizeGb: 20},
		}},
		NetworkInterfaces: []*compute.NetworkInterface{{
			Subnetwork:    subnet,
			AccessConfigs: []*compute.AccessConfig{{Name: "External NAT", Type: "ONE_TO_ONE_NAT"}},
		}},
		ServiceAccounts: []*compute.ServiceAccount{{Email: seedEmail, Scopes: []string{cloudPlatformScope}}},
		Metadata: &compute.Metadata{Items: []*compute.MetadataItems{
			item(metadataPayloadSecret, payload),
			item(metadataKeySecret, keySecret),
			// What the instance was made from: a new image means a new
			// instance.
			item(metadataSeedImage, opts.InstanceImage),
		}},
	}
}

// metadataSeedImage records the image the seed instance was made from.
const metadataSeedImage = "crucible-seed-image"

// ensureInstance makes the seed instance, or replaces one account init
// made that differs from want, once it is stopped. A new instance boots,
// finds no payload for it, and powers off.
func (a *accountInit) ensureInstance(ctx context.Context, ref instanceRef, owner string, want *compute.Instance) error {
	have, err := a.instances.GetInstance(ctx, ref.project, ref.zone, ref.name)
	switch {
	case isNotFound(err):
		err = retryPropagation(ctx, func() error { return a.instances.InsertInstance(ctx, ref.project, ref.zone, want) })
		if err != nil && !isConflict(err) {
			return fmt.Errorf("create seed instance %s: %w", ref.name, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("seed instance %s: %w", ref.name, err)
	case !ownsAccountLabels(have.Labels, owner):
		return notOurs("instance", ref.String(), owner)
	case instanceMatches(have, want):
		return nil
	case !instanceStopped(have.Status):
		return fmt.Errorf("seed instance %s must be replaced, but it is %s; run this again once it stops", ref, have.Status)
	}
	if err := a.instances.DeleteInstance(ctx, ref.project, ref.zone, ref.name); err != nil && !isNotFound(err) {
		return fmt.Errorf("delete seed instance %s to replace it: %w", ref.name, err)
	}
	if err := a.instances.InsertInstance(ctx, ref.project, ref.zone, want); err != nil {
		return fmt.Errorf("create seed instance %s: %w", ref.name, err)
	}
	return nil
}

// instanceMatches reports whether have was made as want. Compute Engine
// reads machine types, subnets and secrets back as full URLs or paths.
func instanceMatches(have, want *compute.Instance) bool {
	if lastSegment(have.MachineType) != lastSegment(want.MachineType) ||
		len(have.ServiceAccounts) != 1 || have.ServiceAccounts[0].Email != want.ServiceAccounts[0].Email ||
		!slices.Equal(have.ServiceAccounts[0].Scopes, want.ServiceAccounts[0].Scopes) ||
		len(have.NetworkInterfaces) != 1 ||
		!strings.HasSuffix(have.NetworkInterfaces[0].Subnetwork, want.NetworkInterfaces[0].Subnetwork) {
		return false
	}
	for _, k := range []string{metadataPayloadSecret, metadataKeySecret, metadataSeedImage} {
		if metadataValue(have, k) != metadataValue(want, k) {
			return false
		}
	}
	return true
}

// --- IAM custom roles ---

type sdkRoles struct{ s *iam.ProjectsRolesService }

func (c *sdkRoles) GetRole(ctx context.Context, name string) (*iam.Role, error) {
	return c.s.Get(name).Context(ctx).Do()
}

func (c *sdkRoles) CreateRole(ctx context.Context, project, id string, r *iam.Role) error {
	_, err := c.s.Create("projects/"+project, &iam.CreateRoleRequest{RoleId: id, Role: r}).Context(ctx).Do()
	return err
}

func (c *sdkRoles) PatchRole(ctx context.Context, name string, r *iam.Role) error {
	_, err := c.s.Patch(name, r).UpdateMask("title,description,includedPermissions,stage").Context(ctx).Do()
	return err
}

func (c *sdkRoles) UndeleteRole(ctx context.Context, name, etag string) error {
	_, err := c.s.Undelete(name, &iam.UndeleteRoleRequest{Etag: etag}).Context(ctx).Do()
	return err
}
