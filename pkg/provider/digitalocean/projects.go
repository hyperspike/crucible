package digitalocean

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/digitalocean/godo"

	"hyperspike.io/crucible/api/v1alpha1"
)

// projectAPI is the part of the Projects API crucible uses. A resource is
// in exactly one project, and assigning it to another moves it, so
// assigning is idempotent.
type projectAPI interface {
	ListProjects(ctx context.Context) ([]godo.Project, error)
	GetProject(ctx context.Context, id string) (*godo.Project, error)
	ListProjectResources(ctx context.Context, id string) ([]godo.ProjectResource, error)
	AssignResources(ctx context.Context, id string, urns ...string) error
}

var _ projectAPI = sdkAPI{}

// projectOf is the project a ProviderConfig names, or "".
func projectOf(pc *v1alpha1.ProviderConfig) string {
	if do := pc.Spec.DigitalOcean; do != nil {
		return do.Project
	}
	return ""
}

// projectID matches a project's ID, which is a UUID.
var projectID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// project finds a project by ID or name and remembers its ID. A project
// is the user's: crucible never creates or deletes one.
type project struct {
	api  projectAPI
	name string

	mu sync.Mutex
	id string
}

// ID is the project's ID, or "" when no project is named.
func (p *project) ID(ctx context.Context) (string, error) {
	if p == nil || p.name == "" {
		return "", nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.id != "" {
		return p.id, nil
	}
	if projectID.MatchString(p.name) {
		pr, err := p.api.GetProject(ctx, p.name)
		if isNotFound(err) {
			return "", fmt.Errorf("DigitalOcean project %s does not exist; create it, or change spec.digitalOcean.project", p.name)
		}
		if err != nil {
			return "", fmt.Errorf("DigitalOcean project %s: %w", p.name, err)
		}
		p.id = pr.ID
		return p.id, nil
	}
	all, err := p.api.ListProjects(ctx)
	if err != nil {
		return "", fmt.Errorf("DigitalOcean projects: %w", err)
	}
	var found []string
	for _, pr := range all {
		if pr.Name == p.name {
			found = append(found, pr.ID)
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("DigitalOcean project %q does not exist; create it, or change spec.digitalOcean.project", p.name)
	case 1:
		p.id = found[0]
		return p.id, nil
	}
	return "", fmt.Errorf("DigitalOcean projects %s are all called %q; set spec.digitalOcean.project to the ID of one", strings.Join(found, ", "), p.name)
}

// contains reports whether the project holds the resource with this URN.
// DigitalOcean has no way to ask which project a resource is in, so this
// lists the project's resources. Without a project, a resource is wherever
// it should be.
func (p *project) contains(ctx context.Context, urn string) (bool, error) {
	id, err := p.ID(ctx)
	if err != nil || id == "" {
		return id == "", err
	}
	rs, err := p.api.ListProjectResources(ctx, id)
	if err != nil {
		return false, fmt.Errorf("resources of DigitalOcean project %s: %w", p.name, err)
	}
	return slices.ContainsFunc(rs, func(r godo.ProjectResource) bool { return strings.EqualFold(r.URN, urn) }), nil
}

// assign moves the resources with these URNs into the project. Without a
// project it does nothing: resources stay where they are.
func (p *project) assign(ctx context.Context, urns ...string) error {
	id, err := p.ID(ctx)
	if err != nil || id == "" {
		return err
	}
	if err := p.api.AssignResources(ctx, id, urns...); err != nil {
		return fmt.Errorf("assign %s to DigitalOcean project %s: %w", strings.Join(urns, ", "), p.name, err)
	}
	return nil
}

func clusterURN(id string) string { return godo.ToURN("Kubernetes", id) }

func dropletURN(id int) string { return godo.ToURN("Droplet", id) }

func (a sdkAPI) ListProjects(ctx context.Context) ([]godo.Project, error) {
	return listAll(func(opt godo.ListOptions) ([]godo.Project, *godo.Response, error) {
		return a.c.Projects.List(ctx, &opt)
	})
}

func (a sdkAPI) GetProject(ctx context.Context, id string) (*godo.Project, error) {
	p, _, err := a.c.Projects.Get(ctx, id)
	return p, err
}

func (a sdkAPI) ListProjectResources(ctx context.Context, id string) ([]godo.ProjectResource, error) {
	return listAll(func(opt godo.ListOptions) ([]godo.ProjectResource, *godo.Response, error) {
		return a.c.Projects.ListResources(ctx, id, &opt)
	})
}

func (a sdkAPI) AssignResources(ctx context.Context, id string, urns ...string) error {
	rs := make([]any, len(urns))
	for i, u := range urns {
		rs[i] = u
	}
	_, _, err := a.c.Projects.AssignResources(ctx, id, rs...)
	return err
}
