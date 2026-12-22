package digitalocean

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/digitalocean/godo"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

func init() {
	seed.RegisterLauncher(v1alpha1.ProviderDigitalOcean, NewLauncher)
}

const (
	// DefaultSeedSize is the seed Droplet's size. The seed is one Go
	// process that calls APIs and applies manifests.
	DefaultSeedSize = "s-1vcpu-2gb"
	// DefaultSeedTimeout bounds a seed: a Droplet that hasn't reported an
	// outcome this long after it was created has failed. A DOKS cluster
	// takes 5-10 minutes, and its node pools a few more.
	DefaultSeedTimeout = 2 * time.Hour

	// maxUserData is the most user data DigitalOcean takes.
	maxUserData = 64 * 1024

	// tagSeedPrefix marks a seed Droplet with the UID of the Seed it runs,
	// so the launcher can find it again.
	tagSeedPrefix = "crucible-seed:"
	// The seed tags its own Droplet with its outcome when it finishes.
	tagSeedSucceeded = "crucible-seed-outcome:succeeded"
	tagSeedFailed    = "crucible-seed-outcome:failed"
)

func seedTag(uid string) string { return tagSeedPrefix + uid }

// dropletAPI is the part of the Droplets and Tags APIs seeds use.
type dropletAPI interface {
	ListDropletsByTag(ctx context.Context, tag string) ([]godo.Droplet, error)
	GetDroplet(ctx context.Context, id int) (*godo.Droplet, error)
	CreateDroplet(ctx context.Context, req *godo.DropletCreateRequest) (*godo.Droplet, error)
	DeleteDroplet(ctx context.Context, id int) error
	// TagDroplet adds a tag to a Droplet, creating the tag if need be.
	TagDroplet(ctx context.Context, id int, tag string) error
	UntagDroplet(ctx context.Context, id int, tag string) error
}

// DropletUserData is what a seed Droplet reads from its user data: the
// token it runs with, and its payload.
type DropletUserData struct {
	// Token is the API token the seed creates the cluster with, and tags
	// its own Droplet with when it finishes: the one the hub launched it
	// with.
	Token   string       `json:"token"`
	Payload seed.Payload `json:"payload"`
}

// Launcher runs seeds as Droplets from the seed image (spec.image).
//
// DigitalOcean has no seed function to install and no workload identity,
// so the seed runs with the token the hub launches it with, which the
// launcher hands it in the Droplet's user data, along with the payload.
// That token's scopes cover the whole team. The seed tags its Droplet
// with its outcome, which Poll reads; the hub keeps nothing in memory.
type Launcher struct {
	region  string
	token   string
	api     dropletAPI
	size    string
	timeout time.Duration
	now     func() time.Time
	// project is the ProviderConfig's project, which seed Droplets go in.
	project *project
}

var _ seed.Launcher = (*Launcher)(nil)

// NewLauncher builds the seed launcher for a ProviderConfig, which must
// take its token from a Secret: the hub has no other way to authenticate
// to DigitalOcean, and hands the same token to the seed.
func NewLauncher(_ context.Context, pc *v1alpha1.ProviderConfig, creds provider.Credentials) (seed.Launcher, error) {
	if creds.Source != v1alpha1.CredentialsSecret {
		return nil, fmt.Errorf("providerConfig %s: a DigitalOcean seed is launched with an API token; set credentials.source to Secret", pc.Name)
	}
	if creds.Token == "" {
		return nil, fmt.Errorf("providerConfig %s: the DigitalOcean token is empty", pc.Name)
	}
	if pc.Spec.Region == "" {
		return nil, fmt.Errorf("providerConfig %s: spec.region is required to launch a seed Droplet", pc.Name)
	}
	api := newSDKAPI(creds.Token)
	return &Launcher{
		region:  pc.Spec.Region,
		token:   creds.Token,
		api:     api,
		project: &project{api: api, name: projectOf(pc)},
		size:    DefaultSeedSize,
		timeout: DefaultSeedTimeout,
		now:     time.Now,
	}, nil
}

func newSDKAPI(token string) sdkAPI {
	// NewFromToken retries rate-limited and failed requests with backoff.
	c := godo.NewFromToken(token)
	c.UserAgent = "crucible " + c.UserAgent
	return sdkAPI{c}
}

// Launch implements seed.Launcher. It creates a Droplet from spec.image
// with the token and payload in its user data, tagged with the Seed's
// UID, and returns its ID. If one already runs this Seed, as when a
// status write after the last Launch conflicted, it returns that one.
func (l *Launcher) Launch(ctx context.Context, s *v1alpha1.Seed, p seed.Payload) (string, error) {
	if s.Spec.Method != v1alpha1.SeedInstance {
		return "", fmt.Errorf("seed method %s isn't supported on DigitalOcean, which has no seed function; use Instance", s.Spec.Method)
	}
	img, err := dropletImage(s.Spec.Image)
	if err != nil {
		return "", err
	}
	ud, err := json.Marshal(DropletUserData{Token: l.token, Payload: p})
	if err != nil {
		return "", err
	}
	if len(ud) > maxUserData {
		return "", fmt.Errorf("the seed's user data is %d bytes, but a Droplet takes at most %d", len(ud), maxUserData)
	}

	// A project that can't be found stops the seed before its Droplet is
	// made, rather than leaving the Droplet in the default project.
	if _, err := l.project.ID(ctx); err != nil {
		return "", err
	}
	if d, err := l.find(ctx, s); err != nil || d != nil {
		if d != nil {
			// The last Launch may have made the Droplet and failed to move
			// it; moving it again does nothing.
			return strconv.Itoa(d.ID), l.project.assign(ctx, dropletURN(d.ID))
		}
		return "", err
	}
	d, err := l.api.CreateDroplet(ctx, &godo.DropletCreateRequest{
		Name:     dropletName(s.Spec.Cluster),
		Region:   l.region,
		Size:     l.size,
		Image:    img,
		UserData: string(ud),
		Tags:     []string{tagManagedBy, seedTag(string(seed.LaunchKey(s))), clusterTag(s.Spec.Cluster)},
	})
	if err != nil {
		return "", fmt.Errorf("create seed Droplet: %w", err)
	}
	// A Droplet's create request takes no project. If this fails, the next
	// Launch finds the Droplet and moves it.
	return strconv.Itoa(d.ID), l.project.assign(ctx, dropletURN(d.ID))
}

// find is the Droplet that runs the Seed, or nil.
func (l *Launcher) find(ctx context.Context, s *v1alpha1.Seed) (*godo.Droplet, error) {
	ds, err := l.api.ListDropletsByTag(ctx, seedTag(string(seed.LaunchKey(s))))
	if err != nil {
		return nil, fmt.Errorf("list seed Droplets: %w", err)
	}
	for i := range ds {
		if hasTag(ds[i].Tags, tagManagedBy) {
			return &ds[i], nil
		}
	}
	return nil, nil
}

// Poll implements seed.Launcher. It reads the outcome the seed tagged its
// Droplet with. A Droplet that no longer exists is lost, and the hub
// launches another.
func (l *Launcher) Poll(ctx context.Context, s *v1alpha1.Seed) (seed.LaunchState, string, error) {
	id, err := strconv.Atoi(s.Status.LaunchID)
	if err != nil {
		return seed.LaunchLost, "", nil
	}
	d, err := l.api.GetDroplet(ctx, id)
	if isNotFound(err) {
		return seed.LaunchLost, "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("seed Droplet %d: %w", id, err)
	}
	state, msg := l.dropletState(d)
	return state, msg, nil
}

func (l *Launcher) dropletState(d *godo.Droplet) (seed.LaunchState, string) {
	failed := func(why string) (seed.LaunchState, string) {
		return seed.LaunchFailed, fmt.Sprintf("seed Droplet %s (%d) %s; `journalctl -u crucible-seed` on it has the seed's log. "+
			"The hub leaves it for you to look at: delete it when you're done", d.Name, d.ID, why)
	}
	switch {
	case hasTag(d.Tags, tagSeedSucceeded):
		return seed.LaunchSucceeded, ""
	case hasTag(d.Tags, tagSeedFailed):
		return failed("failed")
	case d.Status == "off" || d.Status == "archive":
		return failed("stopped before the seed finished")
	}
	if created, err := time.Parse(time.RFC3339, d.Created); err == nil && l.now().Sub(created) > l.timeout {
		return failed(fmt.Sprintf("didn't finish within %s", l.timeout))
	}
	return seed.LaunchRunning, ""
}

// Cleanup implements seed.Launcher. It deletes the Seed's Droplet.
func (l *Launcher) Cleanup(ctx context.Context, s *v1alpha1.Seed) error {
	ds, err := l.api.ListDropletsByTag(ctx, seedTag(string(seed.LaunchKey(s))))
	if err != nil {
		return fmt.Errorf("list seed Droplets: %w", err)
	}
	var errs []error
	for _, d := range ds {
		if !hasTag(d.Tags, tagManagedBy) {
			continue
		}
		if err := l.api.DeleteDroplet(ctx, d.ID); err != nil && !isNotFound(err) {
			errs = append(errs, fmt.Errorf("delete seed Droplet %d: %w", d.ID, err))
		}
	}
	return errors.Join(errs...)
}

// dropletImage reads spec.image: a numeric ID (a custom image or a
// snapshot), or a slug.
func dropletImage(image string) (godo.DropletCreateImage, error) {
	if image == "" {
		return godo.DropletCreateImage{}, errors.New("spec.image is required for method Instance: the seed image's ID or slug")
	}
	if id, err := strconv.Atoi(image); err == nil {
		return godo.DropletCreateImage{ID: id}, nil
	}
	return godo.DropletCreateImage{Slug: image}, nil
}

var notHostname = regexp.MustCompile(`[^a-z0-9-]+`)

// dropletName is the seed Droplet's name, which must be a hostname.
func dropletName(cluster string) string {
	n := strings.Trim(notHostname.ReplaceAllString(strings.ToLower(cluster), "-"), "-")
	n = "crucible-seed-" + n
	if len(n) > 63 {
		n = strings.TrimRight(n[:63], "-")
	}
	return n
}

// --- Droplets and Tags ---

var _ dropletAPI = sdkAPI{}

func (a sdkAPI) ListDropletsByTag(ctx context.Context, tag string) ([]godo.Droplet, error) {
	return listAll(func(opt godo.ListOptions) ([]godo.Droplet, *godo.Response, error) {
		return a.c.Droplets.ListByTag(ctx, tag, &opt)
	})
}

func (a sdkAPI) GetDroplet(ctx context.Context, id int) (*godo.Droplet, error) {
	d, _, err := a.c.Droplets.Get(ctx, id)
	return d, err
}

func (a sdkAPI) CreateDroplet(ctx context.Context, req *godo.DropletCreateRequest) (*godo.Droplet, error) {
	d, _, err := a.c.Droplets.Create(ctx, req)
	return d, err
}

func (a sdkAPI) DeleteDroplet(ctx context.Context, id int) error {
	_, err := a.c.Droplets.Delete(ctx, id)
	return err
}

func (a sdkAPI) TagDroplet(ctx context.Context, id int, tag string) error {
	req := &godo.TagResourcesRequest{
		Resources: []godo.Resource{{ID: strconv.Itoa(id), Type: godo.DropletResourceType}},
	}
	_, err := a.c.Tags.TagResources(ctx, tag, req)
	if !isNotFound(err) {
		return err
	}
	// The tag doesn't exist yet: the first seed to finish makes it.
	if _, _, err := a.c.Tags.Create(ctx, &godo.TagCreateRequest{Name: tag}); err != nil {
		return err
	}
	_, err = a.c.Tags.TagResources(ctx, tag, req)
	return err
}

func (a sdkAPI) UntagDroplet(ctx context.Context, id int, tag string) error {
	_, err := a.c.Tags.UntagResources(ctx, tag, &godo.UntagResourcesRequest{
		Resources: []godo.Resource{{ID: strconv.Itoa(id), Type: godo.DropletResourceType}},
	})
	if isNotFound(err) {
		return nil
	}
	return err
}
