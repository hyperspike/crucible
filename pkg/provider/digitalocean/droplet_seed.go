package digitalocean

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/seed"
)

// MetadataURL is DigitalOcean's metadata service, as a Droplet sees it.
const MetadataURL = "http://169.254.169.254/metadata/v1"

// SeedDroplet runs a seed inside a seed Droplet: it reads the token and
// payload Launch put in the Droplet's user data, runs the seed with that
// token, and tags the Droplet with the outcome for the hub to read.
type SeedDroplet struct {
	// Metadata is the metadata service's base URL; "" is MetadataURL.
	Metadata string
	// HTTP calls the metadata service; nil is a client with a short
	// timeout.
	HTTP *http.Client
	// Retry is how long to wait between attempts to reach the metadata
	// service, which can lag the network at boot; 0 is 3 seconds.
	Retry time.Duration

	// newAPI builds the Droplets client, and newProvider the provider, from
	// the seed's token; nil is godo. Tests replace them.
	newAPI      func(token string) dropletAPI
	newProvider func(ctx context.Context, cfg *v1alpha1.ProviderConfig, token string) (provider.Provider, error)
}

// Run runs the seed. A Droplet without user data, such as the one a seed
// image is built on, has nothing to do. A Droplet that already succeeded,
// as after a reboot, isn't run again; one that failed is.
func (sd *SeedDroplet) Run(ctx context.Context, opts seed.Options) error {
	raw, err := sd.metadata(ctx, "user-data")
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		opts.Log.Info("no seed in this Droplet's user data; nothing to do")
		return nil
	}
	var ud struct {
		Token   string          `json:"token"`
		Payload json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &ud); err != nil {
		return fmt.Errorf("user data: %w", err)
	}
	if ud.Token == "" {
		return errors.New("user data: no token")
	}
	p, bundle, err := seed.UnmarshalPayload(ud.Payload)
	if err != nil {
		return err
	}
	if opts, err = p.RunOptions(opts); err != nil {
		return err
	}
	idRaw, err := sd.metadata(ctx, "id")
	if err != nil {
		return err
	}
	id, err := strconv.Atoi(strings.TrimSpace(string(idRaw)))
	if err != nil {
		return fmt.Errorf("droplet ID %q: %w", idRaw, err)
	}

	newAPI := sd.newAPI
	if newAPI == nil {
		newAPI = func(token string) dropletAPI { return newSDKAPI(token) }
	}
	api := newAPI(ud.Token)
	d, err := api.GetDroplet(ctx, id)
	if err != nil {
		return fmt.Errorf("seed Droplet %d: %w", id, err)
	}
	if hasTag(d.Tags, tagSeedSucceeded) {
		opts.Log.Info("this seed already succeeded; nothing to do", "cluster", p.Cluster)
		return nil
	}
	if hasTag(d.Tags, tagSeedFailed) {
		// Running again: the hub sees it running until it reports again.
		if err := api.UntagDroplet(ctx, id, tagSeedFailed); err != nil {
			return fmt.Errorf("clear the seed's earlier failure: %w", err)
		}
	}

	newProvider := sd.newProvider
	if newProvider == nil {
		newProvider = func(ctx context.Context, cfg *v1alpha1.ProviderConfig, token string) (provider.Provider, error) {
			return provider.New(ctx, cfg, provider.Credentials{Source: v1alpha1.CredentialsSecret, Token: token})
		}
	}
	opts.Provider = func(ctx context.Context, cfg *v1alpha1.ProviderConfig) (provider.Provider, error) {
		return newProvider(ctx, cfg, ud.Token)
	}
	_, runErr := seed.Run(ctx, bundle, p.Cluster, opts)

	// Report even when ctx was cancelled, as by the Droplet shutting down:
	// a seed that stops early has failed.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	outcome := tagSeedSucceeded
	if runErr != nil {
		outcome = tagSeedFailed
	}
	if err := api.TagDroplet(rctx, id, outcome); err != nil {
		return errors.Join(runErr, fmt.Errorf("report the seed's outcome: %w", err))
	}
	return runErr
}

// metadata reads one path of the metadata service, retrying while it
// can't be reached.
func (sd *SeedDroplet) metadata(ctx context.Context, path string) ([]byte, error) {
	base := sd.Metadata
	if base == "" {
		base = MetadataURL
	}
	hc := sd.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 5 * time.Second}
	}
	retry := sd.Retry
	if retry == 0 {
		retry = 3 * time.Second
	}
	url := strings.TrimRight(base, "/") + "/" + path
	var last error
	for range 10 {
		b, err := get(ctx, hc, url)
		if err == nil {
			return b, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retry):
		}
	}
	return nil, fmt.Errorf("metadata %s: %w", path, last)
}

func get(ctx context.Context, hc *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return b, nil
	case http.StatusNotFound:
		// A Droplet created without user data has none to serve.
		return nil, nil
	}
	return nil, fmt.Errorf("%s: %s", url, resp.Status)
}
