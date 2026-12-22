package seed

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
	"hyperspike.io/crucible/pkg/provider/fake"
)

// What accessProvider and accessInstaller record.
const (
	evGrant   = "grant"
	evInstall = "install"
	evRevoke  = "revoke"
)

// accessProvider is the fake provider with access a seed can give up, as
// on EKS. It starts with access, as a cluster's creator does.
type accessProvider struct {
	provider.Provider
	events *[]string
	has    *bool
}

func (a accessProvider) GrantAccess(context.Context, *v1alpha1.Cluster) (bool, error) {
	*a.events = append(*a.events, evGrant)
	granted := !*a.has
	*a.has = true
	return granted, nil
}

func (a accessProvider) RevokeAccess(context.Context, *v1alpha1.Cluster) error {
	*a.events = append(*a.events, evRevoke)
	*a.has = false
	return nil
}

// accessInstaller records installs, and fails the first ones it's told
// to.
type accessInstaller struct {
	events *[]string
	fail   []error
}

func (i *accessInstaller) Install(context.Context, []byte, *Plan) error {
	*i.events = append(*i.events, evInstall)
	if len(i.fail) > 0 {
		err := i.fail[0]
		i.fail = i.fail[1:]
		return err
	}
	return nil
}

func accessOpts(cloud *fake.Cloud, events *[]string, has *bool, release bool, fail ...error) Options {
	opts := fakeOpts(cloud)
	opts.Provider = func(context.Context, *v1alpha1.ProviderConfig) (provider.Provider, error) {
		return accessProvider{Provider: fake.New(cloud), events: events, has: has}, nil
	}
	opts.Installer = &accessInstaller{events: events, fail: fail}
	opts.ReleaseAccess = release
	return opts
}

func runHub(t *testing.T, opts Options) error {
	t.Helper()
	b, err := Parse(readExample(t, "../../examples/fake/hub.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), b, hub, opts)
	return err
}

// TestReleaseAccess: a seed with ReleaseAccess gives up its access to the
// cluster once it has installed, keeps it after a failure, and takes it
// back the next time it runs.
func TestReleaseAccess(t *testing.T) {
	oldPropagation, oldRetry := accessPropagation, accessRetry
	accessPropagation, accessRetry = time.Second, time.Millisecond
	t.Cleanup(func() { accessPropagation, accessRetry = oldPropagation, oldRetry })
	cloud := fake.NewCloud()
	unauthorized := apierrors.NewUnauthorized("not yet")

	for _, tc := range []struct {
		name    string
		has     bool
		release bool
		fail    []error
		wantErr bool
		want    []string
		hasNow  bool
	}{
		{name: "kept without ReleaseAccess", has: true, want: []string{evInstall}, hasNow: true},
		{name: "released after the install", has: true, release: true,
			want: []string{evGrant, evInstall, evRevoke}},
		{name: "taken back, then released", release: true,
			want: []string{evGrant, evInstall, evRevoke}},
		{name: "kept after a failed install", has: true, release: true, fail: []error{errors.New("boom")}, wantErr: true,
			want: []string{evGrant, evInstall}, hasNow: true},
		{name: "new access retried until it works", release: true, fail: []error{unauthorized, unauthorized},
			want: []string{evGrant, evInstall, evInstall, evInstall, evRevoke}},
		{name: "old access refused is a failure", has: true, release: true, fail: []error{unauthorized}, wantErr: true,
			want: []string{evGrant, evInstall}, hasNow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var events []string
			has := tc.has
			err := runHub(t, accessOpts(cloud, &events, &has, tc.release, tc.fail...))
			if (err != nil) != tc.wantErr {
				t.Fatalf("error %v", err)
			}
			if !slices.Equal(events, tc.want) || has != tc.hasNow {
				t.Errorf("events %v, has access %v; want %v, %v", events, has, tc.want, tc.hasNow)
			}
		})
	}
}

// TestReleaseAccessRenewal: a renewal, after the seed gave up its access,
// takes it back to renew the agent and gives it up again.
func TestReleaseAccessRenewal(t *testing.T) {
	cloud := fake.NewCloud()
	var events []string
	has := true
	if err := runHub(t, accessOpts(cloud, &events, &has, true)); err != nil || has {
		t.Fatalf("bootstrap: %v, has access %v", err, has)
	}
	creds, err := testIssuer(t).Issue(hub)
	if err != nil {
		t.Fatal(err)
	}
	events = nil
	opts := accessOpts(cloud, &events, &has, true)
	rec := &renewRecorder{}
	opts.Installer, opts.Agent, opts.RenewAgent = rec, creds, true
	if err := runHub(t, opts); err != nil {
		t.Fatal(err)
	}
	if rec.renewed != 1 || has || !slices.Equal(events, []string{evGrant, evRevoke}) {
		t.Errorf("renewed %d, events %v, has access %v", rec.renewed, events, has)
	}
}
