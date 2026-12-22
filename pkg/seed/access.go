package seed

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/pkg/provider"
)

// ClusterAccess is a Provider whose seed can hold its access to a
// cluster's API server only while it uses it. On EKS, whoever creates a
// cluster is given an admin access entry; a seed that removes its own
// once it has handed over leaves no standing access to the cluster
// behind it.
type ClusterAccess interface {
	// GrantAccess gives the provider's own identity admin access to the
	// cluster's API server, if it doesn't have it already, and reports
	// whether it had to: new access can take a few seconds to work.
	GrantAccess(ctx context.Context, c *v1alpha1.Cluster) (granted bool, err error)
	// RevokeAccess removes that access. It succeeds if there is none.
	RevokeAccess(ctx context.Context, c *v1alpha1.Cluster) error
}

// accessPropagation is how long the seed retries, every accessRetry, a
// cluster that refuses its credentials after GrantAccess gave them access.
var accessPropagation, accessRetry = 2 * time.Minute, 5 * time.Second

// withAccess calls use with a kubeconfig for the cluster. With
// opts.ReleaseAccess and a provider that is a ClusterAccess, the seed's
// identity is given access first, if it hasn't got it (a renewal, or a run
// after an earlier one finished), and loses it once use succeeds. After a
// failure it keeps it: the hub launches the seed again, which needs it.
func withAccess(ctx context.Context, prov provider.Provider, cl *v1alpha1.Cluster, opts Options, use func(kubeconfig []byte) error) ([]byte, error) {
	var acc ClusterAccess
	if opts.ReleaseAccess {
		acc, _ = prov.(ClusterAccess)
	}
	granted := false
	if acc != nil {
		var err error
		if granted, err = acc.GrantAccess(ctx, cl); err != nil {
			return nil, fmt.Errorf("access to Cluster %s: %w", cl.Name, err)
		}
	}
	start := time.Now()
	for {
		kubeconfig, err := prov.Kubeconfig(ctx, cl)
		if err != nil {
			return nil, fmt.Errorf("kubeconfig for Cluster %s: %w", cl.Name, err)
		}
		err = use(kubeconfig)
		if err != nil && granted && apierrors.IsUnauthorized(err) && time.Since(start) < accessPropagation {
			opts.Log.Info("the cluster doesn't know the seed's new access yet; retrying", "cluster", cl.Name)
			select {
			case <-ctx.Done():
				return kubeconfig, err
			case <-time.After(accessRetry):
			}
			continue
		}
		if err != nil {
			return kubeconfig, err
		}
		if acc != nil {
			if err := acc.RevokeAccess(ctx, cl); err != nil {
				return kubeconfig, fmt.Errorf("remove the seed's access to Cluster %s: %w", cl.Name, err)
			}
			opts.Log.Info("removed the seed's access to the cluster", "cluster", cl.Name)
		}
		return kubeconfig, nil
	}
}
