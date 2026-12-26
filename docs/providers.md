# Writing a provider

A provider connects crucible's kinds to one cloud's Go SDK. It lives in
`pkg/provider/<cloud>/` and implements `provider.Provider`:

```go
type Provider interface {
	Networks() ExternalClient[*v1alpha1.Network]
	Clusters() ExternalClient[*v1alpha1.Cluster]
	NodePools() ExternalClient[*v1alpha1.NodePool]
	Identities() ExternalClient[*v1alpha1.Identity]
	Kubeconfig(ctx context.Context, c *v1alpha1.Cluster) ([]byte, error)
}

type ExternalClient[T v1alpha1.Managed] interface {
	Observe(ctx context.Context, obj T) (Observation, error)
	Create(ctx context.Context, obj T) error
	Update(ctx context.Context, obj T) error
	Delete(ctx context.Context, obj T) error
}
```

Register it from `init` with `provider.Register`, and add the package to
`pkg/provider/all`, which crucible's binaries, `pkg/bootstrap` and pivot all
import. If the cloud can run seeds, also
register a `seed.Launcher` with `seed.RegisterLauncher`.

## The rules

- **Observe finds by ID or tag only.** Look up `status.externalID` first.
  Without one, find the resource by the tags `crucible.hyperspike.io/managed-by`,
  `crucible.hyperspike.io/cluster` and `crucible.hyperspike.io/resource`.
  Never adopt a resource by its name alone. Adoption is how a cluster takes
  over what its seed made, so the tags must be on every resource Create makes.
- **Observe reports, Create and Update request.** Create and Update return
  once the cloud has accepted the call. Readiness is for Observe to report on
  a later call (`Ready`, with a `Message` saying what it's waiting for).
  Observe may fill the kind's status fields, such as a Cluster's `endpoint`
  and `version`.
- **UpToDate compares what the spec controls.** Fields the cloud fills in,
  or that Karpenter changes (node counts inside a pool's bounds), must not
  count as drift.
- **Everything is idempotent.** A seed can run twice, and a reconcile can be
  retried at any point.
- **Return `provider.ErrUnsupported`** for something the cloud can't do, such
  as an Identity on DigitalOcean. The resource gets a clear condition instead
  of a retry loop.
- **A cloud without workload identity reads a token from a Secret.** The
  seed writes the cluster's own token there (`seed.Options.ClusterToken`),
  so the provider only has to accept `credentials.source: Secret` and refuse
  `WorkloadIdentity`.
- **`Credentials.Kube` is for providers whose resources are the cluster's
  own.** In the operator it's that cluster's API server; in the seed it's
  nil. `BareMetal` reads its Machines and nodes through it, and refuses a
  Cluster that isn't the one it's in. A cloud provider never reads it.
- **Kubeconfig uses short-lived credentials**: an EKS token, a GKE access
  token. Nothing long-lived is written down.

## Testing

`pkg/provider/fake` is the reference implementation, and the controller
tests run against it. A real provider should have unit tests against the
SDK's interfaces (or a local emulator), covering adoption by tag and every
`Observe` result: missing, out of date, not ready, ready.

## Status

| Provider | Network | Cluster | NodePool | Identity | Seed launcher |
| --- | --- | --- | --- | --- | --- |
| Fake | yes | yes | yes | yes | in-process |
| AWS | yes | yes | yes | yes | Function (Lambda) |
| GCP | yes | yes | yes | yes | Function (Cloud Run job), Instance (seed instance) |
| Azure | yes | yes | yes | yes | Function (Container Apps job) |
| DigitalOcean | yes | yes | yes | n/a | Instance (Droplet) |
