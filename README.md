# crucible

crucible creates Kubernetes clusters on AWS, Google Cloud, Azure,
DigitalOcean, then hands each cluster its own cloud resources to
manage.

Every cloud resource a cluster needs (its network, control plane, system node
pool and IAM identities) is a Kubernetes resource: `Network`, `Cluster`,
`NodePool`, `Identity`. crucible creates them once, from outside, and installs
`crucible-operator` on the new cluster. From then on the cluster reconciles
its own resources from git, through Argo CD on a hub or argocd-agent on a
workload cluster. Nothing outside a cluster can change it.

![Hub and workload clusters](docs/img/architecture.png)

- **Hub clusters** run [pivot](https://github.com/hyperspike/pivot) (Gitea and
  Argo CD) and the argocd-agent principal. You bootstrap a hub once, with
  `crucible bootstrap`.
- **Workload clusters** are declared in the hub's `infra` repo. The hub
  launches a short-lived **seed** in the workload's cloud account (a Lambda
  function on AWS, for example). The seed creates the cluster, installs
  crucible-operator and argocd-agent on it, and exits. The hub never holds
  credentials that can change the workload cluster.

crucible owns only the cluster shell. Karpenter (or the cloud's autoscaler)
owns every node outside the system pool, so the two never manage the same
nodes.

## Status

Early. The API, the generic reconciler, the seed, the Seed controller and the
CLI are in place and tested against an in-memory fake cloud. The AWS, Google
Cloud, Azure and DigitalOcean providers are implemented, each with a seed
launcher: a Lambda function on AWS, a Cloud Run job on Google Cloud, a
Container Apps job on Azure and a Droplet on DigitalOcean. See
[Status](docs/architecture.md#status) for what is done and what is still to
come.

## Docs

- [Architecture](docs/architecture.md): the hub and workload model, and why
  it is built this way
- [Bootstrapping a hub](docs/hub-bootstrap.md)
- [Bootstrapping a workload cluster](docs/workload-bootstrap.md)
- [Resources](docs/resources.md): the kinds and how they fit together
- [AWS](docs/aws.md), [Google Cloud](docs/gcp.md), [Azure](docs/azure.md)
  and [DigitalOcean](docs/digitalocean.md): what crucible creates on each
  cloud
- [Writing a provider](docs/providers.md)

## Try it

The Fake provider runs the whole flow in memory:

```sh
make crucible
bin/crucible bootstrap -f examples/fake --cluster hub --skip-install --poll-interval 1s
```

## Using crucible from Go

`hyperspike.io/crucible/pkg/bootstrap` bootstraps a hub in one call; pivot
uses it for a one-shot hub bootstrap:

```go
res, err := bootstrap.Hub(ctx, manifests, "hub", bootstrap.Options{})
// res.Kubeconfig reaches the new cluster; res.Manifests goes in git.
```

## Development

```sh
make test            # unit and integration tests (test-unit, test-integration)
make lint gosec      # golangci-lint, and the security linter in it
make docs-diagrams   # needs the draw.io desktop app
```

See [CLAUDE.md](CLAUDE.md) for the layout and conventions.

## License

Apache 2.0, see [LICENSE.md](LICENSE.md).
