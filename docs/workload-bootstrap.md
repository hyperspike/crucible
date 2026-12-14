# Bootstrapping a workload cluster

A workload cluster is declared in the hub's `infra` repo and created by a
seed that runs in the workload's own cloud account. After the seed, the
workload cluster reconciles its own resources, pulled from the hub through
argocd-agent. The hub never holds credentials that can change it.

![Bootstrapping a workload cluster](img/workload-bootstrap.png)

## What goes in git

[`examples/workload-aws/`](../examples/workload-aws/) is one workload
cluster, as it would sit in `infra/clusters/prod-use1/`
([`examples/workload-gcp/`](../examples/workload-gcp/) is the same on GKE,
[`examples/workload-azure/`](../examples/workload-azure/) on AKS, and
[`examples/workload-digitalocean/`](../examples/workload-digitalocean/) on
DOKS):

- `cluster.yaml` is the **workload cluster's own resources**: its
  ProviderConfig, Network, Cluster (`role: Workload`, with `hub.principal`),
  NodePool and Identities. The hub never applies these to itself.
- `seed.yaml` is what the **hub** applies: a ProviderConfig that can only
  launch the seed in the workload account, and a `Seed`.
- `kustomization.yaml` packs `cluster.yaml` into the ConfigMap the Seed
  names, so the hub can hand it to the seed.

## What happens

1. You merge `clusters/prod-use1/` into `infra`.
2. Argo CD on the hub applies the Seed and its manifests ConfigMap.
3. The hub's crucible-operator checks the manifests (they must parse, and
   the named Cluster must have `role: Workload`), then launches the seed with
   them as its payload. The Seed moves to `Launched`.
4. The seed, running with the workload account's own role, creates the
   Network, Cluster, Identities and NodePools.
5. It installs crucible-operator and argocd-agent on the new cluster, and
   applies `cluster.yaml` to it.
6. argocd-agent connects to the hub's principal, outbound, over mTLS. The
   seed exits successfully, and the Seed moves to `Joined`.
7. The workload's crucible-operator adopts its resources by their tags, and
   reconciles them from then on.
8. The hub cleans up the seed (the instance, or nothing for a function) and
   marks the Seed `Complete`.

From then on, a change to `clusters/prod-use1/cluster.yaml` reaches the
workload cluster through argocd-agent, and the workload's own
crucible-operator carries it out.

## Seed phases

| Phase | Meaning |
| --- | --- |
| `Pending` | Not launched yet. The Ready condition says why, for example `InvalidManifests`. |
| `Launched` | The seed is running in the workload account. If the hub's crucible-operator restarts meanwhile, it picks the seed up again: on GCP and Azure it polls the same job execution; on AWS it invokes the function again, and the new run adopts what the old one made. |
| `Joined` | The seed finished: the cluster exists and its agent connected. The hub is cleaning up. |
| `Complete` | Done. The Seed is kept as a record. |
| `Failed` | The seed reported an error; the message is in the Ready condition. |

`Complete` and `Failed` are final. To retry a failed seed, delete the Seed and
let Argo CD create it again. That's safe: the seed adopts whatever the failed
run made.

## Seed methods

| Method | AWS | Google Cloud | Azure | DigitalOcean |
| --- | --- | --- | --- | --- |
| `Function` | Lambda | Cloud Run job | Container Apps job | none |
| `Instance` | EC2 from the seed AMI | Compute Engine from the seed image | VM from the seed image | Droplet from the seed image |

Written so far: `Function` on AWS, Google Cloud and Azure, and `Instance` on
DigitalOcean; see [AWS](aws.md#the-seed-function),
[Google Cloud](gcp.md#the-seed-job), [Azure](azure.md#the-seed-job) and
[DigitalOcean](digitalocean.md#the-seed-droplet) for setting it up. Prefer `Function`: the
hub only needs permission to invoke it. See
[Architecture](architecture.md#why-seeds).

On DigitalOcean, which has no workload identity, the workload
cluster's ProviderConfig reads an API token from a Secret, and the seed needs
that cluster's own token to write there. The Seed's `clusterToken` names a
Secret on the hub that holds it, and the hub hands it to the seed in its
payload. A Seed without one, for a cluster that needs one, stays `Pending`
and says so.
