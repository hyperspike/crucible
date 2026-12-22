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
  launch the seed in the workload account, and a `Seed`. A `Function` Seed
  names the seed's `publicKey` (see [Agent credentials](#agent-credentials)).
- `kustomization.yaml` packs `cluster.yaml` into the ConfigMap the Seed
  names, so the hub can hand it to the seed.

## What happens

1. You merge `clusters/prod-use1/` into `infra`.
2. Argo CD on the hub applies the Seed and its manifests ConfigMap.
3. The hub's crucible-operator checks the manifests (they must parse, and
   the named Cluster must have `role: Workload`). It issues the workload's
   argocd-agent a client certificate from the hub's argocd-agent CA, seals
   its key to the seed, and makes the namespace on the hub that the
   principal keeps the agent's Applications in, named after the cluster.
   Then it launches the seed with the manifests and the agent's credentials
   as its payload. The Seed moves to `Launched`.
4. The seed, running with the workload account's own role, creates the
   Network, Cluster, Identities and NodePools.
5. It applies the provider's add-ons (on EKS: Cilium, CoreDNS, the Pod
   Identity agent and, with `aws.karpenter`, Karpenter), installs
   crucible-operator and argocd-agent on the new cluster, points the agent
   at `hub.principal` with its certificate, and applies `cluster.yaml`.
6. The seed waits for every Deployment it installed to be Available, the
   agent's included, then exits successfully, and the Seed moves to
   `Joined`. argocd-agent connects to the hub's principal, outbound, over
   mTLS.
7. The workload's crucible-operator adopts its resources by their tags, and
   reconciles them from then on.
8. The hub cleans up the seed (the instance, or nothing for a function) and
   marks the Seed `Complete`.

From then on, a change to `clusters/prod-use1/cluster.yaml` reaches the
workload cluster through argocd-agent, and the workload's own
crucible-operator carries it out.

## Agent credentials

The workload's argocd-agent authenticates to the hub's principal with a
client certificate from the hub's argocd-agent CA, whose subject CN is the
cluster's name. The hub reads the CA from the Secret `argocd/argocd-agent-ca`
(`argocd-agentctl pki init` makes it; crucible-operator's
`--agent-ca-secret` names another), and issues a new certificate, valid for
a year, each time it launches a seed. A Seed stays `Pending`, with reason
`AgentCredentials`, until the CA is there.

The certificate and the CA are public, but the private key is not, and the
payload passes through the cloud's API, which records it in places such as
a Cloud Run execution. So the hub seals the key with HPKE (hybrid ML-KEM-768
and X25519) to the Seed's `publicKey`, bound to the cluster's name. Only the
seed, which holds the private half in `CRUCIBLE_SEED_KEY`, can open it, and
a sealed key can't be replayed into another cluster's payload.
`crucible account init` makes the key pair and prints its public half;
for a seed installed by hand, `crucible keygen --private-key-out seed.key`
does. A seed Droplet on DigitalOcean has nowhere to keep a key, so its Seed
has no `publicKey`, and the agent's key travels in the clear (see
[DigitalOcean](digitalocean.md#how-a-seed-runs)).

On the workload cluster, the seed writes the certificate and key to the
Secret `argocd/argocd-agent-client-tls`, the CA (without its key) to
`argocd/argocd-agent-ca`, and sets `agent.server.address`,
`agent.server.port`, `agent.mode` and `agent.creds: mtls:any` in the
`argocd-agent-params` ConfigMap.

The principal still has to accept the agent: pivot, or whoever set up the
principal, must allow the agent's namespace (`principal.allowed-namespaces`)
for a Managed agent, or turn on namespace creation for Autonomous ones.

## Git access

argocd-agent doesn't carry git, so the workload's own Argo CD reads the
cluster's repo, from the hub's Gitea for example. The Seed's `git` says
which repo, and how to read it:

```yaml
spec:
  git:
    url: https://workloads.example.com/workloads/prod-use1.git
    credentials:
      name: prod-use1-git      # a Secret with the keys username and token
    ca:
      name: workload-git-ca    # a ConfigMap with the key ca.crt
```

Both are in the Seed's namespace, so a Seed can't hand out a Secret from
another one. Leave `ca` out if the server's certificate is publicly trusted.
On a hub [pivot](https://github.com/hyperspike/pivot) set up, `pivot workload
add prod-use1` makes the repo, the Secret and its user, in the namespace
`workloads`. Use a credential that can only read this cluster's repo: anyone
who administers the workload can read it.

The hub seals the token to the seed like the agent's key, and a Seed without
a `publicKey` passes it in the clear in the same way. The seed writes it to
the repository Secret `argocd/crucible-workload-repo` on the workload, and the
CA to `argocd/argocd-tls-certs-cm`. It doesn't create an Application: add one
that syncs the repo. A Seed whose Secret or ConfigMap is missing stays
`Pending`, with reason `GitCredentials`.

When the URL, the Secret or the ConfigMap changes, the hub launches the seed
again, as it does to [renew the agent's
certificate](#renewing-the-agents-certificate), which it renews too. It looks
every ten minutes, and the workload can't pull with a revoked token until the
seed has run, so let an old token live on for an hour or so when you rotate
it. That works for a cluster that was bootstrapped without `git` as well, but
update its seed function first: an older one ignores `git`, and the Seed would
still say it was delivered.

## Renewing the agent's certificate

The agent's certificate lasts a year, and the hub renews it the same way
it issued it: it launches the account's seed again. A hub never holds
credentials that can change a workload cluster, so it can't write the new
certificate itself.

Thirty days before the certificate expires (crucible-operator's
`--agent-renew-before`), the Seed moves from `Complete` to `Renewing`. The
hub issues a new certificate, seals it to the seed as before, and launches
the seed with a payload that asks only for a renewal. The seed finds the
existing cluster with its own identity, without creating or changing it,
writes the new certificate to `argocd/argocd-agent-client-tls`, restarts
argocd-agent (the Deployment labelled
`app.kubernetes.io/name=argocd-agent-agent`), which reads its certificate
only when it starts, and waits for the restart to roll out. It applies
nothing else: by then git owns the rest of the cluster. The only change to
the agent's Deployment is the pod template annotation
`crucible.hyperspike.io/agent-certificate-not-after`. If Argo CD manages
the agent too, have it ignore that annotation, or it will undo the
restart.

The workload stays `Ready` throughout. The `AgentCertificateReady`
condition says how the renewal went, and `status.agentCertificate` records
the certificate's expiry and how many renewals there have been. A failed
renewal returns the Seed to `Complete` with `AgentCertificateReady` False,
and the hub tries again an hour later. Each renewal is a launch of its
own, so a launcher never mistakes it for the bootstrap that ran before it.

To renew now instead, after replacing the hub's CA for example, set the
Seed's `crucible.hyperspike.io/renew-agent` annotation to a new value:

```sh
kubectl annotate seed prod-use1 -n infra --overwrite crucible.hyperspike.io/renew-agent="$(date +%s)"
```

The Seed must be `Complete`, and its certificate must have come from this
version of crucible or later: a Seed without `status.agentCertificate` has
nothing to renew.

## Seed phases

| Phase | Meaning |
| --- | --- |
| `Pending` | Not launched yet. The Ready condition says why, for example `InvalidManifests`. |
| `Launched` | The seed is running in the workload account. If the hub's crucible-operator restarts meanwhile, it picks the seed up again: on GCP and Azure it polls the same job execution; on AWS it invokes the function again, and the new run adopts what the old one made. |
| `Joined` | The seed finished: the cluster exists, and what the seed installed, argocd-agent included, is running. The hub is cleaning up. |
| `Complete` | Done. The Seed is kept: the hub renews the agent's certificate from it. |
| `Renewing` | The seed is running again, to renew the agent's certificate. The workload is still `Ready`. |
| `Failed` | The seed reported an error; the message is in the Ready condition. |

`Failed` is final, and `Complete` is apart from renewals. To retry a failed seed, delete the Seed and
let Argo CD create it again. That's safe: the seed adopts whatever the failed
run made.

## Seed methods

| Method | AWS | Google Cloud | Azure | DigitalOcean |
| --- | --- | --- | --- | --- |
| `Function` | Lambda | Cloud Run job | Container Apps job | none |
| `Instance` | EC2 from the seed AMI | Compute Engine from the seed image | VM from the seed image | Droplet from the seed image |

Written so far: `Function` on AWS, Google Cloud and Azure, and `Instance` on
AWS, Google Cloud and DigitalOcean; see [AWS](aws.md#the-seed-function) (and
[its seed instance](aws.md#the-seed-instance)),
[Google Cloud](gcp.md#the-seed-job) (and [its seed instance](gcp.md#the-seed-instance)),
[Azure](azure.md#the-seed-job) and
[DigitalOcean](digitalocean.md#the-seed-droplet) for setting it up. Prefer `Function`: the
hub only needs permission to invoke it. See
[Architecture](architecture.md#why-seeds).

On DigitalOcean, which has no workload identity, the workload
cluster's ProviderConfig reads an API token from a Secret, and the seed needs
that cluster's own token to write there. The Seed's `clusterToken` names a
Secret on the hub that holds it, and the hub hands it to the seed in its
payload. A Seed without one, for a cluster that needs one, stays `Pending`
and says so.
