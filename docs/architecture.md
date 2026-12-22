# Architecture

crucible creates clusters and then gets out of the way. Each cluster's cloud
resources are described by Kubernetes resources that live **in that
cluster**, and the `crucible-operator` running there reconciles them. Git is
the source of truth, delivered by Argo CD on a hub and by argocd-agent on a
workload cluster.

![Hub and workload clusters](img/architecture.png)

## Two kinds of cluster

| | Hub | Workload |
| --- | --- | --- |
| Runs | pivot (Gitea, Argo CD), the argocd-agent principal, crucible-operator | argocd-agent, crucible-operator, workloads |
| Bootstrapped by | `crucible bootstrap`, run by a person from outside | a **seed** the hub launches in the workload's cloud account |
| Its own resources come from | the hub's `infra` repo, through Argo CD | the hub's `infra` repo, through argocd-agent |
| Credentials after bootstrap | its own Identity (workload identity) | its own Identity (workload identity) |

The Cluster's `spec.role` says which one it is.

## Bootstrap once, then hand over

Nothing can create a cluster from inside that cluster, so bootstrap is always
done from outside, once. Then the cluster takes over:

1. **Create.** Something with the account's credentials calls the cloud's Go
   SDK through crucible's provider for that cloud: Network, then Cluster, then
   Identities, then NodePools, each Ready before the next. Every resource is
   tagged `crucible.hyperspike.io/managed-by`.
2. **Install.** It installs crucible-operator on the new cluster (and
   argocd-agent on a workload cluster), then applies the cluster's own
   crucible resources to it.
3. **Adopt.** The cluster's crucible-operator observes each resource, finds
   the cloud resource by its tags, and adopts it instead of creating it
   again. From then on it reconciles drift with the cluster's own Identity.
4. **Own from git.** The same resources are in the hub's `infra` repo. Argo
   CD (or argocd-agent) syncs them, so a change is a commit.

For a hub, steps 1 and 2 are `crucible bootstrap` on your machine: see
[Bootstrapping a hub](hub-bootstrap.md). For a workload cluster, they are a
seed: see [Bootstrapping a workload cluster](workload-bootstrap.md).

Steps 1 to 3 are the same code in both places (`pkg/seed.Run` and
`pkg/provider`), and the operator's reconciler calls the same
`provider.Ensure`. A resource therefore looks the same to the cloud whether
the seed or the operator made it.

## Why seeds

A pull-based design means the hub must not push changes to workload clusters
or hold credentials for them. But a workload cluster can't create itself. The
seed closes that gap:

- On AWS the preferred seed is a **Lambda function installed in the workload
  account** ahead of time. The hub's ProviderConfig for that account can
  `lambda:InvokeFunction` on it and nothing else. The function's own role
  holds the rights to create the cluster, and its code is fixed, so the most a
  compromised hub can do is ask for a cluster that matches a spec. On GCP
  the same is a **Cloud Run job** in the workload project, which the hub
  can run, with its payload as an override, and watch, and nothing else.
  On Azure it is a **Container Apps job**. There the hub could also change
  the job's image, so the seed identity's scope is what bounds it.
- The alternative is an **instance from the crucible seed AMI**, which runs
  `crucible seed` once and is terminated. Launching an instance with a role
  needs `iam:PassRole`, which would give the hub that role's power. On AWS
  the hub can only assume a launcher role in the workload account whose
  policy pins the seed AMIs, instance profile, subnet and security group,
  and the seed AMI never runs its user data, so the hub still can only ask
  for a cluster; see [AWS](aws.md#the-seed-instance). Elsewhere, prefer the
  function wherever the cloud has one. DigitalOcean Functions can't hold
  a seed: a function runs for at most 15 minutes, which a DOKS cluster and
  its install often outlast, it can't run a container image, and its built
  package is capped at 48 MB, half the size of `crucible`. Its token scopes
  also cover a whole team, so a function wouldn't narrow what the seed can
  do. There the seed is an instance, and the token the hub launches it
  with can change anything in that team. Each cluster still gets a token of its own, which
  the seed writes into it, so one cluster's token can be revoked without
  breaking the others.
- The seed returns once everything it installed is running, the
  workload's argocd-agent included, pointed at the hub's principal with a
  certificate from the hub's CA. The hub then cleans the seed up and marks
  the `Seed` Complete. The agent's private key crosses the cloud's invoke
  API sealed to the seed's own key; see
  [Agent credentials](workload-bootstrap.md#agent-credentials).

Running a seed twice is safe: every step goes through `Ensure`, which adopts
what an earlier run made.

## Why not Cluster API, Crossplane or Terraform

- **Cluster API** manages workload clusters from a management cluster (push),
  and its MachineDeployments and managed node groups fight Karpenter for
  nodes. Provider support for managed control planes also varies a lot across
  the five target clouds.
- **Crossplane** and **OpenTofu** could reconcile the same resources, but
  each adds a large system, its own state or package model, and a
  second language for the parts that matter. crucible's scope is small (a
  network, a control plane, a system pool, a few identities), and the Go SDKs
  cover it directly.

## Who owns nodes

A `NodePool` is for system nodes only: enough to run crucible-operator,
Argo CD or argocd-agent, and Karpenter. Every other node belongs to Karpenter
(EKS, and AKS through Node Auto Provisioning), GKE's node
auto-provisioning, or the provider's autoscaler.
crucible never creates or deletes those nodes.

## Deleting

`deletionPolicy` defaults to `Orphan`. A cluster reconciles its own `Cluster`,
so pruning that object from git must not delete the cluster it runs on.
Tearing down a workload cluster will be an explicit operation (see open
questions).

## Status

Done:

- The `crucible.hyperspike.io/v1alpha1` API: ProviderConfig, Network,
  Cluster, NodePool, Identity, Seed.
- The generic reconciler for managed kinds: dependencies, Ensure,
  conditions, finalizers and deletion policy.
- `seed.Run`, the bundle parser, and `KubeInstaller`.
- The hub's Seed controller and the `Launcher` interface.
- The CLI: `crucible bootstrap` and `crucible seed`.
- The Fake provider and an in-process launcher, which the tests use to run
  the whole flow (create, adopt, delete, seed lifecycle).
- The AWS provider: VPC, EKS without add-ons, managed node groups, IAM with
  Pod Identity, and Karpenter's AWS resources. See [AWS](aws.md).
- The GCP provider: VPC with Cloud NAT, regional GKE with private nodes,
  node pools, and project roles for Workload Identity principals. See
  [Google Cloud](gcp.md).
- The Azure provider: VNet with a NAT gateway, AKS with Entra ID only and
  Azure CNI Overlay, system agent pools, and managed identities federated
  with ServiceAccounts. See [Azure](azure.md).
- The DigitalOcean provider: a VPC with a NAT gateway, DOKS with an HA
  control plane and isolated workers, and node pools. Each cluster gets an
  API token of its own, which the seed writes into it. See
  [DigitalOcean](digitalocean.md).
- The AWS seed function: the seed image serves Lambda invocations, and the
  hub invokes it until the seed is done, past Lambda's 15-minute limit. See
  [AWS](aws.md#the-seed-function).
- The GCP seed job: the seed image runs as a Cloud Run job, which the hub
  runs once per seed with the payload as an override. See
  [Google Cloud](gcp.md#the-seed-job).
- The GCP seed instance: `crucible account init` makes a stopped VM from a
  seed image; the hub writes the payload to a secret and starts it, and it
  runs the seed and powers off. See
  [Google Cloud](gcp.md#the-seed-instance).
- The Azure seed job: the seed image runs as a Container Apps job, which the
  hub starts once per seed with the payload in its environment. See
  [Azure](azure.md#the-seed-job).
- The AWS seed instance: an EC2 instance from the seed AMI, launched
  through a launcher role that can launch only the seed, for seeds that
  outgrow Lambda. See [AWS](aws.md#the-seed-instance).
- The DigitalOcean seed Droplet: the hub creates a Droplet from the seed
  image with the payload and the cluster's own token in its user data, and
  deletes it once the seed has succeeded. See
  [DigitalOcean](digitalocean.md#the-seed-droplet).
- Add-ons: the seed applies what a cluster needs before crucible-operator
  can run. On EKS that is Cilium in ENI mode without kube-proxy, CoreDNS,
  the EKS Pod Identity agent, and Karpenter for a Cluster with
  `aws.karpenter`. See [AWS](aws.md#installing-what-eks-would-have).
- Agent credentials: the hub issues each workload's argocd-agent a client
  certificate from its argocd-agent CA and seals the key to the seed. The
  seed points the agent at the hub and waits for it to run. See
  [Agent credentials](workload-bootstrap.md#agent-credentials).
- Packaging: `make seed-manifests` renders crucible-operator, argocd-agent
  (with the Argo CD it drives) for each agent mode, and the add-ons from
  pinned upstream versions, and the seed image carries them. A tag `v*`
  publishes both images, `install.yaml`, the seed's manifests and the CLI.
- Agent certificate renewal: thirty days before a workload agent's
  certificate expires, or when asked, the hub launches the seed again to
  deliver a new one and restart the agent. See
  [Renewing the agent's certificate](workload-bootstrap.md#renewing-the-agents-certificate).
- `crucible account init`: the seed function or job, its identity, its key,
  and the hub's launch-only permission, on AWS, GCP and Azure. See
  [AWS](aws.md#installing-it-in-a-workload-account),
  [GCP](gcp.md#installing-it-in-a-workload-project) and
  [Azure](azure.md#installing-it-in-a-workload-subscription).

Next:

- [ ] A pivot component that installs crucible-operator on the hub, and
  sets up the principal for crucible's agents.

Not supported:

- **Linode.** Standard LKE clusters can't join a VPC; only LKE Enterprise
  can, at a per-cluster fee, through a beta API. Linode comes back once
  crucible can run self-hosted control planes, which don't need LKE.

## Open questions

- **Agent mode.** `Cluster.spec.hub.mode` defaults to Autonomous, which keeps
  a compromised hub from changing workloads. Managed is simpler. This should
  be checked against argocd-agent's current upstream state before it is
  relied on.
- **Teardown.** How a workload cluster is destroyed: a `Seed` with a destroy
  action, or a CLI command run with the account's credentials.
- **Self-managed clusters and kine.** Clusters on machines no cloud runs a
  control plane for (Hetzner, bare metal), optionally backed by kine
  (pivot#209, section 4), will use a kubeadm-based distribution of crucible's
  own, starting with bare metal. See
  [Self-managed clusters](self-managed.md).
