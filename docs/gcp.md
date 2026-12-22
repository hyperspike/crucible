# Google Cloud

The GCP provider (`pkg/provider/gcp`) builds a cluster from a custom-mode VPC
network with Cloud NAT, a regional GKE Standard cluster with private nodes,
GKE node pools for system nodes, and project roles granted to Kubernetes
ServiceAccounts through Workload Identity Federation for GKE. Three choices
shape it:

- **crucible owns the Kubernetes version.** Clusters are in no release
  channel and node auto-upgrade is off. Changing a Cluster's `version`
  upgrades the control plane, then every NodePool follows it.
- **No Google service accounts for workloads, unless they need one.** An
  Identity grants roles directly to the ServiceAccount's federated
  principal. As with EKS Pod Identity, nothing is annotated in the cluster.
  For the few Google APIs that don't accept federated principals, an
  Identity can have a Google service account its ServiceAccount
  impersonates instead.
- **Nodes run with least privilege.** Each Cluster gets a service account for
  its nodes, never the Compute Engine default service account, which is
  Editor on the project.

## What crucible creates

| Kind | Google Cloud resources |
| --- | --- |
| `Network` | A custom-mode VPC network, one subnet in the region with secondary ranges for pods and Services and Private Google Access on, and a Cloud Router with Cloud NAT. |
| `Cluster` | A regional GKE Standard cluster in the Network's subnet: private nodes, Dataplane V2, Workload Identity, no release channel, and node auto-provisioning if `gcp.nodeAutoprovisioning` is set. Also the service account its nodes run as, with `roles/container.defaultNodeServiceAccount` and `roles/artifactregistry.reader`. |
| `NodePool` | A GKE node pool in every zone of the cluster, autoscaled by GKE between `minSize` and `maxSize` in total, running as the Cluster's node service account, with auto-repair on and auto-upgrade off. |
| `Identity` | `spec.gcp.roles`, granted on the project to the ServiceAccount's principal; or, with `spec.gcp.googleServiceAccount`, a Google service account holding those roles, which only the ServiceAccount may impersonate. |

A GCP network is global and its subnet spans every zone in the region, so a
Network's `zones` has no effect.

The subnet's ranges come from the Network's `cidr`. Pods get the upper half,
because GKE gives each node a /24 of it. Nodes get the first sixteenth and
Services the second. A `/16` gives nodes a `/20`, Services a `/20` and pods a
`/17`, enough for 128 nodes. The range must be a `/20` or larger.

GKE always installs its own CNI (Dataplane V2), DNS and metadata server.
Unlike crucible's EKS clusters, a GKE cluster needs nothing installed before
its nodes are Ready or before crucible-operator can get credentials.

### Names, labels and ownership

Every resource has a fixed name. crucible looks it up by that name and
refuses it unless it is marked as crucible's, for this object:

| Resource | Name | Marked by |
| --- | --- | --- |
| VPC network and subnet | the Network's name | description |
| Cloud Router | `<network>-nat` (its NAT config is `crucible-nat`) | description |
| GKE cluster | the Cluster's name | labels |
| node service account | `crucible-<cluster>-nodes` | description |
| an Identity's Google service account | `crucible-id-<identity>` | description |
| node pool | the NodePool's name | node labels (`resourceLabels`) |

GCP labels can't hold `.` or `/`, so on GKE resources the crucible tags become
`crucible-managed-by: crucible`, `crucible-cluster: <cluster>` and
`crucible-resource: <kind>-<name>`, such as `nodepool-system`. Networks,
subnets, routers and service accounts have no labels, so crucible writes its
tags into their description, where they can't be changed later:

```text
Managed by crucible. crucible.hyperspike.io/managed-by=crucible crucible.hyperspike.io/resource=Network/main
```

GKE cluster and node pool names must be at most 40 lowercase letters, digits
and hyphens, starting with a letter. crucible uses the object's name as is
and reports a name that doesn't fit, rather than rewriting it. Other names
that don't fit are shortened, with a hash added.

### Drift

crucible owns the project roles of the members it manages: a Cluster's node
service account, an Identity's principal and an Identity's Google service
account. It also owns who may impersonate an Identity's Google service
account (`roles/iam.workloadIdentityUser` on it): only its ServiceAccount. A role granted to one of them
by hand is removed on the next reconcile. Conditional bindings are left
alone, as are other members of the same roles.

A NodePool's current size is not drift: within `minSize` and `maxSize` it
belongs to GKE's autoscaler. Its machine type, labels and bounds are updated
in place. A machine type change replaces the nodes, one surge node at a time.

Some changes can't be applied in place, and are reported in the Synced
condition instead:

- a Network's `cidr`. Create a new Network.
- a Cluster's `version` backwards, or by more than one minor release. GKE
  upgrades one minor release at a time and never downgrades. If GKE upgrades
  a control plane at the end of its version's support, the Cluster reports
  the newer version until `version` is updated to match.

GKE runs one operation at a time on a cluster. crucible makes one change per
reconcile and waits while the cluster or node pool isn't `RUNNING`.

## Node auto-provisioning

There is no Karpenter on GCP: GKE's cluster autoscaler does its job. Each
NodePool scales between `minSize` and `maxSize`, and with node
auto-provisioning the autoscaler also creates node pools of its own, of
whatever machine type fits pods that no NodePool can take, and deletes them
once they're empty:

```yaml
apiVersion: crucible.hyperspike.io/v1alpha1
kind: Cluster
metadata:
  name: prod
spec:
  # ...
  gcp:
    nodeAutoprovisioning:
      maxCPU: 256
      maxMemoryGB: 1024
```

`maxCPU` and `maxMemoryGB` bound the whole cluster, NodePools' nodes
included: once they're reached, neither auto-provisioning nor a NodePool's
autoscaler adds nodes. Auto-provisioned node pools:

- run as the Cluster's node service account, never the Compute Engine
  default service account;
- have private nodes, in every zone of the cluster;
- have auto-repair on and, unlike NodePools, auto-upgrade on. crucible
  doesn't manage them, so nothing else would take them to a new version;
  in a cluster with no release channel, GKE upgrades them to the control
  plane's version, which is `version`.

They aren't NodePool objects, and crucible leaves them to GKE. Changing the
limits is done in place. Removing `nodeAutoprovisioning` stops GKE making
more, but leaves the pools it already made; delete those by hand if they
should go. A change made to the autoscaler by hand, such as pointing
auto-provisioned pools at another service account, is undone on the next
reconcile.

## Identities

An Identity on GCP binds roles to the ServiceAccount's principal in the
project's Workload Identity pool:

```text
principal://iam.googleapis.com/projects/PROJECT_NUMBER/locations/global/workloadIdentityPools/PROJECT_ID.svc.id.goog/subject/ns/NAMESPACE/sa/NAME
```

```yaml
apiVersion: crucible.hyperspike.io/v1alpha1
kind: Identity
metadata:
  name: external-dns
spec:
  # ...
  clusterRef:
    name: hub
  serviceAccount:
    namespace: kube-system
    name: external-dns
  gcp:
    roles: [roles/dns.admin]
```

Pods using that ServiceAccount get credentials from the GKE metadata server
with no further setup. The principal is in `status.principal`.

Two consequences follow:

- **Give each cluster its own project.** The pool is shared by every cluster
  in the project, so `kube-system/external-dns` is the same principal in all
  of them. An Identity in one cluster grants its roles to that ServiceAccount
  in every cluster in the project, and two clusters' Identities for it would
  fight over its roles.
- **A few Google APIs don't accept federated principals.** Google keeps a
  list of the exceptions. A workload that needs one of them needs a Google
  service account; see below.

An Identity on GCP must list at least one role, and its Cluster must exist
with Workload Identity on.

### A Google service account

With `googleServiceAccount: true`, crucible makes a Google service account
for the Identity, `crucible-id-<identity>`, and grants `roles` to it instead
of to the principal:

```yaml
  gcp:
    roles: [roles/dns.admin]
    googleServiceAccount: true
```

The ServiceAccount, and nothing else, gets `roles/iam.workloadIdentityUser`
on that account, as the member
`serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/NAME]`. crucible annotates
the ServiceAccount with `iam.gke.io/gcp-service-account: <email>`, so GKE's
metadata server hands its pods the Google service account's credentials.
`status.principal` is the account's email. The principal keeps no roles of
its own.

The pool is still shared by the project's clusters, so the same
ServiceAccount in another cluster in the project can impersonate the account
too: the advice to give each cluster its own project stands.

Setting `googleServiceAccount` back to `false` grants the roles to the
principal again and deletes the account. The annotation stays on the
ServiceAccount, where it would point pods at an account that's gone:
remove it by hand. crucible-operator's `roles/iam.serviceAccountAdmin`
covers making these accounts and setting who may impersonate them.

## Credentials

The provider uses Application Default Credentials, which cover both sources
GCP supports:

- `Environment`: `gcloud auth application-default login`,
  `GOOGLE_APPLICATION_CREDENTIALS`, or the service account a Cloud Run job
  runs as. Used by `crucible bootstrap` and seeds.
- `WorkloadIdentity`: the GKE metadata server. Used by crucible-operator once
  a cluster manages itself.

`Secret` is refused: a service account key is the kind of long-lived
credential crucible avoids. The provider reads `spec.gcp.project` when it
starts, which checks that the credentials can see the project.

`Kubeconfig` hands the seed the caller's own OAuth access token, which lasts
an hour at most. GKE authorizes it through IAM, so the seed needs
`roles/container.admin`, which it has anyway to create the cluster. Nothing
long-lived is written down.

crucible-operator needs these roles on its own project:

| Role | For |
| --- | --- |
| `roles/container.admin` | clusters and node pools |
| `roles/compute.networkAdmin` | networks, subnets and routers |
| `roles/iam.serviceAccountAdmin` | the node service account |
| `roles/iam.serviceAccountUser` | creating node pools that run as it |
| `roles/resourcemanager.projectIamAdmin` | granting Identities their roles |

`roles/resourcemanager.projectIamAdmin` can grant any role, so whoever holds
it effectively owns the project. That's the other reason for each cluster to
have a project of its own. [`examples/hub-gcp/hub.yaml`](../examples/hub-gcp/hub.yaml)
grants all five to crucible-operator's Identity.

## The seed job

On GCP a hub bootstraps a workload cluster by running a Cloud Run job
installed in the workload project (`method: Function`). The job runs the
seed image (`make seed-image`), which is `crucible seed` plus what it
installs: crucible-operator and argocd-agent. Its service account
holds the rights to create the cluster. The hub's identity can only run the
job and read its executions.

### Installing it in a workload project

Enable the Cloud Run Admin and Secret Manager APIs in the workload project,
push the seed image to Artifact Registry there, then, with credentials that
own the project:

```sh
HUB=principal://iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/example-hub.svc.id.goog/subject/ns/crucible-system/sa/crucible-controller-manager
crucible account init gcp --project example-prod --region us-central1 \
  --image us-central1-docker.pkg.dev/example-prod/crucible/seed:v0.1.1 \
  --hub-principal "$HUB"
```

`--hub-principal` is the hub's crucible-operator, whose Workload Identity
principal is in the hub's project (`example-hub`, number `123456789012`).
`account init` creates, or brings in line:

- the service account `crucible-seed`, with the five roles in the table
  above on the project. It creates crucible-operator's Identity, so it
  needs everything crucible-operator does;
- the secret `crucible-seed-key` in Secret Manager, holding the seed's
  private key, which only that service account can read. The hub seals the
  workload's argocd-agent key to its public half;
- the Cloud Run job `crucible-seed`, running the image as that service
  account, with the key in `CRUCIBLE_SEED_KEY`, one task, one retry and a
  two-hour timeout. A retry is safe, because the seed adopts what the
  failed attempt made, but each one restarts the wait for the cluster, so
  retries are few;
- two roles on the job for the hub, and for no one else:
  `roles/run.jobsExecutorWithOverrides` to run it with the payload, and
  `roles/run.viewer` to read its executions, which the first role can't.

It prints the job's name and the seed's public key for each Seed. Run it
again to change the image or the hub: it keeps the seed key, so existing
Seeds keep working. It won't adopt a service account, secret or job of
that name that it didn't make.

The hub's roles are on the job, not the project, so the hub can't run
anything else there, nor change the job. For tighter still, a custom role
with only `run.jobs.run`, `run.jobs.runWithOverrides` and
`run.executions.get` does the same; grant it by hand instead.

### On the hub

The hub's ProviderConfig for the workload project names that project, and
uses the hub's own identity (`WorkloadIdentity`, the default). The launcher
checks that the job is in `spec.gcp.project`. `spec.function` is the job's
name in the ProviderConfig's region, or its full name,
`projects/<project>/locations/<region>/jobs/<job>`. `spec.publicKey` is the
public key `account init` printed. See
[`examples/workload-gcp/`](../examples/workload-gcp/).

### How a seed runs

The hub runs the job once, overriding four things: the payload, in the
`CRUCIBLE_SEED_PAYLOAD` environment variable; the Seed's UID, in
`CRUCIBLE_SEED_UID`; one task; and a task timeout of two hours. A Cloud Run task can run far longer than a GKE cluster takes to
create, so unlike Lambda on AWS, one execution carries the whole seed.

The Seed's `status.launchID` is the execution's full name, and the hub polls
that execution until it completes. If it fails, the Seed is `Failed` with
the execution's error and a link to its logs. If the hub's crucible-operator
restarts meanwhile, it carries on polling the same execution. Before
running the job, the hub looks for an execution carrying the Seed's UID and
adopts it, so launching twice starts one execution. Only if the execution is
gone does the hub run the job again.

The payload is the workload cluster's own manifests and its argocd-agent's
certificate, with the agent's private key sealed to the seed's key. Anyone
who can read the job's executions can read the payload, but only the job,
which reads `CRUCIBLE_SEED_KEY` from Secret Manager, can open the key. Cloud Run
caps an environment variable at 32 KB, which is plenty for one cluster's
manifests; a Seed whose payload is larger fails to launch and says so.

## Creating a cluster

GKE won't create a Standard cluster without a node pool, so crucible creates
the cluster with a one-node `crucible-bootstrap` pool per zone of `e2-small`
machines, and deletes it once the cluster is `RUNNING`. The Cluster is Ready
once that pool is gone, and NodePools are created after that. A pool named
`crucible-bootstrap` that crucible didn't label as its bootstrap pool is left
alone.

A new node pool starts with the same number of nodes in each of the cluster's
zones: enough for `minSize`, and at least one. A regional cluster has three
zones, so `maxSize` must be at least three.

With `endpointAccess: Private` the control plane has no public endpoint, and
the seed must run inside the VPC to reach it. The seed job can't, because the
seed makes the VPC, so a seeded cluster can't be `Private` yet. GKE clusters always have a
private endpoint, so `Public` and `PublicAndPrivate` are the same.

## Deleting

With `deletionPolicy: Delete`:

- a NodePool's node pool is deleted, its nodes drained by GKE;
- a Cluster's GKE cluster is deleted, with any node pools it still has, then
  its node service account and that account's roles;
- an Identity's roles are removed from its principal, and its Google
  service account, if it has one, is deleted with its roles;
- a Network's router, subnet and network are deleted, in that order.
  Firewall rules or load balancers left in the network block this, and the
  error says so.

## Not yet

- `method: Instance`: a Compute Engine VM from a seed image. Only `Function`
  is supported.
- Seeding a cluster with `endpointAccess: Private`.
