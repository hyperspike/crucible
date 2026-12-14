# Google Cloud

The GCP provider (`pkg/provider/gcp`) builds a cluster from a custom-mode VPC
network with Cloud NAT, a regional GKE Standard cluster with private nodes,
GKE node pools for system nodes, and project roles granted to Kubernetes
ServiceAccounts through Workload Identity Federation for GKE. Three choices
shape it:

- **crucible owns the Kubernetes version.** Clusters are in no release
  channel and node auto-upgrade is off. Changing a Cluster's `version`
  upgrades the control plane, then every NodePool follows it.
- **No Google service accounts for workloads.** An Identity grants roles
  directly to the ServiceAccount's federated principal. As with EKS Pod
  Identity, nothing is annotated in the cluster.
- **Nodes run with least privilege.** Each Cluster gets a service account for
  its nodes, never the Compute Engine default service account, which is
  Editor on the project.

## What crucible creates

| Kind | Google Cloud resources |
| --- | --- |
| `Network` | A custom-mode VPC network, one subnet in the region with secondary ranges for pods and Services and Private Google Access on, and a Cloud Router with Cloud NAT. |
| `Cluster` | A regional GKE Standard cluster in the Network's subnet: private nodes, Dataplane V2, Workload Identity, no release channel. Also the service account its nodes run as, with `roles/container.defaultNodeServiceAccount` and `roles/artifactregistry.reader`. |
| `NodePool` | A GKE node pool in every zone of the cluster, autoscaled by GKE between `minSize` and `maxSize` in total, running as the Cluster's node service account, with auto-repair on and auto-upgrade off. |
| `Identity` | `spec.gcp.roles`, granted on the project to the ServiceAccount's principal. |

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
service account and an Identity's principal. A role granted to one of them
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
  service account, which crucible doesn't make yet.

An Identity on GCP must list at least one role, and its Cluster must exist
with Workload Identity on.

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
the seed must run inside the VPC to reach it. GKE clusters always have a
private endpoint, so `Public` and `PublicAndPrivate` are the same.

## Deleting

With `deletionPolicy: Delete`:

- a NodePool's node pool is deleted, its nodes drained by GKE;
- a Cluster's GKE cluster is deleted, with any node pools it still has, then
  its node service account and that account's roles;
- a Network's router, subnet and network are deleted, in that order.
  Firewall rules or load balancers left in the network block this, and the
  error says so.

## Not yet

- The seed launcher: a Cloud Run job around `seed.Run`, and the seed image.
- Workload nodes beyond GKE's own autoscaler. There is no Karpenter on GCP
  to set up; node auto-provisioning isn't configured.
- A Google service account for workloads whose APIs don't accept federated
  principals.
