# Azure

The Azure provider (`pkg/provider/azure`) builds a cluster from a virtual
network with a NAT gateway, an AKS cluster with Azure CNI Overlay and Cilium,
AKS agent pools for system nodes, and user-assigned managed identities
federated with Kubernetes ServiceAccounts through Azure workload identity.
Three choices shape it:

- **crucible owns the Kubernetes version.** Clusters have no automatic
  upgrade channel. Changing a Cluster's `version` upgrades the control plane,
  then every NodePool follows it. AKS still patches node images (the
  `NodeImage` channel), which never changes the Kubernetes version.
- **Entra ID is the only way in.** Local accounts are off and Kubernetes
  authorization is Azure RBAC, so no admin certificate exists to leak.
- **One managed identity per Identity.** Each is trusted only for its
  ServiceAccount's tokens from its own cluster's OIDC issuer. Unlike GKE, a
  ServiceAccount in another cluster can't use it.

## What crucible creates

Everything is in the ProviderConfig's `resourceGroup`. crucible creates the
group, in the ProviderConfig's region, if it doesn't exist, and never deletes
it.

| Kind | Azure resources |
| --- | --- |
| `Network` | A virtual network with one subnet, `nodes`, whose default outbound access is off; a Standard NAT gateway with a static public IP, attached to the subnet. |
| `Cluster` | An AKS cluster (Standard tier) in the Network's subnet: Azure CNI Overlay with the Cilium dataplane and network policy, Entra ID with Azure RBAC and no local accounts, the OIDC issuer and workload identity, outbound through the NAT gateway, no upgrade channel. Also the user-assigned managed identity its control plane runs as, with Network Contributor on the virtual network. |
| `NodePool` | An AKS system agent pool in the cluster's subnet, autoscaled by AKS between `minSize` and `maxSize`. |
| `Identity` | A user-assigned managed identity, a federated credential for the ServiceAccount on the cluster's OIDC issuer, and `spec.azure.roleAssignments`. |

The subnet is the lower half of the Network's `cidr`. With Azure CNI Overlay,
pods and Services take addresses from outside the network, so nodes need far
less than the whole range, and the upper half is left for whatever joins the
network later, such as private endpoints. A `/16` gives nodes a `/17`. The
range must be a `/24` or larger.

Pods and Services get their addresses from a Cluster's `spec.azure`:

```yaml
spec:
  azure:
    podCIDR: 10.244.0.0/16      # the default; each node takes a /24
    serviceCIDR: 10.245.0.0/16  # the default; DNS is its tenth address
```

Neither may overlap the Network's `cidr` or each other, and neither can
change once the cluster exists.

A virtual network's subnets span every zone in its region, so a Network's
`zones` has no effect. Agent pools aren't pinned to zones yet.

### Names, tags and ownership

Every resource has a fixed name. crucible looks it up by that name and
refuses it unless its tags say crucible made it for this object:

| Resource | Name |
| --- | --- |
| virtual network | the Network's name; its subnet is `nodes` |
| NAT gateway and its public IP | `<network>-nat`, `<network>-nat-ip` |
| AKS cluster | the Cluster's name |
| control plane identity | `<cluster>-control-plane` |
| agent pool | the NodePool's name |
| an Identity's managed identity | `<cluster>-<identity>` |

Azure tag names can't hold `/`, so the crucible tags become
`crucible-managed-by: crucible`, `crucible-cluster: <cluster>` and
`crucible-resource: <kind>/<name>`, such as `NodePool/system`. The subnet has
no tags of its own: it is crucible's if its virtual network is. A managed
identity's federated credential and role assignments are crucible's if the
identity is.

AKS cluster names must be at most 63 lowercase letters, digits and hyphens.
Agent pool names must be at most 12 lowercase letters and digits, starting
with a letter, so a NodePool called `system-v2` can't be used on Azure;
`bootstrap` is reserved. crucible uses these names as they are and reports a
name that doesn't fit, rather than rewriting it. Other names that don't fit
are shortened, with a hash added.

### Drift

crucible owns the role assignments of the managed identities it makes: a
Cluster's control plane identity and each Identity's. An assignment made to
one of them by hand is removed on the next reconcile. crucible looks for
assignments at, above and below its resource group and the scopes it grants,
not across the whole subscription, so one made in an unrelated resource group
isn't seen.

A NodePool's current size is not drift: within `minSize` and `maxSize` it
belongs to the AKS autoscaler. Its labels and bounds are updated in place.

Some changes can't be applied in place, and are reported in the Synced
condition instead:

- a Network's `cidr`. Create a new Network.
- a Cluster's `endpointAccess` between `Private` and the others, or its
  `spec.azure` ranges. Create a new Cluster.
- a Cluster's `version` backwards, or by more than one minor release. AKS
  upgrades one minor release at a time and never downgrades.
- a NodePool's `instanceType`. Create a new NodePool, wait for it to be
  Ready, then delete the old one.

AKS runs one operation at a time on a cluster. crucible makes one change per
reconcile, waits while the cluster or agent pool is busy, and puts a cluster
or agent pool whose last operation failed again as it is, which makes AKS
retry it.

## Identities

An Identity on Azure is a user-assigned managed identity that trusts one
ServiceAccount:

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
  azure:
    roleAssignments:
      - role: DNS Zone Contributor
        scope: /subscriptions/.../resourceGroups/dns/providers/Microsoft.Network/dnsZones/example.com
```

`role` is a role's name, its GUID, or its full role definition ID. `scope`
defaults to the ProviderConfig's resource group, and must be in the same
subscription. An Identity with no role assignments is allowed: Key Vault, a
database or a storage account may trust the managed identity directly.

Azure workload identity finds a pod's identity through its ServiceAccount, so
the ServiceAccount needs the managed identity's client ID:

```yaml
metadata:
  annotations:
    azure.workload.identity/client-id: <status.principal>
    azure.workload.identity/tenant-id: <the tenant>
```

and its pods need the label `azure.workload.identity/use: "true"`. The
Identity reports these annotations in `status.serviceAccountAnnotations`, and
crucible adds them to the ServiceAccount:

- the seed annotates crucible-operator's ServiceAccount before applying it,
  so the operator's first pod already has its credentials, and annotates any
  other Identity's ServiceAccount that exists by the end of the install;
- crucible-operator annotates an Identity's ServiceAccount whenever it
  reconciles the Identity. A ServiceAccount that doesn't exist yet is
  annotated at the first reconcile after it does, within the resync interval
  (10 minutes).

crucible-operator's own pods carry the label in its install manifests. Other
workloads need it in their own.

## Credentials

The provider authenticates with azidentity:

- `Environment`: the default credential chain: `AZURE_CLIENT_ID` and friends,
  a managed identity, or `az login`. Used by `crucible bootstrap` and seeds.
- `WorkloadIdentity`: the ServiceAccount token AKS projects into
  crucible-operator's pod. Used by crucible-operator once a cluster manages
  itself.

`Secret` is refused: a client secret is the kind of long-lived credential
crucible avoids. The provider reads the resource group when it starts, which
checks that the credentials reach the subscription; the group itself may not
exist yet.

`Kubeconfig` hands the seed the caller's own Entra token for AKS, which lasts
about an hour. Local accounts are off, so it first grants the caller "Azure
Kubernetes Service RBAC Cluster Admin" on the cluster, then waits (up to ten
minutes) for the API server to honour it. That role assignment stays after
the seed finishes. The seed could grant it to itself anyway, since it can
create the cluster, but remove it if your seed's identity shouldn't keep it.

crucible-operator needs these roles on its resource group:

| Role | For |
| --- | --- |
| Azure Kubernetes Service Contributor Role | clusters and agent pools |
| Network Contributor | virtual networks, NAT gateways and public IPs |
| Managed Identity Contributor | managed identities and federated credentials |
| Managed Identity Operator | giving an AKS cluster its control plane identity |
| Role Based Access Control Administrator | granting role assignments |

Role Based Access Control Administrator can grant any role in the group, so
whoever holds it effectively owns the group: give each cluster a resource
group of its own. An Identity whose `scope` is outside the group needs
crucible-operator to hold Role Based Access Control Administrator there too.
[`examples/hub-azure/hub.yaml`](../examples/hub-azure/hub.yaml) grants all
five to crucible-operator's Identity.

## Creating a cluster

AKS won't create a cluster without a system agent pool, so crucible creates
it with a one-node `bootstrap` pool of `Standard_D2s_v5`, tainted
`CriticalAddonsOnly` so that only the cluster's add-ons run there. The
Cluster is Ready with that pool. NodePools are system pools; once one of
crucible's is ready, the Cluster's next reconcile deletes the bootstrap pool.
A pool named `bootstrap` that crucible didn't tag as its bootstrap pool is
left alone.

A NodePool needs a `minSize` of at least 1: AKS system pools can't scale to
zero.

With `endpointAccess: Private` the API server has only a private endpoint,
and the seed must run inside the virtual network (or one peered with it) to
reach it. `Public` and `PublicAndPrivate` are the same on Azure: a public API
server.

## Deleting

With `deletionPolicy: Delete`:

- a NodePool's agent pool is deleted, its nodes drained by AKS. AKS refuses
  to delete a cluster's last system pool, and the error says so;
- a Cluster's AKS cluster is deleted, with its agent pools and its node
  resource group, then its control plane identity and that identity's role
  assignments;
- a Network's virtual network is deleted, then its NAT gateway, then the
  public IP. Anything still in the subnet blocks this, and the error says so.

Deleting an Identity removes its role assignments, then the managed identity
with its federated credential.

## Not yet

- The seed launcher: a Container Apps job around `seed.Run`, and the seed
  image.
- Node Auto Provisioning (AKS's Karpenter) for workload nodes.
- Zones: agent pools aren't pinned to availability zones, and the NAT gateway
  is regional rather than zone-redundant.
