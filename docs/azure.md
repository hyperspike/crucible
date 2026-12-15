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

## The seed job

On Azure a hub bootstraps a workload cluster by starting a Container Apps
job installed in the workload subscription (`method: Function`). The job
runs the seed image (`make seed-image`), which is `crucible seed` plus the
crucible-operator and argocd-agent manifests it installs. Its managed
identity holds the rights to create the cluster. The hub's identity can only
read the job, start it and read its executions.

### Installing it in a workload subscription

`crucible account init` will do this; until then, by hand, in the workload
subscription. Here the job lives in resource group `crucible-seed`, and the
cluster gets `prod-eus2`:

1. Register `Microsoft.App`, create a Container Apps environment, and push
   the seed image to a container registry.
2. Create the cluster's resource group, and a user-assigned managed identity
   for the seed. Grant that identity the five roles in the table above on
   the cluster's resource group, since it creates crucible-operator's
   Identity and needs everything crucible-operator does. Also grant it
   `AcrPull` on the registry.
3. Make the seed's key with `crucible keygen --private-key-out seed.key`,
   which prints the public key for each Seed's `publicKey`. The hub seals
   the workload's argocd-agent key to it. The job keeps the private key as
   a Container Apps secret.
4. Create the job:

   ```sh
   SEED_ID=$(az identity show -g crucible-seed -n crucible-seed --query id -o tsv)
   SEED_CLIENT=$(az identity show -g crucible-seed -n crucible-seed --query clientId -o tsv)
   az containerapp job create --name crucible-seed --resource-group crucible-seed \
     --environment crucible-seed --trigger-type Manual \
     --replica-timeout 7200 --replica-retry-limit 1 --parallelism 1 --replica-completion-count 1 \
     --image example.azurecr.io/crucible/seed:latest \
     --registry-server example.azurecr.io --registry-identity "$SEED_ID" \
     --mi-user-assigned "$SEED_ID" \
     --secrets seed-key="$(cat seed.key)" \
     --env-vars AZURE_CLIENT_ID="$SEED_CLIENT" CRUCIBLE_SEED_KEY=secretref:seed-key \
     --cpu 0.5 --memory 1Gi
   rm seed.key
   ```

   `AZURE_CLIENT_ID` tells the seed which of the job's identities to use.
   Give the job one container and a manual trigger. Its replica timeout must
   be at least an hour, because Container Apps can't change it per execution.
   Two hours is a safe choice. A retry is safe, because the seed adopts what
   the failed attempt made. Each retry restarts the wait for the cluster,
   though, so keep retries few.
5. Let the hub start the job and watch it. Give the hub's crucible-operator
   (the managed identity `hub-crucible-operator` in the hub's resource
   group) a custom role with exactly these actions, assigned on the job:

   ```sh
   az role definition create --role-definition '{
     "Name": "crucible seed launcher",
     "Actions": ["Microsoft.App/jobs/read", "Microsoft.App/jobs/start/action", "Microsoft.App/jobs/executions/read"],
     "AssignableScopes": ["/subscriptions/<workload subscription>/resourceGroups/crucible-seed"]
   }'
   HUB=$(az identity show -g crucible -n hub-crucible-operator --query principalId -o tsv)
   az role assignment create --role "crucible seed launcher" --assignee-object-id "$HUB" \
     --assignee-principal-type ServicePrincipal \
     --scope "$(az containerapp job show -g crucible-seed -n crucible-seed --query id -o tsv)"
   ```

On Azure, unlike on GCP, the hub can start the job with a different image.
An execution's template carries its whole container, and Azure RBAC has no
action that allows only environment overrides. A compromised hub could
therefore run any code as the seed's identity. What bounds it is the
identity's own scope, so grant the seed's roles on the cluster's resource
group and nowhere wider. For the same reason the seed's key doesn't keep a
compromised hub from the agent's key here: code it runs as the job can read
the job's secrets. It still keeps the key out of the execution's record. The
hub can read the job's plain environment variables, so keep secrets out of
those.

### On the hub

The hub's ProviderConfig for the workload subscription names that
subscription and its tenant, and uses the hub's own identity
(`WorkloadIdentity`, the default). Its `resourceGroup` is where a job named
without a group is found. The launcher checks that the job is in
`spec.azure.subscriptionID`. `spec.function` is the job's name, or its
resource ID,
`/subscriptions/<subscription>/resourceGroups/<group>/providers/Microsoft.App/jobs/<job>`.
`spec.publicKey` is the public key from step 3. See
[`examples/workload-azure/`](../examples/workload-azure/).

### How a seed runs

Before starting, the hub reads the job and checks it can carry a seed: a
manual trigger, one replica, one container, and a replica timeout of at least
an hour. It then starts the job once, with the job's own container plus two
environment variables: the payload, in `CRUCIBLE_SEED_PAYLOAD`, and the
Seed's UID, in `CRUCIBLE_SEED_UID`. One execution carries the whole seed.

The Seed's `status.launchID` is the execution's resource ID, and the hub
polls that execution until it ends. If it fails or is stopped, the Seed is
`Failed`. Container Apps keeps no error on the execution, so look in the
environment's Log Analytics workspace for the seed's output. If the hub's
crucible-operator restarts meanwhile, it carries on polling the same
execution. Before starting the job, the hub looks for an execution carrying
the Seed's UID and adopts it, so launching twice starts one execution. Only
if the execution is gone (Azure keeps a job's recent executions) does the
hub start the job again.

The payload is the workload cluster's own manifests and its argocd-agent's
certificate, with the agent's private key sealed to the seed's key. Anyone
who can read the job's executions can read the payload, but not open the
key.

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

- Node Auto Provisioning (AKS's Karpenter) for workload nodes.
- Zones: agent pools aren't pinned to availability zones, and the NAT gateway
  is regional rather than zone-redundant.
