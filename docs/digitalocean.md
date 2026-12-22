# DigitalOcean

The DigitalOcean provider (`pkg/provider/digitalocean`) builds a cluster from
a VPC whose only way out is a VPC NAT gateway, a DigitalOcean Kubernetes
(DOKS) cluster with a highly available control plane and isolated workers,
and DOKS node pools for system nodes. Three things shape it:

- **Each cluster has its own API token.** DigitalOcean has no workload
  identity, so crucible-operator authenticates with a token read from a
  Secret. The seed writes the cluster's own token there; it is never the
  token the seed or the hub runs with. See [Credentials](#credentials).
- **crucible owns the Kubernetes version.** Automatic upgrades are off.
  Changing a Cluster's `version` upgrades the control plane, and DOKS
  replaces nodes with it.
- **VPCs can't be tagged.** A VPC carries crucible's ownership in its
  description instead, and a NAT gateway is crucible's when it serves the
  Network's VPC. Clusters and node pools carry tags.

## What crucible creates

| Kind | DigitalOcean resources |
| --- | --- |
| `Network` | A VPC with the Network's `cidr`, and a public VPC NAT gateway (size 1) that is the VPC's default gateway. |
| `Cluster` | A DOKS cluster in the Network's VPC: highly available control plane, isolated workers (no public addresses; out through the NAT gateway), automatic upgrades off, surge upgrades on. |
| `NodePool` | A DOKS node pool, autoscaled by DOKS between `minSize` and `maxSize`. |
| `Identity` | Nothing: an Identity is reported as unsupported (reason `UnsupportedKind`). |

Pods and Services get their addresses from ranges outside the VPC. Unset,
DOKS picks them (`10.244.0.0/16` for pods and `10.245.0.0/16` for Services,
at the time of writing); a Cluster's `spec.digitalOcean` picks them instead,
so they can't collide with other networks the cluster's pods reach, such as
another cluster's:

```yaml
spec:
  digitalOcean:
    podCIDR: 10.112.0.0/16
    serviceCIDR: 10.113.0.0/16
```

crucible refuses to create a cluster whose ranges overlap each other or the
Network's `cidr`, and says which; DOKS checks the rest, such as their sizes.
The cluster's `status.serviceCIDR` is the Service range it has, whoever
picked it. DOKS sets both when it creates the cluster, and can't change them.

A VPC is regional, so a Network's `zones` has no effect.

### Projects

Unless told otherwise, resources land in the team's default project. A
ProviderConfig can name a project, by name or ID, that it puts them in
instead:

```yaml
spec:
  provider: DigitalOcean
  digitalOcean:
    project: prod
```

The project must already exist: crucible never creates or deletes one. If
crucible can't find the project, or two projects have its name, nothing new
is made, and the error says why. With a project named:

- the DOKS cluster is moved into it as soon as it's created, and moved back
  if someone moves it out (this shows as drift until then);
- a Network's NAT gateway is made in it. A NAT gateway that was made before
  the project was named stays where it is;
- a seed Droplet goes in the project of the Seed's ProviderConfig, on the
  hub.

crucible doesn't assign VPCs to the project, because the VPC API has no
project to set, or the load balancers and volumes that a cluster's
workloads make, which crucible doesn't own. Taking a project out of a
ProviderConfig leaves everything where it is.

The API server is public: DOKS has no private endpoint, so a Cluster's
`endpointAccess` must be `Public`. Any other value is reported as
unsupported.

### Names, tags and ownership

| Resource | Name | How crucible knows it's its own |
| --- | --- | --- |
| VPC | the Network's name | its description holds `crucible.hyperspike.io/managed-by=crucible crucible.hyperspike.io/resource=Network/<name>` |
| NAT gateway | `<network>-nat` | it has that name and serves the Network's VPC |
| DOKS cluster | the Cluster's name | its tags |
| node pool | the NodePool's name | its tags |

DigitalOcean tags are letters, digits, `_`, `-` and `:`, so the crucible tags
become `crucible-managed-by:crucible`, `crucible-cluster:<cluster>` and
`crucible-resource:<kind>:<name>`, such as `crucible-resource:NodePool:system`.
A `.` in a name is written as `_`. DOKS passes a node pool's tags on to its
Droplets.

A VPC found by `status.externalID` must still have crucible's description,
and two VPCs in a region that both claim a Network are an error rather than
a guess. Leave the description alone: it is how a cluster's operator finds
the VPC its seed made.

DOKS cluster and node pool names must be at most 63 lowercase letters,
digits and hyphens, so a Cluster called `prod.use1` can't be used on
DigitalOcean; `bootstrap` is reserved for node pools. crucible uses these
names as they are and reports a name that doesn't fit, rather than rewriting
it.

### Drift

A NodePool's current size is not drift: within `minSize` and `maxSize` it
belongs to the DOKS autoscaler. Its labels and bounds are updated in place.
A Cluster that had automatic upgrades turned on, or its control plane made
not highly available, is put back.

Some changes can't be applied in place, and are reported in the Synced
condition instead:

- a Network's `cidr`. Create a new Network.
- a Cluster's `networkRef`, or isolated workers turned off behind crucible's
  back. Create a new Cluster.
- a Cluster's `spec.digitalOcean.podCIDR` or `serviceCIDR`, once the cluster
  exists. Set them back, or create a new Cluster. Setting one that was unset
  to the range DOKS picked is not a change.
- a Cluster's `version` backwards. DOKS never downgrades. Upgrading by more
  than one minor version works, a minor version per reconcile, because DOKS
  offers one at a time.
- a NodePool's `instanceType`. Create a new NodePool, wait for it to be
  Ready, then delete the old one.

DOKS runs one operation at a time on a cluster. crucible makes one change per
reconcile, and leaves a cluster or its node pools alone while it is
provisioning or upgrading. A degraded cluster is left to DOKS to repair.

## Credentials

The provider authenticates with an API token:

- `Environment`: `DIGITALOCEAN_ACCESS_TOKEN`, or else `DIGITALOCEAN_TOKEN`.
  Used by `crucible bootstrap`, and by `crucible seed` run by hand. A seed
  Droplet gets its token from the hub instead; see
  [The seed Droplet](#the-seed-droplet).
- `Secret`: the token in `credentials.secretRef`. Used by crucible-operator
  once a cluster manages itself.

`WorkloadIdentity` is refused, and the API server rejects a DigitalOcean
ProviderConfig without `credentials.source: Secret` (or `Environment`).

Make a token for each cluster. Give a hub's to `crucible bootstrap` with
`--cluster-token-file`, and a workload cluster's to its Seed as
`spec.clusterToken` (see [The seed Droplet](#the-seed-droplet)). The seed
writes it to the new cluster as the Secret `credentials.secretRef` names,
after installing crucible-operator and before applying the cluster's own
resources. It never goes in git, and the seed refuses to start without it
when the ProviderConfig reads a Secret, so a cluster never comes up unable
to reconcile itself:

```sh
export DIGITALOCEAN_ACCESS_TOKEN=...      # what the bootstrap runs with
crucible bootstrap -f examples/hub-digitalocean --cluster hub \
  --operator dist/install.yaml --cluster-token-file hub-token
```

DigitalOcean can't create tokens through its API, so you make each one
yourself, as a custom-scoped token with Kubernetes and VPC access (the
control panel adds the scopes those depend on), and project read and update
access if its ProviderConfig names a project. DigitalOcean's scopes cover
every resource of a kind in the team, not one cluster's, so a cluster's
token can reach other clusters in the same team. What a token of its own
gives you is revocation: you can revoke one cluster's token without breaking
the others. Give clusters that must not reach each other teams of their own.

`Kubeconfig` hands the seed credentials that DOKS issues for whoever owns
the seed's token. They expire after an hour, and nothing longer-lived is
written down.

## The seed Droplet

DigitalOcean has no seed function to install (see
[Architecture](architecture.md#why-seeds)), so a hub bootstraps a workload
cluster with a Droplet from the seed image (`method: Instance`). The Droplet
runs `crucible seed --droplet` once, which creates the cluster, installs
crucible-operator and argocd-agent, and hands the cluster its own resources.
The hub deletes the Droplet once the seed has succeeded.

### Building the seed image

The seed image is a snapshot of a Droplet holding `crucible`, what it
installs (`make seed-manifests` writes it to `dist/seed`: crucible-operator,
argocd-agent for each agent mode, and add-ons), and the systemd
unit [`hack/seed-droplet/crucible-seed.service`](../hack/seed-droplet/crucible-seed.service),
enabled. Any image with systemd will do. With `doctl`, in the region your
clusters will be in:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o crucible ./cmd/crucible
doctl compute droplet create crucible-seed-build --region nyc3 \
  --image ubuntu-24-04-x64 --size s-1vcpu-2gb --ssh-keys <key> --wait
# copy crucible, dist/seed and the unit to it, then as root:
#   install -m 0755 crucible /usr/local/bin/crucible
#   mkdir -p /etc/crucible && cp -r seed/. /etc/crucible/
#   install -m 0644 crucible-seed.service /etc/systemd/system/
#   systemctl enable crucible-seed
doctl compute droplet-action power-off <id> --wait
doctl compute droplet-action snapshot <id> --snapshot-name crucible-seed --wait
doctl compute droplet delete <id>
doctl compute snapshot list --resource droplet     # the image's ID
```

The unit exits at once on a Droplet without user data, such as the one the
image is built on. A snapshot is regional: transfer it to each region you
seed clusters in.

### On the hub

The Seed's ProviderConfig is the workload's team, with a token in a Secret
that can create, read and delete Droplets, read images and snapshots, create
and read tags, and create what the seed creates: Kubernetes clusters, VPCs
and NAT gateways. If either ProviderConfig names a project, the token also
needs to read and update projects. The ProviderConfig's `region` is where
the seed Droplet runs. The Seed names the seed image's ID (or a slug) as
`image`, and the cluster's own token as `clusterToken`:

```yaml
spec:
  providerConfigRef:
    name: prod-nyc3-seed
  method: Instance
  image: "123456789"
  clusterToken:
    name: prod-nyc3-token   # a Secret in the Seed's namespace
    key: token
```

See [`examples/workload-digitalocean/`](../examples/workload-digitalocean/).
The hub refuses a Seed without `clusterToken` when the cluster's
ProviderConfig reads its token from a Secret, and one with `clusterToken`
when it doesn't; either way the Seed stays `Pending` and says why.

### How a seed runs

The hub creates an `s-1vcpu-2gb` Droplet from `image`, tagged with the
Seed's UID, with its user data holding two things: the token the hub
launched it with, and the payload: the workload cluster's manifests, its own
token, and its argocd-agent's certificate and key. The seed creates the
cluster with the first, and writes the rest into the cluster. A seed Droplet
has no key of its own to seal the agent's key to, so the Seed has no
`publicKey` and the agent's key is in the user data as it is. It adds
nothing a holder of the hub's launch token couldn't do anyway: that token
can already change anything in the team. The
Seed's `status.launchID` is the Droplet's ID. Before creating a Droplet,
the hub looks for one tagged with the Seed's UID and adopts it, so launching
twice creates one Droplet; if the Droplet is gone, the hub creates another.

When the seed finishes, it tags its Droplet `crucible-seed-outcome:succeeded`
or `crucible-seed-outcome:failed`, which the hub polls for. A Droplet that
is off without an outcome, or has none two hours after it was created, has
failed. Rebooting a seed Droplet runs the seed again, which is safe,
unless it has already succeeded.

When the seed has failed, the hub marks the Seed `Failed` and leaves the
Droplet for you to look at: `journalctl -u crucible-seed` on it has the
seed's log. Delete it when you're done. Its user data holds the hub's token
and the agent's key for as long as it exists, readable from the Droplet's metadata service by
anything running on it. To retry, delete the Seed and create it again.

DigitalOcean takes at most 64 KiB of user data, which is plenty for one
cluster's manifests; a Seed whose payload is larger fails to launch and says
so.

## Creating a cluster

DOKS won't create a cluster without a node pool, so crucible creates it with
a one-node `bootstrap` pool of `s-2vcpu-4gb`, tainted `CriticalAddonsOnly`
so that only the cluster's add-ons run there. The Cluster is Ready with that
pool. Once a node pool of crucible's for the same Cluster has a node
running, the Cluster's next reconcile deletes the bootstrap pool. A pool
named `bootstrap` that crucible didn't tag as its bootstrap pool is left
alone.

DOKS requires isolated workers' VPC to have a NAT gateway when the cluster is
created. The Cluster waits for its Network to be Ready, which includes the
NAT gateway being active, so this holds.

## Deleting

With `deletionPolicy: Delete`:

- a NodePool's node pool is deleted, its nodes drained by DOKS. DOKS refuses
  to delete a cluster's last node pool, and the error says so;
- a Cluster's DOKS cluster is deleted with its nodes. Load balancers and
  volumes its workloads made are left, as DOKS does by default: they may
  hold data;
- a Network's NAT gateway is deleted, then its VPC. Anything still in the
  VPC, such as a cluster's nodes, blocks this, and the error says so.

## Not yet

- Workload nodes: DOKS's cluster autoscaler scales node pools, and Karpenter
  has no DigitalOcean provider.
