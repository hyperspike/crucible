# Resources

All kinds are in `crucible.hyperspike.io/v1alpha1`.

![How the kinds refer to each other](img/resources.png)

## ProviderConfig

Cluster-scoped. A cloud account (`provider`, `region`, and `aws.accountID`,
`gcp.project` or `azure.subscriptionID`/`tenantID`/`resourceGroup`; nothing
more on DigitalOcean or `BareMetal`) and the
credentials crucible uses there:

| `credentials.source` | Used by |
| --- | --- |
| `WorkloadIdentity` (default) | crucible-operator once a cluster manages itself: EKS Pod Identity, GKE or Azure Workload Identity |
| `Secret` | DigitalOcean, which has no workload identity, and must use it: an API token in `credentials.secretRef`. The seed writes the cluster's own token there (`--cluster-token-file`). |
| `Environment` | the CLI and seeds: the SDK's default chain |

Its Ready condition says whether the credentials resolve and the provider is
built into the binary.

`BareMetal` is the machines at a site. `region` names the site, and
`credentials` is ignored: there's no cloud account, only the cluster the
operator runs in. See [Bare metal](#bare-metal).

## Managed kinds

`Network`, `Cluster`, `NodePool` and `Identity` are each backed by cloud
resources. They share:

- `spec.providerConfigRef`, `spec.region` (overrides the ProviderConfig's),
  and `spec.deletionPolicy` (`Orphan`, the default, or `Delete`);
- `status.externalID`, the cloud's ID for the resource;
- two conditions: `Synced` (the last reconcile reached the cloud without an
  error) and `Ready` (the resource exists, matches the spec and is usable).

Each waits for what it names to be Ready: a Cluster for its Network, a
NodePool or Identity for its Cluster. While it waits, Ready is False with
reason `WaitingForDependency`.

A managed resource finds its cloud resource by `status.externalID` or by
crucible's tags, never by name alone. That is how a cluster's operator adopts
what its seed made, and why crucible never takes over a resource it didn't
create.

| Kind | Cloud resources | Notable fields |
| --- | --- | --- |
| `Network` | VPC (AWS, GCP, DigitalOcean), VNet (Azure), and subnets | `cidr`, `zones` |
| `Cluster` | the managed control plane: EKS, GKE, AKS, DOKS; on bare metal, the cluster the operator runs in | `role` (`Hub` or `Workload`), `version` (minor, such as `1.37`), `networkRef`, `endpointAccess`, `hub` (workload only: the principal's address and agent mode), `aws.karpenter` (EKS: create Karpenter's node role, interruption queue and discovery tags, and have the seed install Karpenter; see [AWS](aws.md#karpenter)), `gcp.nodeAutoprovisioning` (GKE: node pools made by GKE for pods no NodePool fits, within `maxCPU` and `maxMemoryGB`; see [Google Cloud](gcp.md#node-auto-provisioning)), `azure.podCIDR` and `azure.serviceCIDR` (AKS; see [Azure](azure.md#what-crucible-creates)), `azure.nodeAutoProvisioning` (AKS: Node Auto Provisioning, AKS's Karpenter, for workload nodes; see [Azure](azure.md#node-auto-provisioning)), `selfManaged.backup` (self-managed: snapshots of etcd; see [below](#backups-of-etcd)), `selfManaged.certificates.renewBefore` (self-managed: when kubeadm's certificates are renewed; see [below](#certificate-renewal)), `selfManaged.storageNetwork` and `selfManaged.rook` (self-managed: Ceph, with its replication on a network of its own; see [below](#storage)), `selfManaged.loadBalancer` (self-managed: addresses for `LoadBalancer` Services, announced over BGP; see [below](#load-balancer-addresses)) |
| `NodePool` | a managed node group for system nodes; on bare metal, the nodes labelled with it | `clusterRef`, `instanceType`, `minSize`, `maxSize`, `labels` |
| `Identity` | a cloud identity bound to a ServiceAccount | `clusterRef`, `serviceAccount`, and `aws` (`policyARNs`, `inlinePolicy`, `builtinPolicies`: `Karpenter` or `CiliumENI`), `gcp` (`roles`, granted to the ServiceAccount's Workload Identity principal, or with `googleServiceAccount` to a Google service account the ServiceAccount impersonates; see [Google Cloud](gcp.md#identities)) or `azure` (`roleAssignments` for a managed identity federated with the ServiceAccount; see [Azure](azure.md#identities)). `status.principal` is the cloud identity, and `status.serviceAccountAnnotations` what the ServiceAccount must carry, which crucible adds (Azure, and GCP with `googleServiceAccount`). DigitalOcean reports it as unsupported. |

### Bare metal

A Cluster or NodePool whose ProviderConfig is `BareMetal` creates nothing:
machines join when they're [accepted](#machine), not when an object asks for
them. The provider only reports on what's there, in the cluster whose
operator runs it, and refuses a Cluster whose `status.externalID` (the UID of
the cluster's `kube-system` namespace) is another cluster's.

- **A Cluster** is Ready while one of its control-plane nodes is. Its
  `status.endpoint`, `version` and `serviceCIDR` come from what kubeadm
  wrote: `kube-public/cluster-info` and `kube-system/kubeadm-config`. A
  self-managed Cluster may still leave `providerConfigRef` out, and then the
  operator reports nothing for it.
- **A NodePool** is the nodes labelled `crucible.hyperspike.io/node-pool:
  <name>`, which their machine configs give them. It's Ready once `minSize`
  of them are, and the operator adds `labels` to every one. `instanceType`
  is required but isn't read: name the kind of machine.
- **`deletionPolicy: Delete`** is refused: crucible doesn't wipe or power off
  a machine because an object was deleted. Retire the Machines instead.
- **Networks and Identities** are unsupported. A bare metal cluster has no
  Network, so leave `networkRef` out, and no workload identity.

A seed at the site, `crucible seed site`, makes a site's first cluster: see
[Bootstrapping a hub](hub-bootstrap.md#on-bare-metal).

### Backups of etcd

A self-managed cluster's `Cluster` can say where its operator sends
snapshots of etcd: `spec.selfManaged.backup`. On bare metal that's the only
thing such a `Cluster` does, so it needs no `providerConfigRef` or
`networkRef`. See [Backup and restore](self-managed.md#backup-and-restore)
for the design.

1. Give the control-plane nodes' machine configs a `recoveryKey`
   (`crucible recovery keygen`). Snapshots are sealed to it, and a node
   without one takes none.
2. Make a bucket in any S3-compatible store, with versioning and object
   lock, and lifecycle rules that delete old snapshots. Give the cluster
   credentials that may only write to it (`s3:PutObject`), so a cluster
   that's been taken over can't delete its backups. crucible checks
   neither.
3. Put them in a Secret beside the `Cluster`, with the keys `accessKeyID`
   and `secretAccessKey`, and `sessionToken` if there is one.
4. Add the target:

   ```yaml
   spec:
     selfManaged:
       backup:
         every: 1h
         targets:
           - s3:
               endpoint: https://minio.site.example:9000   # unset for AWS
               region: us-east-1
               bucket: crucible-backups
               prefix: hub/
               credentialsSecretRef: {name: backup-s3}
   ```

The operator orders each snapshot from a Ready control-plane node, which
takes it, seals it and uploads it with a URL the operator presigned: the
nodes never get the bucket's credentials.

**To the site servers as well,** or instead. They need no credentials: the
node [attests](node-attestation.md#backups) to each one, as it does for its
boot key.

1. On each site server, list the cluster's control-plane machines in its
   file, with `--control-plane` (each is one of its machines too):

   ```sh
   crucible keyserver cluster-file --site-key site.pub --kernel-certificate db.crt \
     --kernel dist/node/BOOTX64.EFI --control-plane <machine ID> ... > clusters/hub.json
   ```

2. Run the backup service, a program of its own beside the key server. It
   reads the same files, and with `--withdrawn` the key server's `--keys`
   directory, so that a [withdrawn](node-trust.md#withdrawing-a-machine)
   machine sends none:

   ```sh
   crucible backup serve --address :8445 --key backup.key --clusters clusters/ \
     --dir /srv/crucible/backups --withdrawn keys/
   ```

   It keeps each cluster's snapshots in a directory of its own, never
   overwrites one, and deletes them only by its own rule: the latest 4,
   the first it got in each hour for 48 hours, and the first in each day
   for 30 days (`--keep`, `--keep-hours`, `--keep-days`). It goes by the
   first, not the latest, of an hour or day so that a cluster that's been
   taken over can't push out what it sent before: sending many replaces
   only the latest 4.
3. Name the servers in the control-plane nodes' machine configs, with the
   public half of each one's `--key`:

   ```json
   "backupServers": [{"url": "http://10.0.0.5:8445", "key": "MFkw..."}]
   ```

4. Add the target, which has no settings:

   ```yaml
         targets:
           - siteServers: {}
   ```

The node reports each server as a target of its own, such as
`site:10.0.0.5:8445/hub/20270101T000000Z.backup`, so a snapshot has reached
every target only once every server has it. `status.backup.latest` is the
latest that reached every target, and the `BackedUp` condition turns False
when that's older than twice `every`. The metric
`crucible_etcd_backup_last_success_timestamp_seconds` is when it was taken.
`--etcd-backup=false` turns it off.

To see what's there, with credentials that can read the bucket in
`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`:

```sh
crucible backup list --bucket s3://crucible-backups/hub/ --endpoint https://minio.site.example:9000
crucible backup list --dir /srv/crucible/backups/hub   # on a site server
```

Where the recovery key is kept, `crucible backup open` seals one to the
seed that will restore it, without writing it anywhere in the clear:

```sh
crucible backup open --private-key recovery.key --to crucible-seed-public-1:... \
  --out restore.backup s3://crucible-backups/hub/20270101T000000Z.backup
```

It opens a file from a site server just as well, given its path.

**To restore a cluster** that has lost every control-plane node, or too
many for a majority ([how it works](self-managed.md#restoring)):

1. Make a seed key, `crucible keygen --private-key-out seed.key`, and open
   the snapshot to it, as above, with the public key it prints.
2. Sign a machine config for the machine to restore onto, with
   `"action": "Restore"`. Its kubeadm config is one for `kubeadm init`, with
   the cluster's `controlPlaneEndpoint` and `certSANs`, and the default
   `dataDir` for etcd, `/var/lib/etcd`. It has `admin`, as the first node's
   did, and `caCertHash`, the old CA's, as `crucible backup list` shows it:

   ```json
   "kubeadm": {
     "action": "Restore",
     "config": "...",
     "admin": "MFkw...",
     "caCertHash": "sha256:..."
   }
   ```

   Give it an old control-plane node's hostname and address, so that the
   workers find it where they knew that one.
3. Serve the boot as for the site's first cluster, with the snapshot:

   ```sh
   crucible netboot --interface eth0 --machines machines/ --secrets secrets/ \
     --secrets-key server.key --site-key site.pub --kernel-certificate db.crt \
     --restore restore.backup --seed-key seed.key
   ```

   It gives the snapshot only to a machine whose signed config says
   `Restore` with the snapshot's CA. Once the machine has attested,
   `secrets/<machine ID>.admin.crt` is a certificate for `admin`'s key, good
   for a day.
4. Once the API server answers and the operator is Ready, stop the seed,
   and [retire](node-trust.md#replacing-a-control-plane-node) the lost
   control-plane nodes' `Machine`s so that new ones can join.

### Certificate renewal

A self-managed cluster's operator has its control-plane nodes renew
kubeadm's certificates before they run out, one node at a time, whether or
not the `Cluster` says anything about it. See [Certificate
renewal](self-managed.md#certificate-renewal) for the design.

```yaml
spec:
  selfManaged:
    certificates:
      renewBefore: 720h   # the default, 30 days
```

Every node's agent says on its `Node` when its earliest certificate runs
out (`crucible.hyperspike.io/certificates-expire`). When a control-plane
node's is within `renewBefore`, the operator orders it to renew
(`crucible.hyperspike.io/renew-certificates`), picking the Ready one that
runs out first, and orders no other until it answers
(`crucible.hyperspike.io/renewed-certificates`) or 15 minutes pass. One that
fails or runs out is ordered again an hour later. No renewal is ordered
while a control-plane node isn't Ready: restarting etcd on another could
take its quorum. Workers aren't ordered: kubelet renews their certificate
itself. A control-plane node reports the earliest of the certificates a
renewal renews, without its kubelet's; a worker reports its kubelet's.

`status.certificates` has the earliest certificate of any node (`expires`),
the open order (`ordered`), the last renewal that worked (`lastRenewed`)
and why the last one didn't (`lastFailure`). The `CertificatesValid`
condition turns False when a node's earliest certificate runs out within
half of `renewBefore`, or no node has reported yet. The metric
`crucible_certificates_earliest_expiry_timestamp_seconds` is that earliest
time. `--certificate-renewal=false` turns it off.

### Upgrades

A self-managed cluster's operator moves its nodes to the release that
`spec.selfManaged.release` names, one at a time, control-plane nodes first.
See [Upgrades](self-managed.md#upgrades) for the design. Without the field
it leaves the nodes alone; `--node-upgrades=false` turns it off for the
whole operator.

1. Build the release: `make node-image` writes it, with `release.json`.
2. Give it to the site servers. `crucible netboot --images` takes a
   directory of releases: its top is the release blank machines get, and
   each subdirectory with a `release.json` another. Each is served under
   `/images/<kernel digest>/`, and the boot server gives tokens to every
   kernel it serves. Add the kernel to the key servers' cluster files too
   (`--kernel`), or the first node can't get its boot key: it stays shut,
   misses its deadline, and the rollout stops.

   ```text
   dist/releases/            # --images
     installer.signed.efi    # the release blank machines get
     kernel.signed.efi
     root.erofs
     release.json
     r4/                     # another, from its own `make node-image`
       installer.signed.efi
       kernel.signed.efi
       root.erofs
       release.json
   ```

3. Copy `release.json` into the `Cluster`, and set `spec.version` to its
   Kubernetes minor:

   ```yaml
   spec:
     version: "1.37"
     selfManaged:
       release:
         version: 1.37.4-r4
         kubernetes: 1.37.4
         blocks: 262144
         root: <hex>
         kernel: <hex>
       upgrade:                # all optional
         method: Kexec         # or Reboot, or Reinstall
         maxUnavailable: 1     # workers at once
         nodeDeadline: 30m
   ```

For each node, the operator cordons it, drains it through the Eviction API
(PodDisruptionBudgets hold it up; DaemonSets' and static pods stay), and
orders it to take the release. A node with two slots that can set the
firmware's boot variables takes it into its other slot and kexecs into it,
or reboots with `method: Reboot`. A node installed with one slot, or
without them, or every node with `method: Reinstall`, is reinstalled: the
operator sets its `Machine`'s `spec.release`, which makes the boot server
give that machine the release's installer, and reboots it into the
installer as repair does. Once a reinstalled node is back, its agent runs
the new release's `kubeadm upgrade`, which the installer doesn't, and the
node counts as upgraded only when the agent says that's done. `spec.release` stays set, so a node repaired
later is reinstalled with the release it's meant to have. A node counts as
upgraded once it reports the release's kernel and root, is Ready, and its
kubelet is the release's version; then it's uncordoned.

A control-plane node that's to take a new Kubernetes version pulls that
version's control-plane images first, while it still runs its pods, so a
slow registry doesn't keep it cordoned. The operator orders it on the
`Node` (`crucible.hyperspike.io/pull-images`) and cordons it once its agent
answers (`crucible.hyperspike.io/pulled-images`), or after `nodeDeadline`.
A pull that fails doesn't stop the rollout: kubeadm pulls the images itself
after the drain.

`status.release` says what each node runs and which are being upgraded,
and the `Upgraded` condition how the rollout stands:

| Reason | Means |
| --- | --- |
| `UpToDate` | Every node runs the release. |
| `RollingOut` | Nodes are being drained or taking it. |
| `Waiting` | For a node to be Ready, for one to renew its certificates or pull its images, or, with backups on, for a snapshot newer than the rollout's start before the first control-plane node. |
| `VersionMismatch` | The release's Kubernetes isn't of `spec.version`. |
| `SkipsMinor` | It's more than one minor ahead of a node's kubelet. Go one minor at a time. |
| `NodeFailed` | A node refused the release, couldn't be drained, or wasn't back on it, Ready, by its deadline. The rollout stops there, and the node stays cordoned. |

To go on after `NodeFailed`, fix the node and set the release again, or
set the one before to go back: either is a rollout of its own. A node
that already runs the release set is uncordoned, as one whose new kernel
didn't start and that went back to its old slot by itself does. Repair
leaves a node alone while it's being upgraded, until its deadline.

Only DHCP from `crucible netboot` gives a machine its own release's
installer. A site whose router answers the boot options itself (`--dhcp
off`, such as RouterOS's option 67) gives every machine the default
installer, so reinstall upgrades there need the release at the top of
`--images`.

### Storage

With `spec.selfManaged.storageNetwork`, the operator gives Rook's pods a
second interface on the nodes' storage network, which carries Ceph's
replication. See the [on-prem plan](on-prem.md) for the design.

```yaml
spec:
  selfManaged:
    storageNetwork:
      interface: storage0      # the default; the machine config names it
      mtu: 9000                # unset, the interface's own
      cluster:
        podCIDR: 192.168.200.0/24
    rook: {}
```

It applies the NetworkAttachmentDefinition `rook-ceph/ceph-cluster`: a
macvlan on `interface`, with addresses from `podCIDR` that Whereabouts hands
out. Multus must be installed. With `rook`, which needs the Rook operator
(the seed installs it for a Cluster with `rook`), it also creates a `CephCluster` with three monitors and one OSD for each disk in
the Machines' `spec.storageDisks`, a three-way replicated block pool and a
shared filesystem, and the StorageClasses `ceph-block` (the default) and
`ceph-filesystem`.

These are created when there's no CephCluster, as a starting point that git
takes over. Once there is one, the operator keeps only its
`spec.storage.nodes`, from the Machines, and doesn't put back what git
removes: one that joins with `storageDisks` gets its OSDs without anyone
editing the CephCluster. So leave that field out of git. A Machine's node is
the one whose `crucible.hyperspike.io/machine` annotation names it, which its
agent writes; a Machine that two nodes claim gets no OSDs. Removing
`storageNetwork` leaves everything as it is, because Ceph's data is on it.

The `StorageReady` condition says how it went:

| Reason | Means |
| --- | --- |
| `Applied` | The definition, and with `rook` the CephCluster, are applied. |
| `WaitingForMultus` | NetworkAttachmentDefinitions aren't served: install Multus. |
| `WaitingForRook` | CephClusters aren't served yet: the Rook operator isn't installed, or its CRDs are still being applied. |
| `ApplyError` | Something else failed; the message says what. |

`--storage=false` turns it off.

### Load balancer addresses

With `spec.selfManaged.loadBalancer`, Services of type `LoadBalancer` get
addresses from the site, such as the Gateway of Cilium's class that pivot
serves the forge and Argo CD through:

```yaml
spec:
  selfManaged:
    loadBalancer:
      addresses: ["10.20.1.0/24"]   # routed to the site's router
```

The operator applies a `CiliumLoadBalancerIPPool` called `services`, for
every Service but the API server's, which has a pool of its own, and a
`CiliumBGPAdvertisement` that the control-plane nodes' peering with the
site's router sends ([`api-address.yaml`](../config/addons/baremetal/api-address.yaml)
sets that peering up). The router has to take the range from them; see
[the node image's README](../node/README.md#addresses-for-services).
Changing `addresses` changes the pool. Taking `loadBalancer` out leaves it,
so Services keep the addresses people and DNS know them by.

The `LoadBalancerReady` condition says how it went: `Applied`,
`WaitingForCilium` until Cilium's CRDs are served, or `ApplyError`.
`--load-balancer=false` turns it off.

## Seed

On a hub only. Asks the hub to bootstrap one workload cluster; see
[Bootstrapping a workload cluster](workload-bootstrap.md).

| Field | Meaning |
| --- | --- |
| `providerConfigRef` | The account to launch the seed in. Its credentials should only be able to launch the seed. |
| `method` | `Function` (default) or `Instance` |
| `function` / `image` | The seed function's name or ARN, or the seed image |
| `publicKey` | The seed's public key, from `crucible account init` or `crucible keygen`. The hub seals the workload's argocd-agent key to it. Required for `Function`; without it (a DigitalOcean seed Droplet) the key goes in the clear. |
| `clusterToken` | A key of a Secret, in the Seed's namespace, holding the new cluster's own API token. Required when the cluster's ProviderConfig reads its token from a Secret (DigitalOcean), refused otherwise. |
| `manifests` | A ConfigMap holding the workload cluster's own resources |
| `cluster` | Which Cluster in `manifests` to bootstrap. It must have `role: Workload`. |

`status.phase` is `Pending`, `Launched`, `Joined`, `Complete`, `Renewing` or
`Failed`. `status.agentCertificate` records when the workload agent's
certificate expires (`notAfter`) and how many times it has been renewed; the
annotation `crucible.hyperspike.io/renew-agent`, set to a new value, renews
it now. See [Renewing the agent's certificate](workload-bootstrap.md#renewing-the-agents-certificate).

## Machine

On a bare metal cluster only. A `Machine` is a machine at the cluster's site,
named after its ID: the SHA-256 of its TPM's endorsement key. The boot server,
`crucible netboot --namespace <namespace>`, makes one for each machine that
boots the installer. The machine gets nothing until someone accepts it:

```sh
kubectl get machines    # compare the serial number with the machine's
kubectl patch machine <ID> --type merge -p '{"spec":{"accepted":true}}'
```

| Field | Meaning |
| --- | --- |
| `spec.accepted` | The machine is the site's. Once it has [attested](node-attestation.md), it gets a join token of its own, which is good for an hour. |
| `spec.acceptWithoutCertificate` | Also accept a TPM whose certificate isn't `Verified`. A program can then pass for the machine, so set it only if you got the ID from the machine itself. Most virtual machines need it. |
| `spec.varKey` | For a disk that came from another machine: its key, encrypted to this machine's TPM by `crucible recovery transfer`. Remove it once the node has started. |
| `spec.reinstall` | Writes the OS again the next time the machine boots the installer, and keeps `/var`. Any new value, such as the date, orders it once more. Without it, the installer only writes to a machine that has a node if that node's OS is damaged. |
| `spec.paused` | Keeps the operator from [repairing](#repair) the node, for maintenance. It also forgets earlier repairs. |
| `spec.retired` | Takes the machine out of the cluster for good, see [Retiring a machine](#retiring-a-machine). It gets nothing more from the boot server, nor from the [key servers](#withdrawing-from-the-key-servers). |
| `spec.storageDisks` | Its disks for Ceph, by `/dev/disk/by-id/` or `/dev/disk/by-path/`. With `spec.selfManaged.rook` each becomes an OSD once the node has joined (see [Storage](#storage)). Ceph wipes them, so never name the disk the OS is on. |
| `spec.bmc` | Its management controller, see [Power](#power) |
| `status.certificate` | `Verified` if a maker in `--tpm-makers` vouches for the TPM, `Unverified` or `Missing` |
| `status.manufacturer`, `model`, `serial`, `macs` | What the machine said of itself. Nothing proves it. |
| `status.endorsementKey`, `endorsementCertificate`, `attestationKey`, `recoveryRecord` | What `crucible recovery transfer` needs. None of it is secret. |
| `status.lastAnnounced`, `lastAttested` | When it last booted the installer, and last got what it asked for |
| `status.nodeName` | The node that says it runs on this machine |
| `status.repair` | The last [repair](#repair), and when it was done |
| `status.bmc` | The certificate that its [BMC](#power) had first |
| `status.conditions` | `Healthy`, see [Repair](#repair), and `PowerControl`, see [Power](#power) |

Deleting a Machine, or no longer accepting it, keeps it from getting another
token. It doesn't remove a node that has already joined.

Anyone on the machines' network can announce a machine, so the boot server
stops making new ones while a thousand wait to be accepted.

The boot server needs to `get`, `list` and `create` Machines and `patch` their
`status` in that namespace, and to `create` and `delete` Secrets in
`kube-system`.

### Repair

crucible-operator watches the nodes of a bare metal cluster. `--node-repair` says
what it does about a broken one:

| Mode | What it does |
| --- | --- |
| `Observe` | The default. It only says what it would do |
| `Automatic` | It repairs nodes |
| `Off` | Nothing |

A node that isn't Ready for 5 minutes is told to reboot. If that doesn't bring it
back within 15 minutes, or it breaks again before it has been Ready for a day,
it's reinstalled: its OS is written again, and only what's on the [keep
list](node-trust.md#whats-on-var) stays on `/var`. If that doesn't help either, a
worker whose machine config has [`"wipe": true`](../node/README.md#wiping) is
reinstalled with an empty `/var`. After that, or without it, it's set aside for a
person. `kubectl get machines` shows the state, and the `Healthy` condition says
more:

| Reason | Meaning |
| --- | --- |
| `Ready` | Nothing is wrong |
| `NotReady`, `JustStarted` | Broken, but it may come back by itself. Nothing is repaired in the first 10 minutes after the operator starts |
| `TooManyBroken` | Two or more nodes, and over a third of all, aren't Ready. That's more likely the network or the power, so nothing is repaired |
| `NoMajority` | It's a control-plane node, and half or more of those aren't Ready |
| `Queued` | Another node is being repaired |
| `WouldReboot`, `WouldReinstall`, `WouldWipe`, `WouldSetAside` | What `Automatic` would do |
| `Rebooting` | It was told to reboot |
| `Reinstalling` | It was told to start the installer |
| `Wiping` | It was told to start the installer, and to make a new `/var` |
| `SetAside` | Repair didn't help. Look at the machine, then set `spec.paused` to true and back to false to have it repaired again |
| `Paused` | It's broken, and `spec.paused` is set |
| `NoNode`, `TwoNodes` | No node, or more than one, says that it runs on this machine |
| `Retiring`, `Retired`, `RetiredButReady` | See [Retiring a machine](#retiring-a-machine) |

For alerts, the metric `crucible_machines_broken` counts the broken ones by
reason.

- **Keep a site's own data under `/var/local`.** A reinstall by the operator
  deletes other `hostPath` volumes on `/var`, such as `/var/data`. The one you
  order with `spec.reinstall` keeps all of `/var`. A wipe keeps nothing, not even
  `/var/local`.
- **A node that was installed before this, or not from the network,** may have
  no boot entry for the installer. It just reboots, and is then set aside.
- **A node that can't read its `Node`** gets the order through its agent's
  API instead, if the operator can reach it on port 7445: the operator hands
  every order to the agent as well as writing it on the `Node` ([How a node
  gets its orders](node-trust.md#how-a-node-gets-its-orders)).
- **A node that's off, or that neither way reaches,** never gets the order.
  Without a [BMC](#power), it's set aside.
- **A cluster's first node has no `Machine`,** because it was there before the
  cluster. The boot server wrote one to `--secrets`, as
  `<machine ID>.announced.json`: apply it in the namespace of the others. Until
  then that node isn't repaired, but it does count as broken.
- **A node needs `apiServers`** in its machine config, or it gets no orders.

`--node-repair-after`, `--node-repair-wait` and `--node-repair-patience` change
the 5, 15 and 10 minutes. A reinstalled node gets every image again, so allow
more than 15 minutes if the site's link or its servers' firmware is slow. One
that's set aside and comes back after all is `Ready` again, but if it breaks
within a day, it isn't repaired.

### Retiring a machine

A machine that's broken beyond repair, or that's to be replaced, is retired:

```sh
kubectl patch machine <ID> --type merge -p '{"spec":{"retired":true}}'
```

The operator then removes its node from the cluster, in `Observe` mode too, as
a person asked for it. A control-plane node's etcd member is removed first, or a
replacement couldn't join, and only control-plane nodes can reach etcd: the
operator has another one remove it, and removes the node once that one says it
has. The `Healthy` condition says how far it got:

| Reason | Meaning |
| --- | --- |
| `RetiredButReady` | The node still works. Turn the machine off: nothing is removed while it's Ready |
| `Retiring` | Its etcd member or its node is being removed |
| `NoMajority` | It's a control-plane node, and etcd has no majority without it, so its member can't be removed |
| `Queued` | Another control-plane node's etcd member is being removed. It's one at a time |
| `Retired` | It has no node any more |

- **A member that still answers isn't removed,** whatever the operator says.
  The node that's told to remove it asks it first.
- **A replacement is a new machine**, with a `Machine` of its own, to accept as
  any other. It may have the same machine config, apart from the machine it's
  for, and the same name. Delete the retired `Machine` once you no longer need
  its `recoveryRecord`.
- **Retiring a machine doesn't wipe it.** Its `/var` stays encrypted to its TPM.
- **It withdraws it from the key servers,** if the operator [knows
  them](#withdrawing-from-the-key-servers), so a machine that needs one
  doesn't open its `/var` again. Wait until its `Withdrawn` condition is
  `True` before you delete the `Machine`: once it's gone, nobody retries.

### Withdrawing from the key servers

A node that [needs a key server](../node/README.md#needing-a-key-server) to
open its `/var` stays shut once every key server refuses it. Retiring its
`Machine` has the operator tell them all, at once, without waiting for the
node; this is what to do with a machine that's been stolen. [The
design](node-trust.md#withdrawing-a-machine).

1. Make the cluster's withdraw key, and give each key server the public half in
   the cluster's file:

   ```sh
   openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out withdraw.key
   openssl ec -in withdraw.key -pubout -out withdraw.pub
   crucible keyserver cluster-file ... --withdraw-key withdraw.pub > clusters/prod.json
   ```

2. Give the operator the key servers and the private half, in a Secret:

   ```sh
   cat > key-servers.json <<EOF
   {"cluster": "prod", "servers": [
     {"url": "http://10.0.0.6:8081", "key": "<that server's public key>"},
     {"url": "http://10.0.0.7:8081", "key": "<the other one's>"}
   ]}
   EOF
   kubectl -n crucible-system create secret generic key-servers \
     --from-file=key-servers.json --from-file=withdraw.key
   ```

   `cluster` is the name of the cluster's file on the key servers, without
   `.json`, and the servers are as in the machine configs.

3. Start crucible-operator with `--key-servers crucible-system/key-servers`.

The `Withdrawn` condition on a retired `Machine` says how far it got:

| Status | Reason | Meaning |
| --- | --- | --- |
| `False` | `Withdrawing` | Some key servers haven't answered, or the Secret is wrong; the message says which. It's tried again every minute |
| `True` | `Withdrawn` | Every key server in the Secret refuses the machine |

- **`crucible_machines_withdrawing`** counts the retired machines that some key
  server may still give a key to. Alert on it.
- **A key server missing from the Secret is never told,** so keep the Secret in
  step with the machine configs.
- **Only a person on the key server undoes it:** `crucible keyserver restore
  --keys <dir> <machine ID>`, on each. Setting `retired` back to false doesn't.
  The server kept the machine's keys, so it gets them again.
- **The withdraw key can only take machines away,** and only the cluster's own.
  It can't give a machine a key.

### Power

With a machine's BMC, its management controller, the operator can also repair a
node that's off, hangs, or is cut off. The BMC has to speak Redfish.

```yaml
apiVersion: v1
kind: Secret
metadata: {name: bmc-r1-u21, namespace: <the Machine's>}
type: kubernetes.io/basic-auth
stringData: {username: crucible, password: ...}
```

```sh
kubectl patch machine <ID> --type merge -p \
  '{"spec":{"bmc":{"address":"https://10.0.0.21","credentialsSecretRef":{"name":"bmc-r1-u21"}}}}'
```

| Field | Meaning |
| --- | --- |
| `address` | `https://` and the BMC's address |
| `credentialsSecretRef` | A Secret of the type `kubernetes.io/basic-auth` in the same namespace. No other type is used, so that nobody who can write `Machine`s can have any other Secret sent to an address of theirs |
| `certificateSHA256` | The BMC's certificate. Without it, the operator keeps to the one it saw first, which is in `status.bmc`. Set it if the BMC got a new one, or if you don't trust the network the first time |
| `serial` | The machine's serial number as the BMC has it, if that's another than `status.serial` |

The operator asks each BMC once an hour, and says in the `PowerControl` condition
whether it can use it. In `Automatic` mode it uses it during a repair:

- **A node that's off is turned on** at once.
- **A node that's on** has a third of `--node-repair-wait` to follow its order. If
  it's still in the same boot then, the BMC restarts it. For a reinstall, the
  BMC has it boot from the network, once.
- **Each step does this once,** and has the whole wait from then on. If a node
  didn't answer after its BMC restarted it, it's reinstalled without waiting for
  it to follow the order.
- **The [limits](#repair) are the same.** If the whole site is off, nothing is
  turned on: have the servers' firmware do that when the power is back.

Before you turn a server off for maintenance, set `spec.paused`, or the operator
turns it on again.

The user needs the right to control power and to set the boot device, which is
`Operator` on most BMCs. Put the BMCs on a network that only the operator and
your admins can reach.

## NetworkDevice

On a bare metal cluster only. A `NetworkDevice` is a router at the site that
the cluster's nodes depend on: MikroTik RouterOS v7 for now. The operator
keeps its DHCP and DNS entries for the cluster's nodes: a static lease for
each node, the boot options that send machines to the installer, and an A
record for each node and the API server. See [the
design](self-managed.md#the-router-does-them).

```yaml
apiVersion: crucible.hyperspike.io/v1alpha1
kind: NetworkDevice
metadata:
  name: router
spec:
  platform: RouterOS
  clusterRef: {name: prod}
  dhcp:
    server: site                   # the router's DHCP server on the nodes' network
    bootServer: http://10.0.0.5
  dns:
    domain: site.example.com
    apiName: prod
    apiAddress: 10.0.0.100
```

| Field | Meaning |
| --- | --- |
| `spec.platform` | `RouterOS` |
| `spec.clusterRef` | The crucible Cluster whose entries these are. Its name is in every entry's tags, so the entries [`crucible site routeros`](../node/README.md#through-the-router) wrote for it are taken over. |
| `spec.mode` | `Render`, the default: the operator writes a script into the ConfigMap `<name>-routeros`, under `script.rsc`, for someone to run on the router. `Apply`: the operator makes the changes itself. |
| `spec.address`, `spec.credentialsSecretRef` | For `Apply`: the router's REST API, `https://` only, and a `kubernetes.io/basic-auth` Secret with a RouterOS user of this cluster's own |
| `spec.certificateSHA256` | Pins the router's certificate, by the SHA-256 of its DER in hex. Without it, the certificate must be from a CA the operator trusts. |
| `spec.dhcp.server`, `pool` | The router's DHCP server for the nodes, and its address pool, which is looked up if it's not given |
| `spec.dhcp.bootServer` | Where the installer is served. Only one cluster on a DHCP server should set it. |
| `spec.dns` | The domain, and the API server's name and address |
| `spec.deletionPolicy` | `Orphan`, the default, leaves the entries when the NetworkDevice is deleted. `Delete` removes them, or in `Render` mode leaves a script in the ConfigMap that does. |
| `status.leases` | How many nodes have a lease |
| `status.version` | The router's RouterOS version, in `Apply` mode |
| `status.renderedRef` | The ConfigMap with the script, in `Render` mode |
| `status.conditions` | `Ready` and `Synced` |

A node is in it once its agent has written the MAC of the NIC with its
address on its `Node`, as `crucible.hyperspike.io/mac`, and its lease and
record are for its `InternalIP` and its name. The operator changes and
removes only entries with this cluster's tags in their comment. A RouterOS
user can change the whole router, so `Apply` is for a site that trusts the
cluster with that. In `Apply` mode the router is looked at every ten minutes,
and what someone changed in the cluster's entries is put back.

crucible-operator runs the controller unless it's started with
`--network-devices=false`.
