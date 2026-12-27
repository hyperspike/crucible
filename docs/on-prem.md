# On-prem plan: bare metal with Rook, Cilium and Multus (design)

Status: being built. Cilium, Multus, Whereabouts and CoreDNS run on the node
image, in a cluster of VMs (`make node-test-cluster`). Rook runs there too,
with OSDs on each VM's storage disk (`make node-test-cluster
CLUSTER_TESTS=ceph`); the rest of milestone 6 isn't tested yet.

This is the plan for the first self-managed target: a cluster on bare metal
that provides its own storage with Rook/Ceph. It builds on
[Self-managed clusters](self-managed.md), which covers the node image,
provisioning and upgrades, and adds what Rook needs: a second network for
Ceph, attached with Multus beside Cilium.

Checked against Rook v1.21.4, Multus v4.3.2, Whereabouts v0.9.4, Cilium
v1.20.5 and ceph-csi v3.18.2. Pin these, or newer, in
`hack/seed-manifests.sh` when the add-ons are written.

## What each piece does

| Piece | Job | Runs as |
| --- | --- | --- |
| Cilium | Every pod's `eth0`, Services, NetworkPolicy, LoadBalancer addresses | Add-on, installed by the seed |
| Multus (thick plugin) | Calls Cilium for `eth0`, then attaches the extra interfaces a pod asks for | Add-on, after Cilium |
| macvlan | The extra interface, directly on the storage NIC or VLAN | CNI plugin, carried by the node image |
| Whereabouts | Cluster-wide addresses for those interfaces, without DHCP | Add-on, with Multus |
| Rook | The Ceph operator, then a `CephCluster` | Add-on, when the Cluster asks for it |

Cilium stays the cluster's only pod network. Only Ceph's pods get a second
interface.

## The networks

| Network | Carries | Attached by |
| --- | --- | --- |
| Node | API server, kubelet, Cilium (tunnel or native), image pulls | The agent: a bond, usually |
| Storage, cluster side | Replication and recovery between OSDs | macvlan, OSD pods only |
| Storage, public side (optional) | Clients to OSDs: CSI mounts, MDS, RGW | macvlan on Ceph's pods, and a shim on every node |
| BMC | Redfish and IPMI | Nothing on the node; it's isolated |

### Start with the cluster side only

Ceph can put either side on its own network. **Recommended default: the
cluster side on Multus, the public side on Cilium.**

- With three replicas, each client write crosses the network once to the
  primary OSD and twice more between OSDs, and recovery is all between
  OSDs. The cluster side takes most of the load off the node network.
- It needs nothing on the host. OSDs talk only to OSDs.
- The public side costs more. ceph-csi mounts volumes from the host's
  network, and macvlan never lets a host reach pods on the same parent
  interface. So every node needs a macvlan **shim** of its own, with an
  address and a route to the pods' range.

The public side is worth its shim when client traffic saturates the node
network. It comes second (milestone 7), and isn't a different design. Ceph
allows the networks to change on a running cluster, but each daemon moves
only when it restarts, and old and new must reach each other meanwhile. So
choose before installing where possible.

Monitors, managers and RGW listen on the pod network in both cases: Rook
documents that daemons behind a Service don't listen on the Multus network.
Mounts therefore always reach the monitors through Cilium, and a Cilium
outage still affects storage.

**Rejected: `provider: host`.** It needs no Multus, but it puts every Ceph
daemon on the host's network with no isolation from it.

### Addresses

Whereabouts hands out pod addresses from a range crucible is given. Node
(shim) and pod addresses must not overlap, and the range is hard to change
later, so size it for growth: one address per OSD on the cluster side, and
ten or more per node on the public side.

### Isolation

Cilium doesn't see macvlan interfaces, so on the storage network:

- **NetworkPolicy doesn't apply.** The storage network must be its own
  VLAN. Multus's `namespaceIsolation` is on, and the
  NetworkAttachmentDefinitions live in `rook-ceph`, so pods in other
  namespaces can't attach to it.
- **Cilium's WireGuard encryption doesn't apply.** Where traffic has to be
  encrypted, use Ceph's own (`network.connections.encryption`).

## Making Cilium and Multus share a node

### Two config directories

By default both write to `/etc/cni/net.d`, and the runtime uses the first
file it finds. crucible's nodes rebuild `/etc` as a tmpfs at every boot, so
after a reboot Cilium's config could appear first. An OSD started in that
window would come up with no storage interface, and nothing would fix it
until the pod was recreated.

So Cilium writes where only Multus looks:

| Directory | Written by | Read by |
| --- | --- | --- |
| `/etc/cni/cilium.d` | Cilium (`cni.confPath`) | Multus (`multusAutoconfigDir`) |
| `/etc/cni/net.d` | Multus (`cniConfigDir`), Whereabouts | CRI-O (`network_dir`) |

The node stays NotReady until Multus has read Cilium's config and written
its own. Multus removes its file when it stops cleanly, so new pods wait
during its upgrade rather than start half-connected. Cilium, Multus and
Whereabouts all use the host's network, so none of them waits for another's
CNI to start.

```yaml
# config/addons/baremetal/cilium.values.yaml (the part that's about Multus)
cni:
  confPath: /etc/cni/cilium.d
  binPath: /var/lib/cni/bin
  exclusive: false       # never rename another plugin's config
devices: node0           # keep Cilium's BPF programs off the storage NIC
```

Cilium takes each node's pod range from kubeadm's `podSubnet`
(`ipam.mode: kubernetes`). Its own default is all of 10.0.0.0/8, which would
clash with many sites' networks.

`make node-addons` renders the four add-ons, for the VM tests. `make
seed-manifests` puts them in the seed image, as `addons/baremetal`, which
`crucible seed site` applies.

`devices` needs the same interface name on every node, and so does
macvlan's `master`. The agent therefore names interfaces by role (`node0`,
`storage0`) from the machine config, whatever the hardware calls them.

### What the node has to provide

| Need | Why | Where |
| --- | --- | --- |
| `/var/lib/cni/bin`, writable and exempt from `noexec` | Cilium, Multus and Whereabouts copy binaries there. Multus needs the same path inside its pod and on the host | `crucible-init`: a bind mount, because `/var` is mounted `noexec` |
| `macvlan` and the other reference plugins in that directory | Multus runs them; no add-on installs them | Static binaries in the image, copied by the agent at boot |
| `/var/run` linked to `/run` | Multus runs `cilium-cni` in a chroot of the host, where it looks for Cilium's socket under `/var/run` | `crucible-init`, since `/var` is the node's own partition |
| An empty `/lib/modules` | CSI pods mount it, and the runtime can't create it on a read-only root | The image |
| `/run/udev` | Rook's OSD pods mount it to identify disks | udevd, already planned |
| lvm2 | OSDs with encryption, a metadata device, or several per disk | The image, already planned |

### The kernel

Nodes load no modules, so whatever Cilium, Multus and Ceph need must be
built in:

| For | Options |
| --- | --- |
| Ceph | `BLK_DEV_RBD`, `CEPH_FS`, `CEPH_LIB` |
| Multus | `MACVLAN`, and `VLAN_8021Q` and `BONDING` for the storage NIC |
| Encrypted or LVM OSDs | `DM_CRYPT`, `DM_THIN_PROVISIONING`, `DM_SNAPSHOT` |
| Cilium | `DEBUG_INFO_BTF`, `NET_CLS_BPF`, `NET_CLS_ACT`, `NET_SCH_INGRESS`, `NET_SCH_FQ`, `VETH`, `VXLAN`, `GENEVE`, `WIREGUARD`, and the netfilter matches and targets Cilium's docs list as modules |

`DEBUG_INFO_BTF` also needs `DEBUG_KERNEL`, because the kernel offers debug
information only with that on. The node's kernel can't turn it off.

ceph-csi copes without modules: it and the `rbd` tool run `modprobe` only
when the driver is missing, and a failed `modprobe nbd` only turns off
rbd-nbd, which crucible doesn't use.

### Disks

- The installer writes only to the disk `installDisk` matches. Rook gets
  disks listed by `/dev/disk/by-id` on the `Machine`, never
  `useAllDevices`.
- OSDs use host disks directly. **OSDs on PVCs aren't supported at first**:
  Rook copies a device node under `/var/lib/rook` for them, and `/var` is
  mounted `nodev`.
- Monitor data lives in `/var/lib/rook`, so wiping `/var` loses a monitor.
  Reinstall one node at a time, and never a majority.

### The Rook add-on

`config/addons/baremetal/rook/` holds the values for Rook's operator chart
and ceph-csi's drivers chart, which `hack/seed-manifests.sh` renders into
`addons/baremetal/45-rook.yaml`, with Rook's CRDs. Its first line is
`# crucible.hyperspike.io/when: rook`, so the seed applies it only to a
Cluster with `spec.selfManaged.rook`. The `CephCluster`, with a block and a shared
filesystem StorageClass, is in `pkg/storage/ceph.yaml`, which the operator
renders from the Cluster and its Machines (see [Resources](resources.md#storage)).
Two things in them aren't Rook's defaults:

- **ceph-csi's keys are `aes`.** Ceph's newer key type needs Linux 7.0 on
  the nodes, and theirs is older.
- **Volume snapshots are off.** They need the snapshot controller and its
  CRDs, which no add-on installs yet.

## API sketch

`storageNetwork` with its cluster side, `rook` and the Machine's
`storageDisks` are built ([Resources](resources.md#storage)). The public side
and `installDisk` are still a sketch, and their names aren't final.

```yaml
kind: Cluster
spec:
  selfManaged:
    storageNetwork:
      interface: storage0
      mtu: 9000
      cluster:
        podCIDR: 192.168.200.0/24
      public:                        # optional; turns on the shim
        podCIDR: 192.168.0.0/18
        nodeCIDR: 192.168.252.0/22
    rook: {}                         # installs the operator and a CephCluster
---
kind: Machine
spec:
  installDisk: {minSize: 400Gi}
  storageDisks:
    - /dev/disk/by-id/nvme-SAMSUNG_MZQL23T8_S64HNE0R
```

From these, the cluster's operator renders the NetworkAttachmentDefinitions,
as soon as the seed has installed it. Rendering the machine
config (interface names, VLAN, MTU, shim) from them is still to come. The
definition for the cluster side:

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: ceph-cluster, namespace: rook-ceph}
spec:
  config: |
    {"cniVersion": "0.3.1", "type": "macvlan", "master": "storage0",
     "mode": "bridge", "mtu": 9000,
     "ipam": {"type": "whereabouts", "range": "192.168.200.0/24"}}
```

### Who owns what

The seed installs the add-ons, in this order: the Gateway API's CRDs,
Cilium, Multus and Whereabouts, CoreDNS, and the Rook operator. The cluster's operator, which
the seed installs next, then makes the `CephCluster` and a default
StorageClass from `pkg/storage`. Rook has to come from the seed rather than
from git, because on a hub, Gitea needs a volume before there is any git to
sync from.

As with Karpenter's default NodePool, the `CephCluster` is a starting point
that git takes over after the handoff, with one exception: the operator
keeps its `spec.storage.nodes` to the Machines' `storageDisks`, so that a
machine accepted later gets its OSDs. Git leaves that field out.

## Upgrades with Ceph running

- **InPlace is the default for pools with storage disks.** Replacing a
  machine would mean copying its data back.
- **One failure domain at a time.** Rook's PodDisruptionBudgets block a
  drain while data is degraded. The rollout waits on them and never forces
  a drain, however long recovery takes.
- **Drain before any reboot**, kexec included. A mounted RBD volume whose
  OSDs or network are gone can hang the shutdown; the watchdog is the last
  resort.

## Site survey additions

The [site survey](self-managed.md#site-survey) also checks, before
installing:

- the storage VLAN reaches every node, and jumbo frames pass end to end;
- the switch accepts several MAC addresses on a port. macvlan gives each
  pod its own, and port security blocks that;
- nothing already answers in the pod and node ranges.

Rook's own `rook multus validation run` then tests the real attachments,
before a `CephCluster` is created.

## What this adds to each milestone

The milestones, and when each is done, are in
[Self-managed clusters](self-managed.md#milestones). From this plan they
need:

| Milestone | Needs |
| --- | --- |
| 1. Boot | The kernel options above, which are easiest to add while the kernel config is being written |
| 2. Kubernetes with Cilium and Multus | Interfaces named by role, the CNI directories, and `config/addons/baremetal/` with Cilium, Multus, Whereabouts and CoreDNS |
| 4. Network install | `storageDisks` on the `Machine`, and the storage checks in the site survey |
| 6. Ceph's replication on its own network | lvm2 in the image, the cluster-side definition, the Rook add-on, RBD and CephFS StorageClasses, and TopoLVM for node-local volumes |
| 7. Ceph's client traffic on it too | The shim, its route and the public-side definition. The kernel client reaches monitors by Service address through Cilium, so a monitor failover is the case to test |
| 8. An on-prem hub, and day 2 | `storageNetwork` and `rook` in the API, with the operator rendering the definitions, and the Ceph gate on upgrades |

The API, and the operator rendering the cluster side's definition and the
`CephCluster`, are built. The test VMs still write theirs by hand.

### The test site

The first site has four or five machines. Three run the control plane, and
every machine runs workloads and OSDs, with three replicas and a machine as
the failure domain. The fourth machine matters: with only three, Ceph can't
restore the third copy until the lost machine is back. It also leaves room
to reinstall one machine at a time without running short of replicas.

## Open questions

- **Storage NICs.** Whether the test machines have a NIC for storage or
  share a bond with a storage VLAN. A shared bond works, but replication
  then competes with everything else for it.
- **Small sites.** Three replicas need three nodes with disks. Whether
  crucible supports one- and two-node sites, and with what storage, is
  undecided.
- **Where etcd sits.** Ceph recovery can starve etcd of disk I/O. etcd's
  `/var` and the OSDs are on separate disks. The test site runs both on the
  control-plane nodes, so it can measure whether that's enough.
- **Object storage for etcd snapshots.** Snapshots kept only in the
  cluster's own Ceph are lost with it, so they go to an S3 bucket outside
  the cluster or to the site servers. See [Backup and
  restore](self-managed.md#backup-and-restore).
