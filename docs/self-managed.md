# Self-managed clusters (design)

Status: proposal. Nothing here is built yet. The managed path (EKS, GKE, AKS,
DOKS) comes first.

This document covers two things: which clouds crucible supports next, and
how it will run Kubernetes where no cloud runs the control plane for it. The
answer to the second is a small kubeadm-based distribution of crucible's
own: an immutable OS image with its own init, kubeadm, and a node agent, all
reconciled by the cluster's own crucible-operator.

## Providers

| Provider | Kind | Plan |
| --- | --- | --- |
| AWS, GCP, Azure, DigitalOcean | managed | done |
| Linode | self-managed | once self-managed works; standard LKE can't join a VPC |
| Scaleway, OVHcloud | managed | if users ask |
| Hetzner | self-managed | if users ask; the first self-managed target |
| Bare metal, on-prem | self-managed | after Hetzner |

Not planned: Oracle Cloud (OKE). Not used as dependencies: Talos, k3s and
RKE2. crucible's distribution borrows ideas from all three (see below), but
it shouldn't rest on a project whose stewardship it can't count on.
kubeadm, etcd and kine are community projects with no single vendor, and
the parts crucible writes itself (init and the node agent) are its own.

## Why a distribution of our own

A managed cloud gives crucible a control plane and node images. Hetzner and
bare metal give it machines. Something has to install, join and upgrade
Kubernetes on them, and crucible wants that something to be:

- **Declarative.** A node is described by one document, and the operator
  reconciles it like any other resource.
- **Immutable.** The OS is a signed image. Nodes don't drift, because there
  is nothing to change on them.
- **Reachable only through crucible.** No SSH. The node agent is the only way
  in.
- **Self-upgrading.** The cluster's own operator rolls new versions out, in
  keeping with the rule that every cluster reconciles itself.

kubeadm already does the Kubernetes part well. The rest is the image, the
agent and the operator logic, which is what this document describes.

## What we borrow

| From | Idea | In crucible |
| --- | --- | --- |
| Talos | No SSH; nodes managed only through an API | The node agent's gRPC API is the only way in |
| Talos | Its own PID 1 instead of a general-purpose init | `crucible-init`, in Rust, with the gRPC agent kept out of PID 1 |
| Talos | One declarative config document per node | A machine config rendered from the Cluster or NodePool and delivered as user-data |
| Talos | Read-only root that the initramfs pivots into | A UKI with a dm-verity root that `crucible-init` switches into; only `/var` persists |
| Talos | A/B images, rollback, kexec into new kernels | The agent writes the inactive slot; systemd-boot's boot counting; kexec from `crucible-init` |
| Talos | A machine CA separate from the Kubernetes CA (trustd) | Agent certificates signed by a machine CA, issued at join |
| k3s | kine as the datastore | `datastore: Kine`, through kubeadm's external etcd support |
| k3s | Joins pinned to the cluster CA | kubeadm bootstrap tokens with `caCertHashes`, short-lived and per pool |
| k3s | Upgrades driven from inside the cluster | The cluster's own operator drives every upgrade |
| RKE2 | Hardened by default | CIS settings, audit logging and `restricted` Pod Security as the baseline, not a profile |
| RKE2 | Airgap bundles | One versioned bundle of the image, binaries and container images |
| Cluster API's kubeadm control-plane provider | Replace machines rather than mutate them | The `Replace` rollout strategy, the default on clouds |
| Cluster API's kubeadm control-plane provider | Check etcd health and membership before changing a control-plane member | A gate on every control-plane step, whichever strategy is used |
| Cluster API | Machine health checks with remediation | A node that never becomes Ready is replaced, not retried forever |

## The image

![A self-managed node's image and boot](img/self-managed-boot.png)

The OS is one file: a **unified kernel image (UKI)** built with **mkosi**.
It contains the kernel, the initramfs, the kernel command line and the
dm-verity root hash, and it is signed for Secure Boot.

At boot, `crucible-init` runs first from the initramfs (stage 1). It sets
up the dm-verity root from the hash on the kernel command line, mounts it
read-only and switches root into it, then runs again from the new root as
PID 1 (stage 2; see [init](#init)). The root holds `crucible-init`, the node
agent, `crucible-devd`, the container runtime, kubelet and kubeadm at fixed
versions. Persistent state (`/var/lib/kubelet`, the runtime's state,
`/var/lib/etcd`) lives on
a separate partition. Everything else is either part of the image or is
regenerated at boot.

Partitions are A/B. The node agent writes a new version to the inactive
slot, after checking the image's signature. The bootloader is
**systemd-boot**, which is only a UEFI program and doesn't need systemd as
PID 1. Its **automatic boot assessment** gives the new entry a fixed number
of tries, counted in the entry's file name. The node agent marks the boot
good, by renaming that file, only once kubelet is Ready. If that never
happens, the next boot falls back to the old slot, so a bad image rolls
itself back without anyone logging in.

The kernel can also set up the verity root itself, from `dm-mod.create=` on
the command line, with no initramfs at all. Each UKI carries its own command
line, so A/B still works. It needs the storage drivers built into the
kernel rather than as modules, which is worth it for the images crucible
controls.

One image version pins the kernel, the container runtime and the Kubernetes minor
version together. Upgrading Kubernetes means rolling out a new image.

## Bootstrapping

![Bootstrapping a self-managed cluster](img/self-managed-bootstrap.png)

The seed creates the machines and hands each one a machine config as
user-data. The machine config holds:

- the node's role (control plane or worker);
- kubeadm's `InitConfiguration`, `ClusterConfiguration` or
  `JoinConfiguration`;
- the datastore endpoint;
- labels and taints.

The first control-plane node runs `kubeadm init`. The others, and workers,
run `kubeadm join` with a bootstrap token and the CA hash. Bootstrap tokens
expire. After the handoff, the cluster's operator issues fresh ones for each
NodePool when it scales up, so nothing long-lived sits in user-data.

The seed then installs crucible-operator and argocd-agent as it does on
managed clusters. From then on the operator owns its machines, its tokens
and its upgrades.

## Datastore

`Cluster.spec.selfManaged.datastore` chooses one of three:

- **Etcd** (default): stacked etcd on the control-plane nodes, as kubeadm
  sets it up.
- **ExternalEtcd**: an etcd cluster crucible doesn't run, given as endpoints
  and a client certificate.
- **Kine**: kine in front of a SQL database (pivot#209, section 4). kine
  serves the etcd API, so kubeadm treats it as external etcd. Control-plane
  nodes become stateless, which makes replacing them cheap.

## Upgrades

![Rolling out a new node image](img/self-managed-upgrade.png)

Every node change is a rollout that the cluster's operator drives, one node
at a time (or `maxUnavailable` at a time for workers):

1. Cordon and drain the node.
2. For control-plane nodes, check that etcd is healthy and has quorum
   without this member (skipped for Kine).
3. Apply the change, using the pool's strategy:
   - **Replace**: create a new machine from the new image and config, wait
     for it to be Ready, then delete the old one.
   - **InPlace**: the operator calls the node agent's `Upgrade`. The agent
     writes the inactive slot, then asks `crucible-init` for one of:
     - **kexec** into the new UKI if the kernel changed. This skips
       firmware and POST, so the reboot takes seconds.
     - **soft-reboot** if only userspace changed. `crucible-init` stops
       every service, switches root into the new slot and re-executes
       itself, without restarting the kernel.
     - **a full reboot** where kexec is unreliable, or when the pool says
       so.
4. Wait for kubelet to be Ready and for the agent to mark the boot good.
5. Uncordon and move on to the next node.

A failed step stops the rollout and sets a condition on the NodePool or
Cluster. Neither kexec nor soft-reboot keeps containers running: both
restart userspace, so the drain is never skipped. Live kernel patching is
out of scope.

**Replace** is the default on clouds, where a new VM is as fast as an
in-place upgrade and leaves nothing behind. **InPlace** pays off on bare
metal and dedicated servers, where reprovisioning is slow or needs a
person. Each provider declares which strategies it supports.

kexec is unreliable with some GPUs, NICs and firmware, which is why
the reboot method is a per-pool setting.

## Init

![The processes on a self-managed node](img/self-managed-node.png)

A node runs no general-purpose init. PID 1 is `crucible-init`, written in
Rust, and it does as little as it can. If PID 1 exits, the kernel panics,
so nothing that parses input from the network runs in it.

`crucible-init` is one binary with two stages:

- **Stage 1**, in the initramfs: set up the dm-verity root, mount it
  read-only, and switch root into it. With `dm-mod.create=` this stage is
  skipped.
- **Stage 2**, as PID 1 in the real root:
  - mount `/proc`, `/sys`, `/dev`, the cgroup v2 hierarchy and `/var`;
  - reap orphaned processes;
  - start and supervise a fixed list of services, compiled in rather than
    read from unit files: `crucible-devd`, the node agent, the container
    runtime and kubelet;
  - put each service in its own cgroup, and delegate a subtree to the
    container runtime and kubelet;
  - keep each service's output in a ring buffer;
  - shut down, reboot, kexec and soft-reboot.

Its only API is a Unix socket that only root can open. The socket offers
service status, start, stop and restart, log streaming, and reboot with a
mode (full, kexec or soft). It accepts nothing from the network. The list
of services is fixed, so a change to it is a new image, like any other
change to the node.

Without systemd:

- kubelet and the container runtime use the `cgroupfs` cgroup driver, not
  `systemd`.
- Logs come from `crucible-init`'s ring buffer, streamed by the agent, not
  from journald.
- Device events go to `crucible-devd`, not udev (see [Devices](#devices)).
- Networking and time sync are the agent's, not networkd's or timesyncd's.

## The node agent

`crucible-agent` is a separate process, also in Rust, which `crucible-init`
starts first and restarts if it exits. A crash in the agent costs a few
seconds of its API, never the node. It:

- brings up networking and time sync, then fetches the machine config from
  user-data;
- applies the machine config at first boot and runs kubeadm;
- serves a **gRPC API over mTLS** (with tonic) to the cluster's
  crucible-operator;
- writes new images to the inactive slot, and asks `crucible-init` to
  kexec, soft-reboot or reboot;
- marks a boot good once kubelet is Ready;
- streams service logs from `crucible-init`;
- reports the image version and boot slot on the Node object, so
  `kubectl` shows them.

It is the only way into a node. Its API is gRPC rather than annotations on
the Node object, because the cases where an API matters most are the ones
where Kubernetes isn't working: the first boot, and a control plane being
recovered. The agent's API works whether or not kubelet and the API
server do.

The agent's server certificate is signed by a **machine CA**, separate
from the Kubernetes CA, so a leaked kubelet credential can't call the
agent, and the reverse. The agent gets its certificate at join time. Only
the cluster's crucible-operator holds a client certificate.

## Devices

Device events go to `crucible-devd`, a small Rust service. `crucible-init`
starts it before the agent, because NIC drivers may be modules and the agent
needs the network to fetch the machine config. It is a service of its own,
not part of the agent, so that an agent restart never leaves a gap in device
handling. Its input comes from the kernel, not the network.

It:

- listens on the kernel's uevent netlink socket;
- at startup, writes `add` to every `/sys/**/uevent` file, so the kernel
  replays an event for each device present at boot, and one code path
  handles both boot and hotplug;
- loads modules: it looks up a device's `MODALIAS` in `modules.alias`,
  resolves dependencies from `modules.dep`, and calls `finit_module`
  itself, so the image needs neither `modprobe` nor kmod;
- creates the `/dev/disk/by-*` symlinks: `by-partuuid` and `by-partlabel`
  from the GPT, `by-id` from sysfs (NVMe and SCSI serials, WWIDs), and
  `by-uuid` and `by-label` from a small superblock reader for the
  filesystems the image supports (ext4, xfs, vfat);
- applies a small, compiled-in set of ownership and permission rules, such
  as `/dev/kvm` for krun.

It leaves to the kernel what the kernel already does: devtmpfs creates
device nodes, and the kernel loads firmware from `/lib/firmware` itself.
Network interfaces keep the kernel's names; the machine config names them
by MAC address where that matters.

The risk is **compatibility with udev's consumers**. Some CSI node plugins
run `udevadm` in their containers or read udev's database under `/run/udev`
(lsblk reads it too). LVM, multipath and Rook/Ceph's `ceph-volume` depend
on udev's events and database. `crucible-devd` can write the parts of
`/run/udev/data` those tools read, and re-send processed events on udev's
netlink group. How much of that it needs is settled by testing the storage
drivers crucible targets (Hetzner's CSI driver, Rook/Ceph) before it is
built.

If that turns out to be too much to write, the fallback is to package
**eudev** for the pools that need it, as a separate image variant, the way
krun would be (see [Container runtime](#container-runtime)). eudev is C and
links libkmod and libblkid dynamically, so it brings a dynamic loader back
into that variant's root. It also has a small maintainer base. It's a
fallback, not the plan.

## Container runtime

Status: under consideration. Nothing in this section is decided.

**A fully static root.** If every binary on the root is statically linked,
the image has no shared libc, no `ld.so` and no `/lib`. There is no libc to
patch separately, and nothing for `LD_PRELOAD` to hook.

| Binary | Language | How it's static |
| --- | --- | --- |
| `crucible-init`, `crucible-agent`, `crucible-devd` | Rust | Built for `*-unknown-linux-musl` |
| kubelet, kubeadm, CNI plugins | Go | Upstream builds with `CGO_ENABLED=0` |
| CRI-O or containerd | Go | CRI-O's static release bundles (to confirm for the pinned version), or containerd's `containerd-static` release |
| crun | C | crun's static releases, or built against musl |
| `mount`, `mkfs.ext4`, `mkfs.xfs` | C | util-linux, e2fsprogs and xfsprogs built against musl |

kexec, dm-verity and module loading need no binary at all: `crucible-init`
calls `kexec_file_load`, the kernel sets up the verity root from
`dm-mod.create=`, and `crucible-devd` calls `finit_module`. kubeadm's
preflight checks look for host tools such as `nsenter`, `ip`, `iptables`,
`ethtool` and `socat`. Most of those checks are warnings, and a CNI that
runs entirely in containers needs few of the tools. The list should be
pinned for each Kubernetes version.

The C binaries use musl, not static glibc, whose NSS and `dlopen` don't
work when it's linked statically. The Rust binaries use mimalloc or
jemalloc rather than musl's allocator, which is slow under heavy threading.
A static binary can still run from `/var`, so `/var` is mounted `noexec`
except for the runtime's snapshot directory.

**crun** as the OCI runtime, instead of runc. It starts containers faster
and uses less memory, and it's built for cgroup v2, which suits
`cgroupfs`. It would be built without systemd support. It's GPLv2+, so
the image offers its source, as it already must for the kernel. youki, an
OCI runtime in Rust (a CNCF sandbox project), is one to look at again as it
matures.

**CRI-O or containerd:**

- **CRI-O** implements only the CRI, so there's less on the node. Its minor
  versions follow Kubernetes', which fits an image that pins the Kubernetes
  minor. crun is its default runtime. Its pod monitor, conmon-rs, is
  written in Rust. Its drop-in config files are easy for the agent to
  render.
- **containerd** is what EKS, GKE and AKS run. It has more extensions,
  such as the lazy-pulling snapshotters stargz, nydus and SOCI, and more
  vendors behind it.

CRI-O, crun, conmon-rs and libkrun all come largely from one vendor's
`containers` organization. That's a risk to record, not a blocker: CRI-O is
a graduated CNCF project, and the CRI is a standard interface, so switching
runtimes later changes the image and kubelet's runtime endpoint, not the
design. The lean is CRI-O.

**krun** as an optional RuntimeClass. krun is crun built with libkrun, and
it runs each container in a KVM microVM. It needs `/dev/kvm`, which bare
metal has and most cloud VMs don't without nested virtualization, so it's
enabled per pool. crun loads libkrun and libkrunfw as shared libraries,
which a static root can't do, so krun pools would use a separate image
variant that adds a dynamic loader and those two libraries. libkrun's
documentation describes the guest and the VMM as one security context (to
confirm against the current docs). crun-krun keeps the container's
namespaces, cgroups and seccomp profile around the VMM, so krun adds a
layer rather than replacing the container sandbox. A NodePool would select
the variant and list `runtimeClasses: [krun]`. crucible-operator would then
create the `RuntimeClass` with a node selector, so krun pods only land on
those pools. It isn't in the first version.

## API sketch

Only the fields self-managed clusters add. The names aren't final.

```yaml
kind: Cluster
spec:
  version: "1.35"
  selfManaged:
    image: crucible-node-1.35.2-r3
    controlPlane:
      instanceType: cx32
      replicas: 3
    datastore:
      type: Kine            # Etcd | ExternalEtcd | Kine
      kine:
        endpointSecretRef: {name: kine-dsn}
---
kind: NodePool
spec:
  image: crucible-node-1.35.2-r3   # defaults to the Cluster's
  rollout:
    strategy: InPlace       # Replace | InPlace
    reboot: Kexec           # Kexec | Full
    maxUnavailable: 1
```

`status` reports each node's image version and the rollout's progress.
Control-plane machines aren't a NodePool, because their rollout has the
etcd gate and a fixed size.

## Identity

On clouds with no workload identity (Hetzner, bare metal), the cluster's
operator holds the account token itself, just as on DigitalOcean. That
keeps the rule that each cluster reconciles itself, but the token can do
anything in the account. One account or project per cluster keeps a
leaked token from reaching any other cluster.

## Open questions

- **Delivering the PKI.** The first control-plane node needs the cluster
  CA's private key. Putting it in user-data exposes it to the instance
  metadata service. Where the cloud has a secret store the node can read
  with its own identity, use that. Otherwise the CA could be generated on
  the first node and copied to the others over kubeadm's
  `--upload-certs`, which is time-limited.
- **Image distribution.** Where to publish images, how to sign them, and
  whether each provider imports them as cloud images (Hetzner snapshots) or
  boots them some other way (iPXE on bare metal).
- **Issuing agent certificates.** Who signs the agent's certificate at
  join time: crucible-operator, through a CSR the agent presents with its
  bootstrap token, or a small signer on the control-plane nodes, like
  Talos's trustd. The machine CA's key has to live somewhere the operator
  can reach.
- **The agent API's schema.** Which calls the agent offers, which roles
  can call which of them, and how the API is versioned across images.
- **udev compatibility.** How much of udev's database and event format
  `crucible-devd` has to reproduce for the CSI drivers crucible targets,
  and whether any pool needs the eudev variant instead.
- **The container runtime.** CRI-O or containerd, crun, and whether krun
  and image variants are worth their cost. See
  [Container runtime](#container-runtime).
- **Load balancer for the API server.** A cloud load balancer where there is
  one; kube-vip or a VIP on bare metal.

## Phasing

1. Build the image with mkosi, and write `crucible-init` (both stages and
   the service supervisor), `crucible-devd` and the node agent, with only
   first boot and kubeadm init and join. Test it against the Fake provider and local VMs.
2. Add the `selfManaged` API, the bootstrap token issuer, and Replace
   rollouts.
3. Add the agent's gRPC API and machine CA, then InPlace upgrades: slot
   writes, kexec and soft-reboot in `crucible-init`, and the boot
   assessment.
4. Add Hetzner as the first real provider, once someone asks for it.
5. Add Kine and bare metal.
