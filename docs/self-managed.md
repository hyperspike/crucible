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
| Talos | Read-only root that the initramfs pivots into | A signed kernel with a dm-verity root that `crucible-init` switches into; only `/var` persists |
| Talos | A/B images, rollback, kexec into new kernels | The agent writes the inactive slot; UEFI's `BootNext` for a one-time try; kexec from `crucible-init` |
| Talos | systemd-udevd without systemd, built on musl | udevd supervised by `crucible-init` |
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

The OS is two pieces per slot: a **signed kernel** and a **read-only
root**.

The kernel is a single UEFI executable, using the kernel's own EFI stub.
Its initramfs (`crucible-init`'s stage 1) and its command line, which
carries the slot's dm-verity root hash, are built in. It is signed for
Secure Boot. It works like a unified kernel image (UKI), but without
systemd-stub, so nothing from systemd runs before the kernel. The
firmware still measures the whole image into the TPM (PCR 4), so measured
boot still works. What's given up are systemd-stub's extras: credentials,
system extensions and its own PCR measurements. The root is built with
**mkosi**.

At boot, `crucible-init` runs first from the initramfs (stage 1). It sets
up the dm-verity root from the hash on the kernel command line, mounts it
read-only and switches root into it, then runs again from the new root as
PID 1 (stage 2; see [init](#init)). The root holds `crucible-init`, the
node agent, udevd, the storage tools, the container runtime, kubelet and
kubeadm at fixed versions. Persistent state (`/var/lib/kubelet`, the
runtime's state, `/var/lib/etcd`) lives on a separate partition.
Everything else is either part of the image or is regenerated at boot.

The kernel can also set up the verity root itself, from `dm-mod.create=` on
the command line, with no initramfs at all. Each slot's kernel carries its
own command line, so A/B still works. It needs the storage drivers built
into the kernel rather than as modules, which is worth it for the images
crucible controls.

### Booting without a bootloader

There is no bootloader. The firmware's own boot manager starts the kernel
directly, and A/B uses two UEFI variables that every UEFI firmware already
has:

- **`BootOrder`** lists the boot entries to try, in order. The slot that
  last came up healthy is first.
- **`BootNext`** names an entry to boot **once**. The firmware clears it as
  it boots, so a failed boot falls back to `BootOrder`.

An in-place upgrade:

1. The agent writes the new kernel and root to the inactive slot, after
   checking the image's signature, and creates or updates that slot's boot
   entry.
2. It sets `BootNext` to the new slot, and `crucible-init` reboots (kexec
   and soft-reboot skip the firmware; see [Upgrades](#upgrades)).
3. If the new slot comes up and kubelet is Ready, the agent moves it to the
   front of `BootOrder`. The upgrade is committed.
4. If it never gets there, the next boot follows `BootOrder` back to the
   old slot. A kernel panic reboots on its own (`panic=` on the command
   line), and a hang is reset by the hardware watchdog, which
   `crucible-init` keeps fed only while the node is healthy.

The agent changes these variables through `efivarfs`. A bad image rolls
itself back without anyone logging in, and no bootloader code runs at all.

**Cloud nodes skip this.** Cloud pools upgrade by replacing machines, so
they never switch slots. A cloud image has one kernel at the default
removable-media path (`\EFI\BOOT\BOOTX64.EFI`) and writes no UEFI
variables, which matters because whether a cloud VM keeps its UEFI
variables varies by provider.

**The fallback is `crucible-boot`.** Some firmware handles writes to its
variable store badly, or ignores `BootOrder`. If testing on real hardware
shows that, `crucible-boot` takes over: a small UEFI program in Rust (the
`uefi` crate, `x86_64-unknown-uefi`). It keeps its own try counter, in a
UEFI variable or on the EFI system partition, picks a slot, and starts its
kernel through the firmware's `LoadImage`, so Secure Boot still checks
every kernel. It's only built if the firmware variables prove unreliable
somewhere crucible needs to run, because a bootloader bug can leave a
machine unbootable.

**Legacy BIOS.** A provider whose machines boot only in BIOS mode needs a
BIOS bootloader (GRUB or syslinux), whatever else is chosen, and is
decided per provider. Hetzner's newer dedicated servers are UEFI-only;
whether Hetzner Cloud VMs boot UEFI is still to be checked.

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
     - **kexec** into the new slot's kernel if the kernel changed. This skips
       firmware and POST, so the reboot takes seconds.
     - **soft-reboot** if only userspace changed. `crucible-init` stops
       every service, switches root into the new slot and re-executes
       itself, without restarting the kernel.
     - **a full reboot** where kexec is unreliable, or when the pool says
       so.
4. Wait for kubelet to be Ready and for the agent to commit the slot
   (see [Booting without a bootloader](#booting-without-a-bootloader)).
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
    read from unit files: udevd, the node agent, the container runtime,
    kubelet, and the storage daemons the machine config turns on;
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
- Device events go to systemd-udevd, run on its own (see
  [Devices and storage](#devices-and-storage)).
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

## Devices and storage

Self-managed nodes must support CSI drivers, multipath, LVM and Rook/Ceph.
That decides how device events are handled.

Those stacks don't just read udev's database. They ship udev rules that
call back into their own tools:

- device-mapper's rules run `dmsetup udevcomplete` to release a semaphore
  that LVM and `dmsetup` wait on. Without that handshake, LVM commands hang
  or must run with udev sync turned off;
- multipath's rules run `multipath -u` to claim a path device and set
  `DM_MULTIPATH_DEVICE_PATH`, so other rules leave it alone. multipathd
  listens to udev's processed events, not the kernel's raw ones;
- the `ID_SERIAL`, `ID_WWN` and similar properties that CSI drivers,
  multipath and Ceph identify disks by come from udev's built-in probes;
- Rook's `ceph-volume` runs `udevadm`, LVM and `lsblk` in its container
  against the host's `/run/udev`.

A device manager of crucible's own would have to interpret udev rules and
follow every upstream change to them, which is to say it would be udev. So
the image runs **systemd-udevd**, on its own, supervised by
`crucible-init`. systemd-udevd doesn't need systemd as PID 1. Talos does
the same: it builds udevd from upstream systemd with `-Dlibc=musl` and
`-Dlink-udev-shared=false`, keeps only `udevadm` (which `systemd-udevd`
links to), prunes the desktop rules, and builds the hardware database when
it builds the image. A Rust device manager can come back later, if ever,
as a rules-compatible udev; it isn't on the plan.

The image carries what these stacks need on the host:

| For | On the host |
| --- | --- |
| Every CSI driver | udevd and its database, `/dev/disk/by-*` |
| LVM; Rook OSDs in some layouts | lvm2, with udev sync and udev rules; dmeventd for thin pools and RAID |
| Multipath | multipathd, its udev rules, `/etc/multipath.conf` |
| iSCSI CSI drivers (Longhorn, democratic-csi, Trident and others) | iscsid and `iscsiadm`, and a per-node initiator name |
| NVMe over Fabrics | nvme-cli and a per-node host NQN |
| Rook/Ceph | the `rbd` and `ceph` kernel modules (`nbd` optional) |

**Optional services.** iscsid, multipathd and dmeventd are on
`crucible-init`'s fixed list of services, but start only when the machine
config turns them on. The list stays in the image; the config only
switches entries on and off.

**`/etc` on a read-only root.** The initiator name and host NQN are unique
to each node, and multipath's configuration is set per pool. At boot the
agent builds `/etc` as a tmpfs from the image's defaults and the machine
config, and keeps the per-node identities in `/var`, so they survive
upgrades.

## Container runtime

Decided: shared musl, CRI-O and crun. Still under consideration: krun.

**The root's libc is shared musl.** A fully static root, with no shared
libc at all, can't carry the storage stacks: multipath-tools loads its
path checkers and prioritizers as shared libraries, and udevd, lvm2,
open-iscsi and multipath link C libraries such as liburcu, libaio and
json-c. Talos shows the whole set builds on musl, so the root has musl's
shared libc rather than glibc. crucible's own binaries are still static:

| Binary | Language | Linking |
| --- | --- | --- |
| `crucible-init`, `crucible-agent` | Rust | Static, built for `*-unknown-linux-musl` |
| kubelet, kubeadm, CNI plugins | Go | Static: upstream builds with `CGO_ENABLED=0` |
| CRI-O | Go | Static release bundles (to confirm for the pinned version) |
| lvm2 | C | Static, as Talos builds it |
| udevd, multipath-tools, open-iscsi, crun | C | Dynamic, against musl |

kexec and dm-verity need no binary: `crucible-init` calls
`kexec_file_load`, and the kernel sets up the verity root from
`dm-mod.create=`. kubeadm's preflight checks look for host tools such as
`nsenter`, `ip`, `iptables`, `ethtool` and `socat`. Most of those checks
are warnings, and a CNI that runs entirely in containers needs few of the
tools. The list should be pinned for each Kubernetes version.

What musl means for the tools on the root:

- **Allocation.** musl's allocator is slow under heavy multithreaded
  allocation, and nothing on the root but the agent allocates that way.
  The Go binaries have their own allocator. The C tools are short-lived,
  single-threaded, or allocate rarely (multipathd and dmeventd check paths
  every few seconds). The agent (tokio, tonic, rustls) links mimalloc. If
  multipathd ever shows allocator contention, musl lets a shared library
  replace `malloc` for that one daemon.
- **Thread stacks.** musl gives new threads 128 KiB of stack, where glibc
  gives 8 MiB. Multithreaded C daemons that don't set a size can overflow
  on a deep path under load, so multipathd and dmeventd are built with an
  explicit default (`-Wl,-z,stack-size=`), which musl honours. Go and Rust
  set their own thread stacks.
- **lvm2's memory locking.** lvm2 reserves and locks memory while a device
  is suspended. That code was written with glibc in mind; Alpine and Talos
  run it on musl, and phase 1 tests snapshots and resizes under memory
  pressure, not just creation.
- **DNS.** musl's resolver gained TCP fallback in 1.2.4, and treats search
  domains a little differently from glibc. The image pins musl 1.2.4 or
  later. The Go binaries use Go's own resolver.
- **GPUs.** NVIDIA's userspace libraries and container toolkit are built
  only for glibc. GPU pools would carry a glibc runtime for them alone, kept
  apart from the rest of the root, much as Talos ships glibc as a separate
  extension for NVIDIA. This is the one place an image variant comes back.
- **Binaries drivers copy onto the host.** A few CSI drivers and storage
  agents copy their own glibc binaries to the host and run them there.
  Those won't run on a musl root, and `/var` is mounted `noexec` except
  for the runtime's snapshot directory, which blocks them anyway. Drivers
  that run the host's own tools through `nsenter`, as most iSCSI drivers do
  with `iscsiadm`, work.

**The OCI runtime is crun**, not runc. It starts containers faster and
uses less memory, and it's built for cgroup v2, which suits `cgroupfs`.
It's built without systemd support. It's GPLv2+, so
the image offers its source, as it already must for the kernel. youki, an
OCI runtime in Rust (a CNCF sandbox project), is one to look at again as it
matures.

**The CRI runtime is CRI-O**, not containerd:

- It implements only the CRI, so there's less on the node.
- Its minor versions follow Kubernetes', which fits an image that pins the
  Kubernetes minor.
- crun is its default runtime, and krun is a first-class runtime handler.
- It checks image signatures at pull time natively (`policy.json` and
  sigstore).
- It does lazy pulling through containers/storage: `zstd:chunked` partial
  pulls, and eStargz through an additional layer store.
- It supports NRI.
- Its pod monitor, conmon-rs, is written in Rust, and its drop-in config
  files are easy for the agent to render.

containerd's plugins mostly have CRI-O equivalents. What CRI-O doesn't
have is the devmapper snapshotter, which only Kata and Firecracker need,
and the nydus and SOCI lazy-pulling snapshotters. What containerd has
that CRI-O doesn't is wider use (EKS, GKE and AKS run it) and more
vendors behind it.

That is the risk taken on: CRI-O, crun, conmon-rs and libkrun all come
largely from one vendor's `containers` organization. It's recorded, not a
blocker. CRI-O is a graduated CNCF project, crun and conmon-rs are small
enough to maintain if ever needed, and the CRI and OCI runtime spec are
standard interfaces, so switching to containerd later changes the image
and kubelet's runtime endpoint, not the design.

**krun** as an optional RuntimeClass, for sandboxing untrusted code such
as AI agents' (see [Agent sandboxing](#agent-sandboxing)). krun is crun
built with libkrun, and it runs each container in a KVM microVM. crun
loads libkrun and libkrunfw as shared libraries, which the root's shared
musl allows, so krun needs no image of its own.

## Agent sandboxing

Status: under consideration.

Code that an AI agent writes and runs is untrusted. A plain container
shares the host kernel, so one kernel exploit escapes it. Agent platforms
isolate that code with a VM or a user-space kernel instead. crucible can
offer **krun** for this, as a RuntimeClass on pools that support it.

**Why krun.** Code in a krun guest has to escape three layers to reach the
host: the guest kernel, the VMM (libkrun, written in Rust), and the
container sandbox (namespaces, cgroups and seccomp) that crun still sets
up around the VMM. Each container gets its own microVM, with few devices
and a quick boot, and libkrun names AI agent sandboxes among its use
cases. It also costs crucible little: CRI-O runs krun as a runtime
handler, and crun is already the OCI runtime.

**The VM boundary isn't the whole sandbox.** libkrun's security model says
the VMM acts as a proxy for the guest: anything the VMM can reach on the
host, the guest can reach through it. In crun-krun the VMM runs inside the
pod's namespaces, so the guest gets the pod's reach, and sandbox pods have
to be locked down as tightly as the code they run is distrusted:

- **NetworkPolicy on every sandbox pod.** TSI, krun's default networking,
  proxies the guest's sockets through the pod's network namespace.
- **No hostPath volumes.** virtio-fs exposes what the container can see.
- **No host Unix sockets in view.** TSI can forward the guest's `AF_UNIX`
  connections to sockets the VMM can see.

crucible-operator enforces these on krun pools with an admission policy,
rather than trusting each workload to get them right.

**Limits:**

- It needs `/dev/kvm`. Bare metal and dedicated servers have it; most cloud
  VMs don't without nested virtualization. Sandboxes run on the pools that
  have it.
- With TSI, the guest can't listen on UDP sockets.
- Each container is its own VM, so sidecars in a pod don't share a kernel.
- There's no CUDA, so sandboxes that need a GPU can't use it.
- Its main user is Podman, not Kubernetes.

**Orchestration.** The Kubernetes [Agent
Sandbox](https://github.com/kubernetes-sigs/agent-sandbox) project
(`Sandbox`, `SandboxTemplate`, `SandboxClaim`, `SandboxWarmPool`) manages
sandboxes and warm pools, and leaves isolation to whatever runtime a
`RuntimeClass` names. crucible doesn't need an API of its own for
sandboxes: it provides the krun RuntimeClass on the right pools, and Agent
Sandbox's templates select it. Agent Sandbox documents gVisor and Kata,
not krun, so the combination needs testing.

**Alternatives:**

| | krun | Kata Containers | gVisor |
| --- | --- | --- | --- |
| Isolation | microVM, inside the container sandbox | Full VM (QEMU, Cloud Hypervisor or Firecracker) | A kernel in user space |
| Needs KVM | Yes | Yes | No |
| Overhead | Low | Higher | Low memory; slower I/O and system calls |
| Governance | Led by Red Hat | OpenInfra Foundation, several vendors | Led by Google |
| Agent Sandbox | Untested | Documented | The default |

Kata is the fallback if krun's Kubernetes integration falls short: it's
the most vendor-neutral of the three, but heavier. gVisor is the only one
that works on cloud VMs without KVM. It would be worth taking on only if
agent sandboxes are needed on cloud pools, since it's another project led
by a single vendor.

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
  runtimeClasses: [krun]    # RuntimeClasses this pool offers; needs /dev/kvm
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
- **Secure Boot keys.** Whether nodes trust crucible's own keys, enrolled
  in the firmware (possible on bare metal, and on clouds that allow custom
  UEFI keys), or a Microsoft-signed shim, which brings shim's review
  process. Either way the kernel, and `crucible-boot` if it's ever built,
  is signed with crucible's key.
- **Firmware and `BootNext`.** Which hardware honours `BootNext` and
  `BootOrder` reliably, and whether any target needs `crucible-boot`.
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
- **GPU pools.** How the glibc runtime for NVIDIA's libraries is shipped
  (an image variant, or a signed extension mounted next to the root) and
  kept apart from the musl root.
- **Storage daemons in containers or on the root.** Talos runs multipathd
  and iscsid as extension services in containers. Supervising them
  directly from `crucible-init` is simpler; running them in containers
  keeps their libraries off the root.
- **krun for agent sandboxes.** Whether it holds up on Kubernetes, which
  pools offer it, and whether Kata or gVisor is needed alongside it. See
  [Agent sandboxing](#agent-sandboxing).
- **Load balancer for the API server.** A cloud load balancer where there is
  one; kube-vip or a VIP on bare metal.

## Phasing

1. Build the image with mkosi, and write `crucible-init` (both stages and
   the service supervisor) and the node agent, with only first boot and
   kubeadm init and join. Test it against the Fake provider and local VMs.
   Its exit criteria include running Rook/Ceph, an iSCSI CSI driver with
   multipath, and LVM thin provisioning.
2. Add the `selfManaged` API, the bootstrap token issuer, and Replace
   rollouts.
3. Add the agent's gRPC API and machine CA, then InPlace upgrades: slot
   writes, kexec and soft-reboot in `crucible-init`, and the boot
   assessment.
4. Add Hetzner as the first real provider, once someone asks for it.
5. Add Kine and bare metal.
6. Try krun for agent sandboxes on a KVM pool: `exec`, logs, attach and
   port-forward through CRI-O, Agent Sandbox warm pools and how fast they
   start, and the admission policy. Choose krun or Kata on the results.
