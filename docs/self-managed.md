# Self-managed clusters (design)

Status: being built, bare metal first; see [Milestones](#milestones). The
managed path (EKS, GKE, AKS, DOKS) is done.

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
| Bare metal, on-prem | self-managed | the first self-managed target, being built: the `BareMetal` provider reports on a cluster's machines and nodes ([Resources](resources.md#bare-metal)); see the [on-prem plan](on-prem.md) |
| Hetzner | self-managed | if users ask |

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
system extensions and its own PCR measurements.

The root is built in **containers**, in stages pinned by digest, then turned
into an EROFS image with a dm-verity hash tree. mkosi was the first choice,
but it assembles images from a distribution's packages and supports no musl
distribution, and the root is [musl](#container-runtime).

**A root is found by its hash.** The root partition's UUID is the first 128
bits of the dm-verity root hash, and the hash partition's is the last 128
bits, as in the Discoverable Partitions Specification. The kernel's command
line then names no slot, so one signed kernel per release works in either
slot. Two slots never hold the same release, because their partitions would
have the same UUIDs.

At boot, `crucible-init` runs first from the initramfs (stage 1). It sets
up the dm-verity root from the hash on the kernel command line, mounts it
read-only and switches root into it, then runs again from the new root as
PID 1 (stage 2; see [init](#init)). The root holds `crucible-init`, the
node agent, udevd, the storage tools, the container runtime, kubelet and
kubeadm at fixed versions. Persistent state (`/var/lib/kubelet`, the
runtime's state, `/var/lib/etcd`) lives on a separate partition.
Everything else is either part of the image or is regenerated at boot.

The kernel can also set up the verity root itself, from `dm-mod.create=` on
the command line, with no initramfs at all. It names the partitions by the
same UUIDs, so A/B still works. It needs the storage drivers built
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

Each slot has a boot entry of its own, `crucible-a` and `crucible-b`, for
its kernel on the EFI system partition. An in-place upgrade:

1. The agent writes the new kernel and root to the inactive slot, after
   checking them against the release it was ordered to take, and creates or
   updates that slot's boot entry.
2. It sets `BootNext` to the new slot, and `crucible-init` kexecs into it,
   or reboots (see [Upgrades](#upgrades)).
3. The first time the new slot comes up through the firmware and kubelet is
   Ready, the agent moves it to the front of `BootOrder` and copies its
   kernel to `EFI/BOOT/BOOTX64.EFI`. The upgrade is committed. After a kexec
   that waits for the next full reboot, because the firmware never started
   the slot ([Kexec](node-trust.md#kexec)). Until then the old slot is the
   way back, so it isn't written over: the next upgrade of a node that has
   one uncommitted does a full reboot first.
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

The agent reads it from `/var/lib/crucible/machine.json`. So far it holds
the hostname, interfaces (found by MAC address, with static addresses), name
servers and kubeadm's configuration. Test clusters also pass the cluster's CA
in it, which real ones must not (see [The cluster's CA](#the-clusters-ca)).
DHCP, bonds and VLANs aren't implemented yet.

The first control-plane node runs `kubeadm init`, without kube-proxy or
CoreDNS (`proxy.disabled` and `dns.disabled` in `ClusterConfiguration`; see
[Networking](#networking)): CoreDNS is one of the seed's add-ons. The
others, and workers, run `kubeadm join` with a bootstrap token and the CA
hash. Bootstrap tokens
expire. After the handoff, the cluster's operator issues fresh ones for each
NodePool when it scales up, so nothing long-lived sits in user-data.

The seed then installs Cilium, because no pod networking or Service
routing exists until it runs, and then crucible-operator and argocd-agent
as it does on managed clusters. From then on the operator owns its
machines, its tokens and its upgrades.

## Bare metal provisioning

![Provisioning a bare-metal machine](img/self-managed-baremetal.png)

A cloud creates a machine and hands it user-data. Bare metal does neither:
something has to power the machine on, boot it from the network, install
the image and get the machine config to it, without a metadata service.
The no-bootloader design helps here, because the kernel is already a
single signed UEFI executable that firmware can fetch over the network.

### Booting from the network

- **UEFI HTTP Boot first, no TFTP.** The firmware fetches the signed
  kernel over HTTP(S), and Secure Boot checks it as it would from disk.
  Network cards whose firmware can't do HTTP Boot chain-load iPXE instead.
- **proxyDHCP.** The site's DHCP server keeps handing out addresses;
  crucible answers only the network-boot part of the request, so it never
  has to take over a site's DHCP. dnsmasq and Tinkerbell's boot server work
  this way. A site can still have crucible or its router hand out addresses
  and boot options instead; see [DHCP and DNS](#dhcp-and-dns).
- **TFTP only where the firmware needs it.** A BMC may be able to ask for
  a `Pxe` boot and not an HTTP one (OpenBMC's Redfish server is like this),
  and what the firmware does with that varies. The boot server therefore
  also serves iPXE over TFTP, for machines that never try HTTP Boot.

### The installer kernel

A node's own kernel can't install it. Its command line is built in and
expects a root on a disk, and a blank machine has none. So each release has
a second signed kernel, the **installer**: the same kernel build, with an
initramfs that holds only `crucible-init` and `crucible-installer`. It needs
no root. Its command line carries the hashes of the release's root and of the
node's kernel, so an installer can only install the release it was signed
with, and can't be given an older kernel that was also signed.

`crucible-init` runs in the installer's initramfs as PID 1 and starts
`crucible-installer`. PID 1 still never touches the network. The installer:

1. finds the boot server from the DHCP and proxyDHCP answers, because a
   built-in command line can't name it;
2. syncs the clock, so the boot server's certificate checks out;
3. attests with the TPM and fetches the machine config (see
   [Machine identity](#machine-identity)). If the machine already has a node,
   it also asks for its orders, and without any it boots that node again;
4. fetches the root image and the node's signed kernel into memory, and checks
   both against its command line. The disk isn't touched before that;
5. picks the install disk by rule (size, model or serial). It writes only to
   an empty disk or to one that has a node on it, so Rook's are left alone;
6. writes the first slot, its boot entry and `BootOrder`, and the kernel last,
   so a machine that loses power halfway boots from the network again. The
   second slot stays empty until the first [upgrade](#the-disks-layout);
7. reboots into the installed node, which joins with kubeadm.

Step 2 and the attestation in step 3 aren't built yet, and the boot server
still speaks plain HTTP; see [node/README.md](../node/README.md#installing).

The agent trusts the machine config's signature rather than the server it
came from; see [Signed machine configs](node-trust.md#signed-machine-configs).

### Who serves the boot

The rule that every cluster reconciles itself applies to bare metal too:

- **The first cluster at a site** is booted by the seed, which runs on a
  machine at the site (a laptop or a small host) as `crucible seed site`
  with a built-in boot server. Built: see
  [Bootstrapping a hub](hub-bootstrap.md#on-bare-metal).
- **After the handoff**, the cluster runs its own boot server, as a
  host-network DaemonSet on its control-plane nodes, and boots its own new
  machines. No other cluster serves it.
- **A site with [site servers](#site-servers)** boots every cluster's machines
  from those instead.

### Site servers

Status: proposal.

Some things have to work before any node does. A node that needs [a key from
the network](node-trust.md#a-key-from-the-network) can't get it from a cluster
that hasn't started, and a blank machine can't get an address or a kernel from
one that doesn't exist yet. A site can have two small machines for this, which
aren't nodes of any cluster:

| Service | What for | Two of them |
| --- | --- | --- |
| Boot keys | Opens `/var` on nodes that need it | Both have every key |
| Boot files, over HTTP | The installer and the node image. TFTP only for firmware that needs it | The same files on both |
| DHCP | Addresses for machines that aren't installed yet, and for BMCs; and where to boot from | The same reservations on both, and separate ranges for machines nobody knows |
| DNS | The API server's name, the nodes and the BMCs; forwards the rest | The same records on both; nodes list both |
| NTP | The clock, which certificates and tokens depend on | Nodes use both |

None of it needs the two to agree on anything while they run, so there's no
failover to go wrong: either can be off. A node has the address and public key
of each, and stays with one for a whole [exchange](node-attestation.md),
because the other doesn't know the session. So they don't share an address or
a DNS name. The machine config has room for only one server today.

**An installed node still needs none of it to boot,** except its boot key if it
uses one. Its addresses are in its machine config, not from DHCP, and names
that the control plane needs to start must not depend on DNS either.

**They can't change a cluster.** They're shared by the clusters at a site, so
they hold no cluster's credentials. Each cluster pushes what they serve: its
machines' signed configs, which machines are accepted, the releases they may
run, and its DNS records. Join tokens come from a server in the cluster
itself. Someone who takes over a site server can stop machines from
booting and send names to the wrong place. They can't run an OS of their own
on a node or sign a machine config, and the boot keys open nothing without
the nodes' TPMs.

**New machines** announce themselves to the site server they booted from,
which keeps the announcements, and every cluster at the site fetches them. A
person accepts the machine in the cluster that should have it, and a site
server refuses a second cluster that claims the same one. A site server could
invent a machine this way, but not get it a token: for that the machine
attests to the cluster.

**The first cluster** has nothing to join yet, so one of the site servers
gives out its tokens and records its CA. Only one, or the other wouldn't
notice a machine that comes back with a different CA. Once the cluster is up,
its machines' files are removed from that server, or it would go on giving
out that cluster's token.

**The key server is kept apart from the rest.** DHCP, DNS and TFTP parse
packets from anyone on the network. Each service is a process of its own with
a user of its own, and only the key server's can read the boot keys.

**crucible serves DHCP and DNS itself,** as [DHCP and DNS](#dhcp-and-dns)
says, beside the boot files and the keys; chrony does NTP. `crucible netboot
--dhcp=serve` hands out addresses and the boot options instead of answering
proxyDHCP. The installer takes the boot server's address from option 67, so
the URL goes there and not only in the packet's header. A site that keeps its
own DHCP server uses proxyDHCP as before.

They run an ordinary Linux distribution at first. They have fixed addresses,
start without each other, and need no network service themselves. The node's
OS could replace it later.

**One per site is enough to begin with,** if losing it means only that nodes
with a boot key can't restart until it's replaced or their recovery key is
used.

### Power and the BMC

crucible-operator drives each machine's BMC (its out-of-band management
controller) to set a one-time network boot and power-cycle it. Replace
rollouts, reprovisioning and health-check remediation on bare metal all
depend on this.

- **Redfish** is the API crucible uses: a DMTF standard, over HTTPS. [Repair
  uses it](resources.md#power) to turn a machine on, restart it, or boot it from
  the network. The rest of this section isn't built.
- **IPMI over the network** is the fallback for older BMCs. Its
  authentication is weak (RAKP lets an attacker recover password hashes,
  and some BMCs allow cipher 0), so BMCs belong on an isolated management
  network either way.
- **IPMI in band** gives the node its own BMC through the kernel's IPMI
  drivers (`ipmi_si`, `ipmi_devintf`; OpenIPMI is the userspace library
  for them). The agent uses it for three things:
  - **The watchdog.** `ipmi_watchdog` makes the BMC the hardware watchdog
    that resets a hung boot (see
    [Booting without a bootloader](#booting-without-a-bootloader)).
  - **Enrolling BMC credentials.** In install mode the agent creates a
    BMC user with a random password and hands it to the operator, so
    nobody types BMC passwords into a Secret.
  - **Hardware health.** Sensors and the system event log, reported on the
    Node.

The BMC credentials are held by the cluster itself, which is consistent
with the rule: no other cluster can power its machines.

### Machine identity

A machine asking to boot is unauthenticated, but its machine config
carries a bootstrap token. A MAC address is easy to spoof, so it can't be
what decides who gets secrets.

- Each machine proves its identity with its **TPM**: the boot server
  checks the endorsement key (EK) certificate, and a credential activation
  proves the key is in that TPM.
- A machine crucible hasn't seen before is recorded in a **Pending** state
  with its EK, serial and MACs, and gets nothing until it's accepted, by a
  person or by a policy that matches known serials or EKs.
- The machine config, including the bootstrap token, is only handed to an
  accepted machine that has just attested. It is never in the boot image.

The [`Machine`](resources.md#machine) kind is the inventory. A person accepting
a machine, the TPM's certificate, the facts and the BMC are built; the pool and
the policy aren't. This is what it will become:

```yaml
kind: Machine
spec:
  pool: workers            # the NodePool it's assigned to, once accepted
  accepted: true
  bmc:
    address: https://10.0.0.21
    credentialsSecretRef: {name: bmc-r1-u21}   # to be written by the agent's enrolment
  installDisk: {minSize: 400Gi, model: "SAMSUNG*"}
status:
  phase: Provisioned       # Pending | Accepted | Installing | Provisioned
  ekHash: sha256:…
  serial: J3X21A
  macs: ["3c:fd:fe:…"]
```

On clouds, crucible creates a NodePool's machines itself. On bare metal,
a NodePool draws from accepted Machines assigned to it.

### The cluster's CA

No private key travels in a machine config or user-data:

- The first control-plane node makes the CA itself, and its key stays on the
  encrypted `/var`.
- The machine config holds only a public key, the admin's, as
  `kubeadm.admin`. The seed will have one of its own.
- While the node [attests](node-attestation.md#a-new-cluster) it sends back the
  CA's certificate and one it issued for that key. The TPM vouches for both,
  so the site knows which machine made the CA. The node opens no port for it.
- The admin's certificate is good for a day, which is meant for setting up
  another way in. It's in the group `kubeadm:cluster-admins`, whose rights
  come from a ClusterRoleBinding and can be taken away.
- The CA's hash goes in the other nodes' join configuration.

**Who else can get the key.** Whoever is root on the node, and whoever holds
the site's offline `recoveryKey`, because that opens `/var`. Without a
`recoveryKey` there's another risk: if the node's TPM is lost, so is the CA's
key. The node logs a warning then.

With one control-plane node, that's the only copy of the key. The next section is
how there are more.

### More control-plane nodes

Tracked in [#53](https://github.com/hyperspike/crucible/issues/53). Built,
except where it says otherwise.

Three control-plane nodes keep a cluster working when one of them is lost. Two
are no better than one, because etcd needs a majority. The second and third
need two things that the first one has.

**The cluster's keys.** A control-plane node needs the keys of the cluster's
CA, of etcd's CA and of the front proxy's, and the key that signs service
account tokens. Whoever has them owns the cluster, so they aren't given to
whatever the API server says is a control-plane node:

1. The site says which machine is one, in its signed machine config:
   `"action": "Join"` with `"controlPlane": true`.
2. The new machine connects to a control-plane node in `apiServers`, on port
   7444, and sends its signed config and its TPM's public keys.
3. The agent there checks the config's signature against the site key that its
   own TPM remembers, that the config says `controlPlane`, and that it's for
   the machine whose ID is the hash of that endorsement key. It answers with a
   random number.
4. The machine attests to the server its config names, which
   [signs that number](node-attestation.md#being-vouched-for) along with the
   machine's ID. So the server says that the machine runs the site's OS now.
5. The agent checks that signature, encrypts the keys to the machine's TPM and
   sends them.
6. The machine checks that the CA is the one in its kubeadm config's
   `caCertHashes` and that it got that CA's key. Then it gets its token, gives
   up attesting, and joins.

So two parties have to agree: the site, which signed the config, and its
server, which saw the machine attest. Neither the server alone nor someone who
can write any object in the cluster can get the keys sent elsewhere. Nothing is
stored on the way. What remains:

- A config that was once signed for a control-plane machine stays valid proof.
  So a machine taken out of the control plane could ask for the keys again,
  if the server still accepted it. Retiring its `Machine` stops that, and
  [withdraws it](node-trust.md#withdrawing-a-machine) from the key servers.
- Whoever has the server's key and a machine that the site chose can vouch for
  that machine whatever it runs.

kubeadm's `--upload-certs` isn't used. It stores the same keys under a symmetric
key that would have to reach the node some other way.

**An address for the API server that outlives any one node.**

- **Nodes use a proxy of their own.** The agent listens on `127.0.0.1:7443` and
  passes connections on to a control-plane node that answers, its own first.
  The addresses are `apiServers` in the machine config. kubeadm's
  `controlPlaneEndpoint` and Cilium's `k8sServiceHost` are this address, so a
  node needs nothing from the network but one API server, and nothing has to
  move when a control-plane node is lost.
- **People and programs outside use one address that Cilium announces over
  BGP:** a `LoadBalancer` Service in front of the API servers. Nodes can't use
  it, because Cilium needs the API server before it can announce anything. It's
  also gone when Cilium is down, so whoever repairs the cluster uses a
  control-plane node's address.

  Only control-plane nodes whose own API server is ready announce it, so the
  router stops using one that's lost within nine seconds. See [how to set it
  up](../node/README.md#an-address-for-people).

The API server's certificate has to have that address, and a DNS name for it,
in `certSANs` from the start. `controlPlaneEndpoint` can't easily be changed
later, because every kubeconfig has it.

The proxy only checks that a server accepts connections, not that it works.

**Learning of new ones.** `apiServers` is only where a node starts. Once it has
joined, the agent reads the cluster's own list every five minutes, the endpoints
of the `kubernetes` Service, and keeps it on `/var` for the next boot. So adding a
control-plane node doesn't mean signing a new config for every other node. The
list needs no protection: a wrong address can't pass for the API server,
because whoever connects checks its certificate. The configured ones stay in
use beside it, and so do the last few it knew: the cluster drops a server from
its list while it's down. The agent reads the list with kubelet's certificate, as
every node may.

**Why not gossip.** Nodes could tell each other which control-plane nodes there
are. They'd still need some addresses to start from, and it adds a port, a
shared key and a second opinion of who's in the cluster. It would help only if
every address a node knows were replaced while it was off. [Repair
doesn't need it](node-trust.md#why-not-gossip) either.

There's no kube-vip. It would be one more image that holds the cluster's
credentials.

**Order.** The first node runs `kubeadm init`. The others run `kubeadm join`,
which adds each one to etcd as a learner before it counts for the majority.
etcd takes one new member at a time, so a node that's refused tries again.

**Losing one for good.** Its etcd member and its `Node` have to be removed before
a replacement joins. A person [retires](node-trust.md#replacing-a-control-plane-node)
its `Machine`, and another control-plane node removes the member.

**Done when** the VM test makes a cluster of three control-plane nodes, powers off
each in turn, the first included, and the API server still takes writes; and
when a machine whose config doesn't say `controlPlane` can't get the keys,
even with a `Machine` that claims it.

### DHCP and DNS

Status: built. Item 4 of
[#53](https://github.com/hyperspike/crucible/issues/53): *done when* a cluster
can be installed both ways below, which the VM tests do.

A site's DHCP gives blank machines an address and tells their firmware where
to boot from. Its DNS has names for the API server and the nodes, and resolves
everything else for them. Either the site's router does both, and crucible
configures it, or the [site servers](#site-servers) do, with crucible's own
DHCP and DNS servers.

**What's served is the same both ways.** crucible works out one list, and
configures the router with it, or serves it from the site servers:

| Entry | From | What for |
| --- | --- | --- |
| A static lease for each node: its MAC, address and hostname | The interface that has the node's address, with the MAC its machine config gives it | The DHCP server never gives a node's address to another machine |
| The boot options: option 60 `HTTPClient` and option 67 the installer's URL, only to requests whose option 60 starts with `HTTPClient` | The boot server's address | Firmware boots the installer. It works across subnets, where proxyDHCP doesn't |
| An A record for each node, `<hostname>.<domain>` | The same leases | People and tools reach nodes by name |
| An A record for the API server, `<name>.<domain>` | The [API address](#more-control-plane-nodes) | People and programs outside the cluster |

Installed nodes still need none of it to boot: their addresses are in their
machine configs, and nothing that starts the control plane looks up a name. A
node's resolvers are the `nameservers` in its machine config: the router, or
both site servers.

**`crucible netboot --dhcp` says which DHCP it does:** `proxy`, the default,
answers only the boot part, as today; `serve` is a whole DHCP server, on the
site servers; `off` is for a site whose router sends the boot options itself,
because two answers would race. A site whose DHCP server can't be configured
keeps proxyDHCP, on the machines' own layer-2 network.

#### The router does them

This is the DHCP and DNS part of [Network devices](#network-devices), on
MikroTik RouterOS v7, and comes first; BGP peers and switch ports follow. Each
cluster's operator reconciles its own entries on the router, through a
`NetworkDevice` in the cluster:

```yaml
kind: NetworkDevice
metadata: {name: router}
spec:
  platform: RouterOS
  clusterRef: {name: prod}               # whose tags the entries carry
  address: https://10.0.0.1
  credentialsSecretRef: {name: router}   # this cluster's own RouterOS user
  mode: Render                            # Render | Apply
  dhcp:
    server: site                          # the RouterOS DHCP server's name
    bootServer: http://10.0.0.5           # where the installer is served
  dns:
    domain: site.example.com
    apiName: prod                         # prod.site.example.com
    apiAddress: 10.0.0.100
```

`dhcp` and `dns` say what the device does for the cluster; switch ports and
BGP peers will have blocks of their own.

- **Leases and records come from the cluster.** The operator has no machine
  configs, and a `Machine` lists every NIC, so each node's agent writes the
  MAC of the interface with its address on its `Node`, as an annotation, and
  the operator pairs it with the node's address and hostname. The API
  address is `dns.apiAddress` for now, and will come from the `api-address`
  Service once there is one. Built; see
  [resources.md](resources.md#networkdevice). A blank machine gets an
  address from the router's own pool.
- **Every entry is owned by tag**, in its `comment`: `managed-by`, `cluster`
  and `resource`, as [Shared devices](#shared-devices-not-owned-ones) says.
  The operator finds, changes and deletes only entries with its own
  cluster's tags, never one by name, so the administrator's entries and
  other clusters' are out of its reach.
- **`Render` is the default.** The operator writes a RouterOS script with the
  changes into a ConfigMap, and someone runs it. The script finds entries by
  their tags too, so running it twice changes nothing. In `Apply` the
  operator makes the changes itself, over RouterOS's REST API. A site chooses `Apply` knowing that a
  RouterOS user can change the whole router.
- **The boot options are a matcher.** `/ip dhcp-server matcher` on code 60,
  with a substring of `HTTPClient`, sends an option set with options 60 and 67.
  Other machines on the same server get ordinary answers. The matcher names
  the server's own address pool, because its default, `static-only`, would
  give machines nobody knows no address. RouterOS takes a second matcher for
  the same code, but only one can answer, so only one cluster on a DHCP
  server should set `bootServer`.
- **A record that's already there is refused.** RouterOS won't add a second
  DNS record with the same name and address, the administrator's or another
  cluster's, and the operator reports it rather than taking it over.
- **Deleting the `NetworkDevice` follows `deletionPolicy`**, `Orphan` by
  default, as every other managed kind does.

#### The site servers do them

crucible serves DHCP and DNS on each site server itself, with no other
software to configure. Both read the signed machine configs that the site
server already serves, so they need nothing else and no cluster's credentials,
and take a change at once.

- **DHCP is `crucible netboot --dhcp=serve`.** It already answers proxyDHCP, in
  Go; this hands out addresses as well: the static leases, and for machines
  nobody knows, a range given as a flag. It keeps the leases it gave on disk,
  so a restart doesn't give one address twice. Built; see
  [node/README.md](../node/README.md#without-the-sites-dhcp-server).
- **DNS is `crucible dns`,** a process of its own with a user of its own, as
  everything that parses packets from anyone is. It answers for the domain
  from the same entries, and forwards every other name to the site's
  resolvers. It's small: A records, and forwarding, over UDP and TCP. Built;
  see [node/README.md](../node/README.md#dns-on-a-site-server).
- **The two servers hand out the same leases,** and each its own half of the
  range for machines nobody knows, so they never give one address twice. A
  node lists both as `nameservers`.
- **The API name and address** are flags, until clusters [push what site
  servers serve](#site-servers).

#### The first cluster

Before any cluster runs, nothing can reconcile a `NetworkDevice`, and a site
without site servers needs the router's entries to install the first one.
`crucible site routeros` writes the same script from the machine configs the
seed serves, with the tags of the cluster they're for. Once the cluster is up,
its operator finds the entries by those tags, and takes them over. Built; see
[node/README.md](../node/README.md#through-the-router).

#### How it's tested

- **VM tests** install a cluster both ways (`make node-test-cluster
  CLUSTER_SITE=servers` or `router`). One uses crucible's own DHCP and DNS,
  with no other DHCP server on the network: each machine gets an address from
  the range until it has a config, then its own. The other uses RouterOS
  itself: MikroTik's Cloud Hosted Router runs in QEMU, and its free licence is
  enough for DHCP and DNS. The boot server is on a subnet of its own, so
  machines install through the router, without proxyDHCP. `crucible site
  routeros` writes the router's entries until the cluster runs; then a
  `NetworkDevice` in `Apply` mode, with the router's certificate pinned, takes
  them over and changes none. Both check that the site's DNS has each node's
  name and the API server's, and forwards other names. CI installs through
  the router for the repairs and the replacements, which install machines
  again, and through a site server for the rest.
- **Against the Cloud Hosted Router,** what the RouterOS documentation leaves
  open is checked before it's relied on. On RouterOS 7.25.3: option 67 holds
  an `http://` URL as it is; the REST API adds with `PUT`, sets with `PATCH`,
  removes with `DELETE` and finds entries by `comment` in the query, with
  spaces as `%20`, not `+`; an entry's ID, such as `*1F`, goes in the path
  unescaped; and `/rest/execute` runs a script, waiting for it only with
  `as-string`. In a script, `{}` is a syntax error, not an empty array. The
  `routeros` package's tests run against one when `ROUTEROS_TEST_URL` is set,
  and check that the script and the REST API leave the router the same.
- **envtest** runs the operator against a fake RouterOS, in both modes.
- **Unit tests** check the DHCP and DNS servers' answers, including to
  malformed packets, and fuzz their parsing.

#### Not in this

- **BMCs.** Their DHCP leases need MACs that the cluster doesn't know yet, so
  for now they keep the addresses the site gives them. Records for them can
  follow from `spec.bmc`.
- **BGP peers and switch ports** on the router, and **UniFi**.
- **IPv6.**

### Site survey

Several install decisions depend on the network, and getting them wrong
fails slowly and confusingly. So before a machine is accepted, the agent
collects facts about its network in install mode and records them on the
`Machine`'s status, beside its TPM attestation:

| Fact | What depends on it |
| --- | --- |
| NICs, link speed, the LACP partner | Bond setup, and whether the switch side matches |
| LLDP neighbours: the switch and port each NIC is plugged into | Bond and VLAN checks, and configuring switch ports at all (see [Network devices](#network-devices)) |
| Path MTU, and whether jumbo frames get through | Cilium's MTU, and whether a tunnel fits |
| Whether nodes share a layer-2 network or are routed | L2 announcements and whether BGP is needed |
| BGP routers and their ASN | Cilium's BGP peering, and whether native routing is possible |
| DHCP servers seen, and whether boot requests cross subnets | proxyDHCP works only within one layer-2 network; across subnets the router sends the boot options, or relays to a site server |
| Free addresses for the API VIP and the LoadBalancer pool | An ARP sweep, so crucible never takes an address in use |
| Gateway, DNS, NTP, and the route to image registries | Whether images can be pulled, or the site needs the airgap bundle |
| Whether the BMC network is reachable | Redfish and IPMI |

LLDP takes a small listener, in Rust, in the agent. The same checks run
from the seed host as `crucible site survey`, before the first cluster at a
site exists.

The operator compares the facts with the Cluster's spec and refuses to
install, with a condition saying why, when they don't match: native
routing asked for with no BGP router seen, a path MTU smaller than the
configured one, a LoadBalancer pool that overlaps addresses in use. This
is a survey and a preflight check, not a topology mapper; it answers the
questions the install depends on.

### Site networking

- **Interfaces:** bonds, VLANs, LACP and static addresses in the machine
  config, configured by the agent.
- **The API server:** a proxy on every node, and an address over BGP for
  everyone else. See [More control-plane nodes](#more-control-plane-nodes).
- **`LoadBalancer` Services:** Cilium's LB-IPAM assigns their addresses
  from the Cluster's `selfManaged.loadBalancer`, and the control-plane nodes
  announce them over BGP with the API server's, so there's no MetalLB. See
  [Resources](resources.md#load-balancer-addresses). L2 announcements, for
  sites without a BGP router, aren't built.
- **Gateways:** Cilium serves the Gateway API, as the `cilium`
  GatewayClass; the seed installs the API's CRDs first.
- **Airgapped sites:** a local registry mirror for CRI-O, and the boot
  server holding the images. RKE2's airgap bundle, in the borrowed ideas,
  becomes a requirement here: one versioned bundle of the kernel, root and
  container images.

## Network devices

Status: proposal.

![Clusters sharing a site's network devices](img/self-managed-network-devices.png)

On-prem, a cluster depends on the site's routers and switches, and some of
their configuration is per cluster:

- **Switch ports** for its machines: VLAN membership, LACP and MTU. The
  site survey's LLDP data says which port each NIC is on.
- **BGP peers** for Cilium: LoadBalancer addresses, and pod CIDRs with
  native routing.
- **Network boot across subnets:** a DHCP relay, or boot options on the
  router's DHCP server.
- **DNS records** for the API address, and static DHCP leases.

crucible can configure these on **MikroTik** and **Ubiquiti** devices.

### Shared devices, not owned ones

A site's router isn't one cluster's resource. Several clusters, and
everything else at the site, depend on it, which strains the rule that a
cluster changes only its own resources. Neither platform can scope a
credential to particular configuration entries: RouterOS user groups grant
capabilities (read, write, API) over the whole device, and UniFi's admin
roles are coarse. A cluster holding router credentials can change the
whole router, the same exposure as an all-powerful DigitalOcean token.

So crucible treats a device's configuration entries the way it treats
cloud resources, and adds a mode in which it changes nothing at all:

1. **Entries are owned by tag.** Every entry crucible creates carries a
   comment with crucible's ownership tags (`managed-by`, `cluster`,
   `resource`). A cluster's Observe finds entries only by its own tags,
   never by name. It never changes or deletes an entry without them, so
   the administrator's own configuration, and other clusters' entries,
   are out of reach.
2. **Render by default; apply when the site allows it.** In `Render` mode,
   crucible writes the changes it wants (a RouterOS script, or a list of
   UniFi changes) to a ConfigMap, and an administrator applies them. In
   `Apply` mode it makes them itself. A site opts into `Apply` per device,
   knowing what the credential can reach.
3. **Standard protocols carry what they can.** An administrator sets a site
   up once: BGP accepting peers from the node subnets (where the router can
   take a range of peer addresses), a DHCP relay towards the boot server,
   LLDP on the switch ports, and a management VLAN for BMCs. crucible
   renders that setup too, but applies it only once, by hand. After it,
   the per-cluster changes are few.
4. **Deletion follows `deletionPolicy`**, which defaults to `Orphan`, as
   for every other managed kind.

Each cluster uses its own device user, so the device's log shows which
cluster changed what, and a site can revoke one cluster without touching
the others.

### The kind

```yaml
kind: NetworkDevice
spec:
  platform: RouterOS        # RouterOS | UniFi
  address: https://10.0.0.1
  credentialsSecretRef: {name: router-cluster-a}
  mode: Render              # Render | Apply
  roles: [Router, Switch, DHCP, DNS]
status:
  version: 7.16.2
  renderedRef: {name: router-changes}   # the ConfigMap in Render mode
  conditions: [...]
```

The cluster's operator reconciles its own entries on each device (BGP
peers, switch ports, DHCP relay and options, DNS records) with the same
Observe, Create, Update and Delete pattern as the cloud providers, from
the Cluster, NodePools and Machines that need them.

### Platforms

- **MikroTik RouterOS v7.** RouterOS 7 has a REST API over HTTPS, and
  every configuration object has a `comment` field for the ownership tags.
  It covers everything above: bridge VLAN filtering and bonding for switch
  ports, BGP connections, the DHCP server's options and relay, and static
  DNS. RouterOS 6 has only the older API protocol and isn't supported.
  MikroTik comes first, because its API is complete and stable.
- **Ubiquiti UniFi.** UniFi devices are configured through the UniFi
  Network application, not one by one. Its official Network API has, as
  of writing, covered less than the older unofficial controller API that
  most automation (the Terraform providers, for example) uses, so its
  current coverage needs checking before crucible depends on it. UniFi
  switch port profiles cover VLANs and aggregation, and its DHCP settings
  cover network boot options. BGP on UniFi gateways is newer and is
  configured by uploading an FRR configuration. Ubiquiti's EdgeRouters run
  a different system (EdgeOS) and aren't covered.

## Datastore

`Cluster.spec.selfManaged.datastore` chooses one of three:

- **Etcd** (default): stacked etcd on the control-plane nodes, as kubeadm
  sets it up.
- **ExternalEtcd**: an etcd cluster crucible doesn't run, given as endpoints
  and a client certificate.
- **Kine**: kine in front of a SQL database (pivot#209, section 4). kine
  serves the etcd API, so kubeadm treats it as external etcd. Control-plane
  nodes become stateless, which makes replacing them cheap.

### A separate store for events

A large cluster, a hub above all, writes events constantly, and by default
they share etcd with everything else. `datastore.events` moves them, and only
them, to a store of their own. It's optional and separate from
`datastore.type`; unset, events stay in the main datastore. It will have two
types:

- **Etcd**: a second etcd on the control-plane nodes, only for events.
- **KineNATS**: kine on each control-plane node, in front of a NATS JetStream
  bucket with three replicas.

Either way, crucible sets one kube-apiserver flag,
`--etcd-servers-overrides=/events#<servers>`. What follows from that:

- **Only events move.** The flag covers only resources compiled into
  kube-apiserver, so custom resources (Argo CD's `Application`s, crucible's own
  kinds) stay in the main datastore, however often they change.
- **Self-managed clusters only.** Managed control planes (EKS, GKE, AKS,
  DOKS) don't let crucible set the flag.
- **The store can't depend on the cluster it serves.** It runs as static pods,
  or outside the cluster; NATS can't be an ordinary workload on the same hub.
- **TLS is shared with the main etcd.** The API server has one etcd CA and one
  client certificate for every store, so the events store has to accept the
  same ones.
- **No backups.** Events are kept for an hour by default, and losing them
  loses no cluster state.

`Etcd` comes first, because it adds no new software. `KineNATS` follows if it
does better under a hub's load. Both have to be tested for events expiring on
time, the API server running and starting while the events store is down, and
losing a control-plane node.

## Networking

The CNI is **Cilium, without kube-proxy**, on every self-managed cluster.
Cilium's eBPF datapath replaces kube-proxy's Service routing, so the host
needs no iptables rules and no iptables binary.

- **kubeadm skips kube-proxy**, and the seed installs Cilium before
  anything else that needs pod networking.
- **Cilium is given the API server's real address**
  (`k8sServiceHost` and `k8sServicePort`): the cloud load balancer, or on
  bare metal the [proxy on the node](#more-control-plane-nodes). Without kube-proxy, nothing routes the
  `kubernetes` Service's ClusterIP until Cilium itself runs.
- **Routing mode follows the site:** native routing, with BGP, where the
  site survey finds a BGP router, and tunnelling (VXLAN or Geneve)
  everywhere else. Tunnelling works anywhere but costs MTU and some
  throughput.
- **Encryption between nodes** with WireGuard is one setting on top of
  either.
- **LoadBalancer Services** use Cilium's LB-IPAM, with BGP or L2
  announcements.
- **Multus sits beside Cilium on-prem**, where Rook/Ceph gets a storage
  network of its own. Cilium still provides every pod's main interface.
  See the [on-prem plan](on-prem.md#making-cilium-and-multus-share-a-node).
- **The kernel** is built with the eBPF features Cilium needs, and
  `crucible-init` mounts the BPF filesystem (`/sys/fs/bpf`) alongside the
  cgroup v2 hierarchy.
- **CNI binaries need an executable, writable place.** Cilium's DaemonSet
  copies its CNI plugin to the host, which a read-only root doesn't allow.
  CRI-O's CNI plugin directory is `/var/lib/cni/bin`, exempt from the
  `noexec` mount on `/var`. So is `/var/lib/kubelet`, where volumes are
  mounted. The agent copies the image's own CNI plugins there.
- **Host ports** are Cilium's too. CRI-O's own support for them is off,
  because it needs iptables or nft on the host.

Cilium is a graduated CNCF project. Isovalent, which leads it, is now part
of Cisco, so it carries the same kind of single-vendor risk recorded for
CRI-O, and the same answer: the CNI is a standard interface, and switching
changes the cluster's add-ons, not the design.

## Upgrades

![Rolling out a new node image](img/self-managed-upgrade.png)

Status: built. The operator's rollout and the boot server's releases (see
[Upgrades](resources.md#upgrades) for how to use them), and the node's side:
slot B, `release.json`, the agent's report, its upgrade order and commit,
and kexec through `crucible-init`. Item 7 of
[#53](https://github.com/hyperspike/crucible/issues/53): *done when* a
cluster upgrades itself under load, and a bad release stops the rollout.

Decided as it was built:

- `status.release.upgrading` is a list, so workers can go
  `maxUnavailable` at a time; control-plane nodes still go one at a time,
  and before any worker.
- The operator sets a `Machine`'s `spec.release` for every node it
  upgrades, not only those it reinstalls, so a repair later reinstalls the
  release the node is meant to have.
- A node that isn't Ready holds the rollout up rather than being skipped:
  repair is what brings it back.
- The boot server accepts attestation from every kernel it serves, and
  checks each against its `release.json`.
- Only `crucible netboot`'s own DHCP gives a machine its release's
  installer; a router that sends the boot options itself gives the
  default.

A node changes only by moving to another release: a signed kernel and its
root. The cluster's operator moves one node at a time, control-plane nodes
first.

### What a release is

A release is what the installer's command line already names
(`crucible.install=`): the root's size in blocks, its dm-verity hash, and
the Authenticode digest of its signed kernel. The kernel's own command line,
which Secure Boot covers, carries the root's hash, so a new root always
means a new kernel. With them goes the Kubernetes version the root's kubelet
and kubeadm are.

`make node-image` writes them to `release.json` next to the image, so a
person copies them rather than types them.

**A release isn't signed apart from its kernel.** The kernel is signed with
the site's Secure Boot key, and the root is checked against the hash in the
kernel's command line. So a node needs no new key to trust one:

- The agent checks that the kernel's digest and the root's hash are the ones
  in its order before it writes anything.
- `kexec_file_load` checks the kernel's signature against the keys the
  firmware trusts ([Kexec](node-trust.md#kexec)), and the firmware does on a
  full reboot.
- A root that doesn't match fails dm-verity, and the boot falls back.

The release's Kubernetes version isn't covered by anything. The operator
reads it only to order the rollout, and checks it against what each node's
kubelet then reports.

**Which releases a node may run is the site's choice, not the cluster's.**
Any release signed with the site's key boots until it's
[revoked](node-trust.md#revocation). The [key
server](node-trust.md#a-key-from-the-network) and the boot server give keys and tokens
only to the kernels in their files, the current one and the one before. A
person adds the new release there before setting it on the `Cluster`. The
operator can't check that, so the first node is the test: if it can't get
its boot key it stays shut, misses its deadline, and the rollout stops.

**Where nodes get it.** The site servers serve each release they have under
`/images/<kernel digest>/`, as they serve the one the installer takes now:
`kernel.signed.efi`, `root.erofs` and the release's installer. `crucible
netboot --images` takes a directory of releases. The agent fetches from the
servers in its machine config, the same ones it attests to. Everything is
checked by hash, so where it came from doesn't matter.

### Two ways onto a node

**A/B slots, with kexec.** The default, and the fast one.

1. The agent fetches the release into the inactive slot's partitions, checks
   the root's hash as it writes it, and sets the partitions' UUIDs from that
   hash (see [The image](#the-image) and [The disk's layout](#the-disks-layout)). It writes the kernel to the EFI system
   partition as that slot's file, and makes or updates the slot's boot
   entry.
2. If the Kubernetes version changes, it runs kubeadm from the new root
   (below).
3. It sets `BootNext` to the new slot and asks `crucible-init` to kexec into
   the new kernel. The node is back in seconds, without firmware or POST.
4. Once kubelet is Ready and the agent is healthy, it reports the release it
   runs. The slot isn't committed yet: see [Kexec](node-trust.md#kexec) and
   [Booting without a bootloader](#booting-without-a-bootloader).

`crucible-init` loads the kernel when it's asked to kexec, before it stops
anything, so a kernel the running one refuses is an error for the agent and
the node keeps running. The agent then clears `BootNext` and answers with
the error.

**A node whose slot isn't committed** (it was kexec'd into and hasn't been
through the firmware since) doesn't write over the other slot, which is its
way back. Given an upgrade, it reboots first, through the firmware, with
`BootNext` naming the slot it runs; that commits it, and the order goes on
after the boot. It does that once an order: if the slot still isn't
committed afterwards, the firmware ignores `BootNext`, and the agent answers
with an error. An order's deadline has to leave time for the two boots.
Going back is the exception: when the other slot is the committed one and
holds the release ordered, the node switches to it straight away.

**A control-plane node** takes an order only while every etcd member
answers, none reports an error and none is a learner, since it takes its own
member down with it. If its own member doesn't take connections at all, as
on a node whose kubelet doesn't start, it's out of the majority already, and
the node goes ahead: otherwise a bad release would leave it stuck.

The agent remembers what it did of an order in
`/var/lib/crucible/upgrade.json`, so a node that switched and came back on
its old slot answers with an error rather than trying again.

There's no soft-reboot, which the first sketch had for a change to the root
alone. The running kernel's command line names its own root's hash, so it
can't switch to another root and still check it.

**A full reboot** instead of kexec where kexec is unreliable (some GPUs, NICs
and firmware), or where the Cluster says so. The firmware then takes
`BootNext`, and a node that comes up healthy commits the slot at once.

**Reinstall over the network.** The operator orders the node into the
installer, as [repair](node-trust.md#repair) does (`reboot-to: installer`),
and the boot server serves it the new release's installer. That writes the
new root and kernel and keeps `/var`, as every reinstall does. The node
gets an order on its `Node` as well, with `method: Reinstall`, for kubeadm:
the installer runs none, so a node back on a new Kubernetes version has
the new kubelet but the old static pods and kubelet config. Once it's
Ready, its agent runs the new root's kubeadm, now its own, restarts
kubelet, and answers; the operator counts the node as upgraded only then.
It's slower, needs the boot server for every upgrade, and the way back is
another reinstall. It's used:

- for nodes installed before slot B existed (below);
- where the agent can't write the firmware's variables, or the firmware
  ignores `BootNext` or `BootOrder`, which the agent reports on its `Node`;
- where the Cluster says so.

The boot server serves each machine the release its `Machine` names.
The operator sets that as it rolls out, so a node that's repaired in the
middle of a rollout is reinstalled with the release it's meant to have, not
one out of turn.

### The disk's layout

Slot B is added after slot A, before `/var`:

| Partition | Size |
| --- | --- |
| `crucible-esp` | 256 MiB, or 260 with 4 KiB blocks |
| `crucible-root-a`, `crucible-verity-a` | 1 GiB, 16 MiB |
| `crucible-root-b`, `crucible-verity-b` | 1 GiB, 16 MiB |
| `crucible-var` | the rest |

The installer writes slot A and leaves slot B empty: B's partitions get
random IDs, which no root's hash has, so nothing in them can be found. The
EFI system partition holds a kernel for each slot, `EFI/crucible/a.efi` and
`b.efi`, and the committed one again at `EFI/BOOT/BOOTX64.EFI`, so a machine
that lost its boot entries still boots. The agent writes it through the
kernel's own FAT driver, mounted only while it does, and writes a file whole
or not at all (a new name, then a rename).

The firmware has an entry for each slot, `crucible-a` and `crucible-b`, as
well as `crucible`, for the kernel at the removable-media path, and the
installer's. After an install `BootOrder` is `crucible-a`, `crucible`, the
others, then the installer. Committing a slot puts its entry first and takes
the other slot's out: going back is an order of its own, not a fallback.

The agent writes a slot in this order, so a write that's cut off leaves a
slot that holds nothing:

1. The slot's partitions get random IDs.
2. The kernel is fetched and checked against the order's digest.
3. The root is written as it's fetched, and its hash tree computed. If the
   root's hash isn't the order's, it stops here.
4. The hash tree, then the kernel to `EFI/crucible/<slot>.efi`.
5. The partitions get the IDs from the root's hash.

A slot whose IDs and kernel are already the release's is used as it is, so
going back fetches nothing.

**Nodes installed before this have one slot**, and `/var` right after it.
Moving `/var` to make room would mean wiping it, so the installer doesn't:
a reinstall keeps the old layout, and those nodes upgrade by reinstalling.
A person who wants them on A/B retires and wipes them one at a time, as for
a [replacement](node-trust.md#replacing-a-control-plane-node). Nothing is in
production, so nothing converts them in place.

### The rollout

The `Cluster` names the release, and how it's taken:

```yaml
kind: Cluster
spec:
  selfManaged:
    release:
      version: 1.37.4-r3        # for people; not checked
      kubernetes: 1.37.4
      blocks: 262144
      root: <the root's dm-verity hash, hex>
      kernel: <the signed kernel's Authenticode digest, hex>
    upgrade:
      method: Kexec            # Kexec | Reboot | Reinstall
      maxUnavailable: 1        # workers; control-plane nodes go one at a time
      nodeDeadline: 30m
status:
  release:
    nodes: {cp1: <kernel digest>, ...}
    upgrading: [{node: w2, id: ..., method: Kexec, before: ...}]
  conditions:
    - type: Upgraded           # False with a reason while a rollout runs or has stopped
```

There's no `NodePool` for bare metal yet, so this is the whole cluster's;
pools get `upgrade` of their own when they come.

The operator rebuilds where the rollout is from the release each `Node`
reports, never from its own status, which a restore can bring back from
before. For each node that isn't on the release, control-plane nodes first:

1. **Checks it may.** The release's Kubernetes minor is the `Cluster`'s
   `spec.version`, it's at most one minor ahead of every node's kubelet, every control-plane node is Ready, and, if the
   cluster takes backups, a snapshot newer than the rollout's start reached
   every target. A cluster asked to skip a minor gets `Upgraded` False,
   `SkipsMinor`, and nothing moves.
2. **Has it pull the images**, if it's a control-plane node and the
   Kubernetes version changes (below).
3. **Cordons and drains it**, respecting PodDisruptionBudgets and never
   forcing a drain ([with Ceph](on-prem.md#upgrades-with-ceph-running)).
4. **Orders it**, on its `Node`, as for a backup: an ID, the release, the
   method, what kubeadm is to do, and a deadline.
5. **Waits** until the node is Ready, its kubelet has the release's version,
   and its agent says it runs the release. Then it uncordons it and moves
   on.

Workers go `maxUnavailable` at a time, once every control-plane node has the
release.

**A control-plane node checks etcd itself.** The operator has no etcd
certificate. Before it changes anything, the agent of the node being
upgraded asks etcd, with the certificate it already holds, that every member
is healthy and none is a learner. If not, it answers with an error and does
nothing, as when it [removes a
member](node-trust.md#replacing-a-control-plane-node).

**Kubernetes versions.** The new root has the new kubeadm, so the agent
mounts the new slot read-only through dm-verity and runs its kubeadm
*before* the node switches. The control plane's static pods are then new
while kubelet is still old, which Kubernetes' skew policy allows; the other
way round isn't. A node that's reinstalled runs it after, once it's back
(above): for a moment its kubelet is newer than its static pods.

- `kubeadm upgrade apply` on the first control-plane node to take a version;
- `kubeadm upgrade node` on every other node, control plane first, then
  workers.

kubeadm upgrades neither CoreDNS nor kube-proxy: the cluster's config
disables both, as CoreDNS is crucible's add-on and Cilium replaces
kube-proxy. `kubeadm upgrade apply` still checks the `coredns` Deployment
before it starts, and refuses a CoreDNS it doesn't know how to migrate, so
the agent tells it to ignore `CoreDNSMigration` and
`CoreDNSUnsupportedPlugins`.

A release with the same Kubernetes version runs no kubeadm.

**Images are pulled before the drain**, so a slow registry holds the rollout
up rather than keeping a node cordoned. Before the operator cordons a
control-plane node that's to take a new Kubernetes version, it orders it,
on its `Node`, to pull that version's images
(`crucible.hyperspike.io/pull-images`: an ID, the version, and a deadline
of `nodeDeadline`). The agent runs `kubeadm config images pull` for the
version, from the registry its API server's image came from, and answers
(`crucible.hyperspike.io/pulled-images`). The operator goes on once it has
answered, or once the deadline has passed. An error doesn't stop the
rollout: kubeadm pulls what's missing itself after the drain.

- It's the running root's kubeadm, as the new root isn't written yet.
  Within a minor its images are the new version's; across one, it may not
  know the new etcd's, which the new kubeadm then pulls.
- Workers aren't asked: their kubeadm runs no control plane. Nor are nodes
  that aren't Ready, as one a bad release left: they run no pods for the
  pull to spare, and their agent may not answer. A control-plane node that's
  reinstalled is: the images stay on its `/var` for the kubeadm it runs
  once it's back.

### When a release is bad

A node that misses its deadline, comes back on the old release, or comes back
without its kubelet Ready stops the rollout: `Upgraded` goes False with
`NodeFailed` and the node's name, and no other node is touched. The node is
left as it is for a person to look at; repair doesn't run on a node that's
being upgraded until the deadline has passed.

A node falls back to its old slot by itself when the new one can't start:

- a kernel panic reboots (`panic=` on the command line), and the hardware
  watchdog resets a hang, since `crucible-init` feeds it only while the node
  is healthy;
- the firmware takes `BootNext` once, and then follows `BootOrder` back to
  the committed slot.

After a kexec, `BootNext` still names the new slot, so a node that hangs
boots it once more through the firmware before it falls back.

**Going back** is setting the old release on the `Cluster` again. The
upgraded nodes still have it in their other slot, so they switch without
fetching anything; reinstalled nodes reinstall it. A node that went back to its
old slot by itself runs it already, and the operator only uncordons it. Within a Kubernetes
minor that works at any point. Across one, it works only until the first
`kubeadm upgrade apply` has succeeded, because kubeadm doesn't take the
control plane down a minor. After that, the way out is a fixed release, or
a [restore](#restoring).

### With the other day 2 work

- **Certificates.** `kubeadm upgrade` renews a control-plane node's
  certificates, so a node that's upgraded needs no renewal for a year. The
  operator never orders a renewal and an upgrade on the same node at once.
- **Backups.** A rollout over control-plane nodes waits for a fresh snapshot.
- **A restore** comes back with the `Cluster` of the snapshot, release
  included, and the machine it restores onto runs what the seed served it.
  The seed has to serve the release the snapshot's cluster ran, which the
  snapshot records, because kubeadm can't start an older control plane on
  newer data. The operator then sees each node's own release and goes on
  from there. Orders from before have run out.
- **Firmware updates** use `BootNext` too, so a node never has one in flight
  with an upgrade.

### How it's tested

- **A VM test** (`make node-test-upgrade`, `upgrades` in
  `node/test/cluster.py`) builds four releases: the first with Kubernetes
  1.37.3, the image's own with 1.37.4, one whose kubelet exits at once
  (`TEST_BROKEN_KUBELET`), and one whose kernel panics as it starts, as it
  looks for a PID 1 that isn't there (`TEST_BROKEN_KERNEL`). The last two
  are for this test only. A cluster of three
  control-plane nodes and a worker is made on the first. The disks of the
  third control-plane node and of the worker have the layout of a node
  installed before slot B, with one slot. Then it checks:
  - it rolls forward to the second with kexec, one node at a time, while
    the cluster takes a write every second through whichever API server
    answers;
  - every node with two slots runs the second release from slot B, and ran
    kubeadm from it;
  - the nodes with one slot were reinstalled with the second release,
    through the installer the boot server gave their machines, kept their
    `/var`, and ran the new root's kubeadm once they were back: the
    control-plane node's static pods are the new version's;
  - each control-plane node had pulled the second release's images before
    it was cordoned;
  - the bad release stops the rollout with `NodeFailed` at the first node,
    and no other node changes;
  - setting the second release again brings that node back;
  - the release whose kernel panics stops the rollout at the same node,
    which kexecs into it, starts it once more through the firmware, which
    `BootNext` still pointed at it, and then goes back to its committed
    slot through `BootOrder`, without anyone doing anything.
- The node of the release whose kubelet fails doesn't fall back to its old
  slot by itself: its kernel runs, so nothing reboots it. It waits for a
  person, as above. A hang that the watchdog resets isn't tested; it
  falls back as a panic does.
- **envtest** runs the operator's ordering, the skew check, the deadline and
  the conditions against agents that a test plays.

### Not in this

- **Live kernel patching.** Every change restarts the node's userspace, so
  the drain is never skipped.
- **Converting old disks to A/B** in place.
- **Choosing releases automatically.** A person sets each one.
- **Image registries.** Releases come from the site servers only; publishing
  and fetching them from elsewhere is in the open question below.
- **Clouds**, which replace machines with ones of the new image (`Replace`)
  and never switch slots.

## Day 2

A managed cloud does these for crucible. Self-managed, the cluster's own
operator must, or the cluster fails in a way nothing above prevents.

- **etcd backup and restore.** Snapshots on a schedule, off the cluster,
  and a restore driven from outside it. See [Backup and
  restore](#backup-and-restore). Kine moves this to the SQL database's own
  backups. A [separate events store](#a-separate-store-for-events) isn't
  backed up.
- **Certificate expiry.** kubeadm's certificates last a year and are
  renewed on upgrade, so a cluster that isn't upgraded for a year stops.
  The operator has each control-plane node renew them ahead of expiry, one
  at a time, whether or not an upgrade is due. See [Certificate
  renewal](#certificate-renewal). The CAs themselves last ten years, and
  rotating them is an open question.
- **Break-glass access.** crucible-operator runs inside the cluster, so when
  the whole cluster is down nothing drives recovery. A `crucible node`
  CLI talks to the agents' gRPC APIs directly, with a machine-CA client
  certificate that is kept offline and used only for recovery. Built: see
  [The node agent's API](#the-node-agents-api).
- **Debugging without SSH.** Through the agent: service and kernel logs,
  read-only file access, a support bundle, and packet capture. Talos's
  `talosctl` is the model. `kubectl debug node` covers the cases where
  kubelet works. Built: see [The node agent's API](#the-node-agents-api).
- **Logs off the node.** The agent forwards `crucible-init`'s ring buffer
  and the kernel log over OTLP or syslog, so a node's logs outlive the
  node.
- **Clock before TLS.** The agent syncs time before it fetches anything
  over TLS. A machine with a wrong hardware clock otherwise rejects every
  certificate, including the boot server's.
- **Disk encryption.** `/var` is encrypted with a key that only the node's
  TPM has, so a disk taken out of the building is unreadable. See
  [Trusting and repairing nodes](node-trust.md#encryption).
- **Firmware updates** come after the milestones below. Until then the agent
  reports firmware versions on the Machine's status.
  - Redfish's `UpdateService` comes first, for BIOS and BMC.
  - **fwupd** covers NVMe drives, some NICs, dbx, and machines with no BMC.
    It isn't on the root, where it would bring GLib. The installer kernel
    gets a maintenance mode instead: the operator drains the node, boots it
    from the network, runs `fwupdtool` once and boots it back.
  - fwupd's UEFI capsule path uses `BootNext`, as A/B upgrades do, so a
    node never has a firmware update and an OS upgrade in flight together.

## Backup and restore

Status: built. Snapshots go to S3 and to the site servers, and a seed
restores them. VM tests cover losing one control-plane node and losing all
of them. Item 5 of
[#53](https://github.com/hyperspike/crucible/issues/53): *done when* a
cluster comes back after losing one control-plane node, and after losing
all of them.

**Losing one control-plane node of three** needs no backup. A person
[retires](node-trust.md#replacing-a-control-plane-node) it, and a new
machine joins and gets etcd's data from the other members. That's built.
A snapshot is for when too few are left: no majority, or nothing at all. A
cluster with one control-plane node is in that state as soon as it loses
it.

### What's in a snapshot

- **etcd's data**, from etcd's snapshot API, with the hash etcd appends to
  it.
- **The cluster's keys**, the same ones a [new control-plane
  node](#more-control-plane-nodes) gets: the keys of the cluster's CA, of
  etcd's and of the front proxy's, and the one that signs service account
  tokens. Without them, a restored cluster would need new certificates on
  every node and new kubeconfigs for everyone.
- **Where it came from**: the cluster, the node, etcd's revision, the time,
  and the CA's hash. [Upgrades](#with-the-other-day-2-work) add the release
  the node ran.

A [separate events store](#a-separate-store-for-events) isn't in it.

**It's sealed to the site's recovery key,** with the hybrid HPKE suite
that seals a disk's key (`internal/recovery`), in chunks so that a large
snapshot never has to be in memory at once. Only that key's offline
private half opens it. It's the same trust as now: whoever holds that key
can already open every node's `/var`, where the same keys are. A cluster
whose machine configs have no `recoveryKey` takes no snapshots, and its
`Cluster` says so in a condition.

### Who takes it

**A control-plane node's agent,** on the operator's order, as it [removes
an etcd member](node-trust.md#replacing-a-control-plane-node). Only
control-plane nodes hold etcd's CA, and the operator doesn't get a
certificate for it.

1. On the schedule, the operator picks a control-plane node that's Ready
   and whose member isn't a learner, and puts an order on its `Node`: an
   ID, where to send it, and a deadline. One node at a time, so there's
   one snapshot for each run, not one per member.
2. The agent asks its own member for a snapshot through etcd's HTTP
   gateway, checks etcd's hash, seals it, and sends it to every target at
   once, within what's left of the deadline.
3. It says on its `Node` which targets have it, its revision and its size.
   The operator writes that to the `Cluster`'s status.

The `Cluster`'s `BackedUp` condition turns false when the latest snapshot
that reached every target is older than twice the schedule, so someone is
told before it matters.

### Where it goes

Off the cluster, to one target or both. Snapshots kept only in the
cluster's own Ceph would be lost with it.

**An S3 bucket**, from any S3-compatible store: MinIO, a NAS or a cloud.
The operator holds the bucket's credentials, in a `Secret` or through the
cluster's identity on a cloud. The agent doesn't. The operator puts a
presigned `PUT` URL for one new object in the order, which lasts as long
as the order does.

**The [site servers](#site-servers)**, with a backup service of its own,
`crucible backup serve`, apart from the others, as the key server is. The
agent sends a snapshot over an [attestation](node-attestation.md#backups),
as it asks for its boot key, so the server knows which machine sent it. It
takes snapshots only from the machines that the cluster's file on the server
lists as control-plane nodes, the file the key server reads, and keeps each
cluster's apart. The site servers hold no cluster's credentials, so this
needs none. Each server gets every snapshot, and neither needs the other.
The servers are in the node's signed machine config, `backupServers`, not in
the operator's order, so whoever can change the `Cluster` can't send
snapshots anywhere else.

**The cluster can add snapshots but not remove them.** A cluster that's
been taken over mustn't be able to destroy its own backups:

- The operator's S3 credentials may only write. The bucket should have
  object lock and versioning, and its lifecycle rules, not the cluster,
  delete old snapshots. crucible checks neither, and says so in the docs.
- A site server never overwrites a snapshot, and deletes them only by its
  own rule: the last 4, the first of each hour for 48 hours and the first
  of each day for 30 days, per cluster, by default. Sending many pushes
  out only the last 4; the first of an hour or a day stays.

**Integrity.** Anyone who can write to a target can put something there
that opens with the recovery key: the seal hides what's in it, but doesn't
say who made it. On the site servers, attestation says which machine sent
a snapshot. In a bucket, the restore shows each snapshot's source, and a
person chooses. A snapshot from another cluster is refused, because its
CA's hash isn't the one in the restore's machine config.

### Restoring

When too few control-plane nodes are left, nothing in the cluster can
drive a restore. So a [seed](#who-serves-the-boot) does it, at the site, as
it booted the first cluster. The private half of the recovery key never
leaves the place it's kept.

1. **A person picks a snapshot.** `crucible backup list` reads the targets
   and shows each snapshot's cluster, node, revision and time.
2. **They open it where the recovery key is.** `crucible backup open`
   checks it and seals it again, to the seed's public key, as the hub
   seals the agent's credentials to a seed. The clear snapshot is only in
   that program's memory.
3. **The seed is launched with the restore action** and that file:
   `crucible netboot --restore`, the boot server that booted the first
   cluster, with the seed's key. It opens the whole snapshot once before it
   serves anything, and serves the boot as for a new cluster. The machine to
   restore onto gets a signed config with `"action": "Restore"`, kubeadm's
   config for `kubeadm init`, `admin`, and the old CA's hash as
   `caCertHash`. It may have an old control-plane node's name and address,
   so the others find it where they knew that one.
4. **The machine installs and attests to the seed.** The seed checks that
   its signed config says `Restore` and that the snapshot's CA is the one in
   it. Then it gives the machine a token and a key, sealed to its TPM, and
   sends the snapshot encrypted with that key: only that machine can read
   it, and only the seed's own memory has it in the clear. The machine
   checks the CA again, and keeps the snapshot on its encrypted `/var`
   until it has joined, so a `kubeadm` run that fails is tried again
   without the seed.
5. **The machine restores.** It puts the cluster's keys in place, restores
   etcd's data with `etcdutl` as a new cluster of one member, itself, and
   runs `kubeadm init` over that data. The member's name and peer URL are
   the ones in the etcd manifest kubeadm writes from the machine's
   `kubeadm.config` (`nodeRegistration.name` and
   `localAPIEndpoint.advertiseAddress`, or the hostname and the default
   route's address), because etcd keeps them in its data. `kubeadm init` makes the
   other certificates from those keys. The revision jumps by a billion, as Kubernetes advises,
   so that nothing watching sees it go back. Then it attests for its join
   token as the first node of a cluster does, and the seed gets an admin's
   certificate from the old CA.
6. **The rest comes back by itself.** Workers trust the same CA, and their
   [proxies](#more-control-plane-nodes) find the API server at an address
   they know, so they return without being touched. The operator, Argo CD
   and the add-ons are in the snapshot. More control-plane nodes join as
   they did before, once a person retires the lost ones' `Machine`s.

The seed's work ends once the machine has the snapshot and the seed has
the admin's certificate. It doesn't watch the cluster itself yet: a person
checks with that certificate that the API server answers and the operator
is Ready, and then stops it. Anything written after the snapshot is lost,
apart from what Argo CD writes again from git.

**What a restore brings back that it shouldn't.** The cluster's state goes
back to the time of the snapshot:

- **Orders** to nodes have deadlines, so the old ones have run out by then,
  and no node reboots or wipes on an order from before.
- **A machine retired after the snapshot** is back in its `Machine`, but
  stays [withdrawn](node-trust.md#withdrawing-a-machine) from the key
  servers, because only a person on a key server can undo that. A person
  retires it again.
- **Machines accepted after the snapshot** have to be accepted again.

### The API

A bare metal cluster has no cloud, so its `Cluster` needs no
`providerConfigRef` or `networkRef` once it has `selfManaged`, and nothing
reconciles it as a managed resource: it only carries these settings until
the bare metal provider comes. [Resources](resources.md#backups-of-etcd)
says how to set it up.

```yaml
kind: Cluster
spec:
  role: Hub
  version: "1.35"
  selfManaged:
    backup:
      every: 1h               # 0 takes no snapshots
      targets:
        - s3:
            endpoint: https://minio.site.example
            bucket: crucible-backups
            prefix: hub/
            caBundle: |       # optional: the store's private CA
              -----BEGIN CERTIFICATE-----
            credentialsSecretRef: {name: backup-s3}
        - siteServers: {}     # the machine configs' backupServers
status:
  backup:
    latest: {id: ..., time: ..., node: ..., revision: ..., size: ..., locations: [s3://...]}
    ordered: {id: ..., node: ..., before: ...}
    lastOrdered: ...
    lastFailure: ...
  conditions:
    - type: BackedUp
```

**What the operator and the agent say to each other**, on the `Node`:
`crucible.hyperspike.io/backup` is the order, as JSON: the ID, the
cluster's name and the time for the header, when it runs out, and an
upload URL for each bucket, or `siteServers` for the site servers. The node
reports each site server as a target of its own,
`site:<address>/<cluster>/<ID>.backup`. `crucible.hyperspike.io/backed-up`
is the agent's answer: the ID, etcd's revision, the size, and each target's
error or `""`. The operator takes the order off once it's answered or runs out,
after 30 minutes. One that fails is ordered again 5 minutes later, from the
first control-plane node that's Ready.

### How it's tested

- **A VM test** (`node/test/cluster.py`, `restores`) takes a snapshot of a
  cluster of three control-plane nodes and a worker, to a SeaweedFS bucket and
  to a site server, and checks that `crucible backup list` lists it in both.
  It writes something after the snapshot, then powers off all three
  control-plane nodes. It checks that another recovery key can't open the
  snapshot, and opens it from the bucket for a seed. The seed restores it
  onto a new machine in the first node's place. The test then checks:
  - what was written before the snapshot is there, and what came after is
    gone;
  - etcd has one member, and its revision jumped;
  - the cluster's CA is the old one;
  - the worker comes back Ready, as the same node, without being touched.
- **Losing one control-plane node of three** is the `replacements` part of
  the same test: no snapshot is needed.
- The test doesn't check that the operator's credentials can't delete a
  snapshot: SeaweedFS can't allow writing without deleting. A snapshot from
  another cluster being refused is covered by Go's tests of the seed.
- **envtest** runs the operator's schedule, its orders and the `BackedUp`
  condition against agents that a test plays.

### Not in this

- **Starting again from a member that's left.** When some control-plane
  nodes survive, but too few for a majority, their data is newer than any
  snapshot. etcd's `--force-new-cluster` would keep it. That's later; for
  now the restore uses a snapshot.
- **Signing snapshots** with the node's TPM, so a bucket can't hold a
  forgery that a person might pick.
- **Persistent volumes.** Ceph's data isn't etcd's, and backing it up is
  Rook's and Velero's job.
- **Clouds.** A managed control plane is backed up by its cloud.

## Certificate renewal

Status: built: the agents' reports and renewals, the operator's orders and
`CertificatesValid`, and a VM test (`renewals` in `node/test/cluster.py`). Item 6
of [#53](https://github.com/hyperspike/crucible/issues/53): *done when* a
cluster that's never upgraded renews its certificates before they expire.

kubeadm's certificates last a year. It renews them on `kubeadm upgrade`, so
a cluster that's upgraded more often than that never notices. One that
isn't stops: first the API server can't reach etcd, then nothing can reach
the API server. A cluster shouldn't have to be upgraded to keep running.

### Which certificates

| Certificate | Where | Who renews it |
| --- | --- | --- |
| The API server's, its clients' for kubelets and etcd, the front proxy's client | Control-plane nodes, `/etc/kubernetes/pki` | This: `kubeadm certs renew` |
| etcd's server, peer and health-check certificates | Control-plane nodes, `/etc/kubernetes/pki/etcd` | This |
| `admin.conf`, `super-admin.conf`, `controller-manager.conf`, `scheduler.conf` | Control-plane nodes, `/etc/kubernetes` | This |
| kubelet's client certificate | Every node, `/var/lib/kubelet/pki` | kubelet itself |
| kubelet's serving certificate | Every node | Nobody, and nothing checks it |
| The CAs | Control-plane nodes | Nobody yet: ten years, an [open question](#open-questions) |
| The admin's certificate from the first node, or from a restore | The person or the seed | Nobody: it lasts a day |

**kubelet renews its own client certificate.** kubeadm's default
`KubeletConfiguration` has `rotateCertificates: true`, and crucible's sets
only the cgroup driver, so it stays on. kubelet asks for a new certificate
through a CSR at a random point between 70% and 90% of the old one's life, the controller
manager signs it with the cluster's CA, and kubeadm's RBAC approves it.
`kubelet.conf` points at the file kubelet rotates, so `kubeadm certs renew`
leaves it alone. This is how workers renew everything they have. It needs
the API server, so a node that's off for most of a year comes back with an
expired certificate and must be reinstalled, as a node that's lost its
`/var` is.

**kubelet's serving certificate** is one it signs itself, at its first
start, for a year. The API server doesn't check it, and kubelet doesn't
renew it. Anything that does check it, such as metrics-server without
`--kubelet-insecure-tls`, needs `serverTLSBootstrap` and an approver of
serving CSRs. That's not in this.

### Who renews them

**A control-plane node's agent, on the operator's order,** one node at a
time, as it [takes a snapshot](#who-takes-it). Renewing restarts the
control plane's pods, and doing it on two nodes at once could take the API
server or etcd's quorum away. Only control-plane nodes have the CA keys
kubeadm signs with. The operator doesn't get them.

1. **Every node's agent says when its certificates run out,** on its own
   `Node`, each time it looks for orders: the earliest `notAfter`, and which
   file it is. It reads the files itself, as `kubeadm certs check-expiration`
   would. A control-plane node reports the earliest of the certificates
   this renews, and leaves out its kubelet's. Renewing doesn't move that
   one, so with it in, the earliest might never move however often the
   operator ordered a renewal. A worker reports its kubelet's, so a kubelet
   whose rotation is failing shows up. On a control-plane node that shows
   up anyway: the node goes NotReady.
2. **The operator orders a renewal** when a control-plane node's earliest
   certificate expires within `renewBefore`, 30 days by default. It picks
   the one that expires first, of those that are Ready, and orders no
   other while that order is open.
3. **The agent renews.** It checks that etcd is healthy and has quorum
   without its own member, as an upgrade does, and refuses the order if not.
   A cluster of one control-plane node has no other member, so its node
   renews anyway: etcd stops for a moment, but there's no other way.
   Then it runs `kubeadm certs renew all` and restarts the static pods one
   at a time: etcd, the API server, the controller manager, the scheduler.
   It moves each manifest out of `/etc/kubernetes/manifests`, waits for
   kubelet to stop the pod, moves it back, and waits for the component to
   answer on its local health endpoint (etcd's `/health`, the others'
   `/livez` or `/healthz`) before the next. The agent's [API
   proxy](#more-control-plane-nodes) leaves the node's own API server out
   while it's down.
4. **The agent answers** on its `Node` with the order's ID, the new
   earliest `notAfter`, and an error or `""`. The operator writes it to the
   `Cluster`'s status, takes the order off, and moves on to the next node
   that's due.

`kubeadm certs renew` keeps each certificate's key and names, so nothing
that trusts the CA notices. The admin's kubeconfig in `admin.conf` is
renewed too, and the operator never reads it.

**An order runs out** after 15 minutes. A renewal that fails, or an order
that runs out, is ordered again an hour later, from whichever node expires
first then. **No renewal is ordered while any control-plane node isn't
Ready**: restarting etcd on another node could leave it without a quorum,
as two of three members would be down. The renewals wait until it's back,
or until a person retires it, and `CertificatesValid` says so if that takes
too long. kubeadm needs only the CA keys,
which are on the node, so a node whose certificates have already expired
still renews; it gets the order through the proxy from any other
control-plane node's API server.

**A restore** brings back the orders and answers of the time of the
snapshot. Their deadlines have run out, so the agent ignores them. The
restored node's `kubeadm init` makes new certificates for a year, and its
agent reports them anew.

**When every control-plane node is past expiry,** nothing can order a
renewal, because no API server answers. That only happens to a cluster
whose operator hasn't run for the month before. The agent then renews by
itself, once a certificate on its node has less than a day left and no
order has come: a cluster where all the API servers restart together is
better than one that's stopped.

### The API

```yaml
kind: Cluster
spec:
  selfManaged:
    certificates:
      renewBefore: 720h       # 30 days, the default
status:
  certificates:
    expires: {node: cp2, time: ..., file: apiserver.crt}   # the earliest of all
    ordered: {id: ..., node: ..., before: ...}
    lastRenewed: {node: ..., time: ..., expires: ...}
    lastFailure: ...
  conditions:
    - type: CertificatesValid
```

`CertificatesValid` turns false when any node's earliest certificate
expires within half of `renewBefore`, so someone is told while there's
still time, and says which node. A worker counts, because its kubelet should
have rotated by then.

**What the operator and the agent say to each other**, on the `Node`:
`crucible.hyperspike.io/certificates-expire` is the agent's report, as
JSON: the time and the file. `crucible.hyperspike.io/renew-certificates` is
the order: an ID and when it runs out. `crucible.hyperspike.io/renewed-certificates`
is the answer: the ID, the new earliest time, and an error or `""`.

### How it's tested

- **A VM test** sets `renewBefore` longer than a year, so every
  control-plane node is due at once. It checks that they renew one at a
  time, that each one's certificates now run out later, that each API
  server serves its renewed certificate, and that the cluster takes writes
  throughout, through whichever API server answers.
- It also stops one control-plane node first, and checks that nothing is
  renewed until it's back, and then every node is.
- **envtest** runs the operator's choice of node, its orders, the retries
  and `CertificatesValid` against agents that a test plays.
- **Unit tests** in the agent read the expiry of the files kubeadm writes,
  and refuse an order that has run out or would leave etcd without quorum.

### Not in this

- **Rotating the CAs**, the Kubernetes one or the machine CA. They last ten
  years. See [Open questions](#open-questions).
- **kubelet's serving certificates**, signed by the cluster's CA. Above.
- **The admin's certificates** people use. They come from the CA by
  whatever a site uses for people, not from crucible.
- **Clouds.** A managed control plane's certificates are its cloud's.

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
  - feed the [hardware watchdog](../node/README.md#the-watchdog), so that a node
    that hangs is reset;
  - shut down, reboot and kexec.

Its only API is a Unix socket that only root can open. The socket offers
service status, start, stop and restart, log streaming, and reboot with a
mode (full or kexec). It accepts nothing from the network. The list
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
  Time sync isn't implemented yet, so a node relies on its hardware clock.

## The node agent

`crucible-agent` is a separate process, also in Rust, which `crucible-init`
starts first and restarts if it exits. A crash in the agent costs a few
seconds of its API, never the node. It:

- brings up networking and time sync, then fetches the machine config from
  user-data, or from the boot server on bare metal;
- applies the machine config at first boot and runs kubeadm;
- serves a **gRPC API over mTLS** (with tonic), for `crucible node`: see
  [The node agent's API](#the-node-agents-api);
- writes new releases to the inactive slot, and asks `crucible-init` to
  kexec or reboot;
- marks a boot good once kubelet is Ready;
- streams service logs from `crucible-init`;
- reports the release and boot slot on the Node object, so `kubectl`
  shows them.

It is the only way into a node. Its API is gRPC rather than annotations on
the Node object, because the cases where an API matters most are the ones
where Kubernetes isn't working: the first boot, and a control plane being
recovered. The agent's API works whether or not kubelet and the API
server do.

The agent's server certificate is signed by a **machine CA**, separate
from the Kubernetes CA, so a leaked kubelet credential can't call the
agent, and the reverse. The agent gets its certificate at join time.

### The node agent's API

Status: built, for break-glass access, and for crucible-operator's orders.
Every node's agent serves it on port 7445, over TLS, whether or not kubelet
and the API server work. The protocol is
[`node/crates/agent/proto`](../node/crates/agent/proto/crucible/node/v1/agent.proto):

| Call | What it does |
|---|---|
| `Status` | The node's name, its machine, release and boot slot, uptime, and the state of `crucible-init`'s services. |
| `Logs` | A service's log from `crucible-init`'s ring buffer, or the kernel's, and with `follow` what's added. |
| `Reboot` | Reboots through the firmware, and with a slot boots that one once, through `BootNext`. It doesn't drain the node or check etcd first. |
| `EtcdMembers` | Control-plane nodes only: etcd's members, as the node's own member lists them. |
| `EtcdSnapshot` | Control-plane nodes only: a snapshot of etcd, streamed, with etcd's hash checked as it goes. It holds every Secret in the cluster in the clear. |
| `IssueCertificate` | Control-plane nodes only: a certificate from the machine CA for someone's key, as an admin or a viewer. |
| `RevokeCertificates` | Control-plane nodes only: revokes certificates by serial number, with a new revocation list. |
| `PutRevocations` | Gives a node a revocation list, which it keeps if it's newer than its own. |
| `Revocations` | The node's revocation list. |
| `ReadFile` | A regular file, streamed, read only. Devices, FIFOs and sockets are refused, as opening or reading one can block or do something. At most 64 MiB a call; an offset reads the rest. |
| `ListDirectory` | What a directory holds: each entry's name, type, size, mode, modification time and a link's target. |
| `SupportBundle` | A tar.gz of the `Status` answer, every service's log, the kernel's, and a fixed list of files from `/proc`, `/sys`, `/etc` and the agent's state. Its `MANIFEST` lists what it has and what was missing. |
| `PacketCapture` | An interface's packets, as a pcap file, for up to 10 minutes and 100,000 packets. It takes a classic BPF program as a filter. |
| `Order` | An order of crucible-operator's, which it also writes on the node's `Node`: a reboot, removing an etcd member, a snapshot, renewing certificates, an upgrade or pulling images. The node follows it once, whichever way it comes first ([How a node gets its orders](node-trust.md#how-a-node-gets-its-orders)). |

A call is added, never changed, so a newer `crucible node` works with older
agents for the calls they have.

**The machine CA** is made by the node that makes the cluster, with the
cluster's CA, and kept with the cluster's other keys in `/etc/kubernetes/pki`.
So it goes to the other control-plane nodes when they join, as the rest of the
keys do, and into every [snapshot](#backup-and-restore). A cluster made before
there was one has none, and its nodes serve no API.

**Agents' certificates.** A control-plane node signs its own, for its name and
the addresses in its machine config. Any other node asks for one with a
CertificateSigningRequest, for the signer `crucible.hyperspike.io/agent`, as
its kubelet. A control-plane node's agent signs it if it comes from that node's
kubelet and names only that node, for the node's name and the addresses its
kubelet reports. The answer comes through the API server, which the node
already trusts, and brings the machine CA with it, so a node never takes that
CA from anyone else. Both are kept on `/var`, so once a node has a certificate
its API works without Kubernetes. They're good for a year, and renewed with
four months left.

**Who may call it.** Only a client certificate from the machine CA that isn't
revoked, in one of three groups (O):

- `crucible:node-admins` may make every call.
- `crucible:node-viewers` may make only the calls that read and hold no
  secret: `Status`, `Logs`, `EtcdMembers`, `SupportBundle` and `Revocations`. Logs can still say
  more than a status does, so give a viewer's certificate with that in mind.
- `crucible:node-operators`, crucible-operator's, may call only `Order`.
  Viewers may not. The operator gets its certificate, for a week, with a
  CertificateSigningRequest that a control-plane node's agent signs, as it
  signs the workers' agents': only from crucible-operator's service account,
  `crucible-system:crucible-controller-manager`, or an admin of the cluster,
  and only named `CN=crucible-operator,O=crucible:node-operators`, for client
  auth. `IssueCertificate` doesn't issue this role.

Agents' own certificates are for serving only, so a node can't call another's.
The node that makes the cluster sends back an admin's certificate for the
admin's key with the cluster's CA, and the [site
seed](hub-bootstrap.md#on-bare-metal) writes it next to the kubeconfig. It's
good for as long as the machine CA, ten years, because it's for when nothing
else works: keep it offline, with the admin's key. For everyday use, it issues
other certificates, named, for an hour to a year (90 days unless asked):

```sh
crucible node --ca hub.node-ca.crt --cert hub.node-admin.crt --key admin.key \
  --nodes 10.10.0.11 certificate --name alice --role viewer --key alice.key -o alice.crt
```

The key is made where the command runs, if there's no such file, and never
leaves it. Calls that change something (a reboot, a certificate, a revocation,
an order), take a snapshot, read a file, make a support bundle or capture
packets are written to the node's kernel log with who asked: an order says it
came "through the agent's API", from whom.

**Revoking a certificate.** `crucible node revoke` takes certificates' files or
their serial numbers, in hex, as `certificate` prints them. It revokes them on
the first control-plane node of `--nodes`, then gives the new list to the
others:

```sh
crucible node ... --nodes 10.10.0.11,10.10.0.12,10.10.0.13,10.10.0.21 revoke alice.crt
crucible node ... --nodes 10.10.0.11,10.10.0.21 revocations
```

- **The list** is an X.509 CRL from the machine CA, so a node can take one from
  anywhere and check it. Each node keeps the newest it has seen, and checks it
  on every call. A certificate can't revoke itself, so an admin can't shut
  themselves out by mistake.
- **Nodes the command didn't reach** get it through the API server. Every
  minute, each control-plane node merges the lists on all the Nodes, as the
  annotation `crucible.hyperspike.io/machine-crl`, into its own, and puts its
  own on any Node with an older one. Every node takes the one on its own Node
  when it looks for orders, every 30 seconds. Two control-plane nodes that
  revoke at once both keep what both revoked.
- **It goes with the cluster's keys** to new control-plane nodes and into
  snapshots, so a restore doesn't let back in whom the snapshot's list shut
  out. Revocations made after the snapshot was taken have to be made again.
- **A list that can't be read** lets everyone in, and says so in the kernel
  log: refusing everyone would shut out the admin who could fix it, when the
  API is the only way in.

```sh
crucible node --ca hub.node-ca.crt --cert hub.node-admin.crt --key admin.key \
  --nodes 10.10.0.11,10.10.0.12,10.10.0.21 status
crucible node ... --nodes 10.10.0.21 logs kubelet -f
crucible node ... --nodes 10.10.0.11 etcd members
crucible node ... --nodes 10.10.0.11 etcd snapshot -o etcd.db
crucible node ... --nodes 10.10.0.21 reboot --slot a
crucible node ... --nodes 10.10.0.21 ls /var/lib/kubelet
crucible node ... --nodes 10.10.0.21 cat /var/lib/kubelet/config.yaml
crucible node ... --nodes 10.10.0.21 support -o w1.tar.gz
crucible node ... --nodes 10.10.0.21 capture -i node0 --duration 1m -o w1.pcap
tcpdump -ddd 'tcp port 6443 and not port 7445' > api.bpf
crucible node ... --nodes 10.10.0.21 capture -i node0 --bpf api.bpf -o - | wireshark -k -i -
```

**Files.** `cat` and `ls` see the whole node, as root does, keys
included. Files of `/proc` and `/sys` say they're empty, so a file is read to
its end. `cat` stops at 64 MiB; `--offset` and `--limit` read a larger file
in parts.

**The support bundle** has no keys, by construction: it's a fixed list, and
leaves out `/etc/kubernetes` (its PKI and kubeconfigs), the agent's and machine
CA's keys, the machine config (it can hold a join token and the backup
servers' keys), the boot key's and a restore's state, and kubeadm's config. Its
logs are the ones `logs` shows. A file that's missing is noted in its
`MANIFEST`, not an error.

**Captures** come from an `AF_PACKET` socket on the interface, which isn't
made promiscuous, so it sees what the node sends and receives. There's no
libpcap on the node, so a filter is BPF bytecode: `--bpf` takes what `tcpdump
-ddd '<filter>'` prints, made where tcpdump is. Without a filter the agent
leaves out TCP port 7445, its own API's traffic, or a capture through the API
would capture itself. With one, that's up to the filter: add `and not port
7445`. A capture stops after its duration, its packet count or 256 MiB, or
when the caller goes; `-o -` writes it to stdout as it comes.

**crucible-operator's orders** go to the agents through `Order` as well as on
their Nodes, at each node's `InternalIP`, so port 7445 has to be open from
the operator's pod to every node. Without that, or without a machine CA,
nothing breaks: the agents read their Nodes, as they did before there was a
call for it.

Not yet: a node could ask for a certificate for another node's address
through its Node's addresses, which its kubelet reports: a call to that
address would then reach it, but not with the caller's client certificate,
which TLS never sends on. The operator names the node in TLS, not only its
address, so its orders reach only the node they're for.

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
| LVM, TopoLVM; Rook OSDs in some layouts | lvm2, with udev sync and udev rules; dmeventd for thin pools and RAID |
| Multipath | multipathd, its udev rules, `/etc/multipath.conf` |
| iSCSI CSI drivers (Longhorn, democratic-csi, Trident and others) | iscsid and `iscsiadm`, and a per-node initiator name |
| NVMe over Fabrics | nvme-cli and a per-node host NQN |
| Rook/Ceph | the `rbd` and `ceph` drivers, built into the kernel, and macvlan for its storage network (see the [on-prem plan](on-prem.md)) |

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
| kubeadm | Go | Static: upstream's release |
| kubelet | Go | Upstream's release, which is dynamic, against glibc |
| CRI-O, crun, conmon-rs, pinns, CNI plugins | Go, C, Rust | Static: CRI-O's release bundle |
| lvm2 | C | Static, as Talos builds it |
| udevd, multipath-tools, open-iscsi | C | Dynamic, against musl |

kubelet is the exception. Building it statically ourselves would work, but
nodes would then run a kubelet upstream never tested. The root instead
carries the four glibc files it loads (the loader, libc, libpthread and
libresolv), in directories musl doesn't search. The image build fails if any
program's loader or libraries are missing.

kexec and dm-verity need no binary: `crucible-init` calls
`kexec_file_load`, and the kernel sets up the verity root from
`dm-mod.create=`. kubeadm's preflight checks look for host tools such as
`nsenter`, `ip`, `iptables`, `ethtool` and `socat`. Most of those checks
are warnings. Cilium runs entirely in containers and replaces kube-proxy,
so the host needs no iptables. kubeadm also refuses a kernel without the
options it lists, read from `/proc/config.gz`. Both lists should be checked
for each Kubernetes version.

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
  run it on musl, and milestone 6 tests snapshots and resizes under memory
  pressure, not just creation.
- **DNS.** musl's resolver gained TCP fallback in 1.2.4, and treats search
  domains a little differently from glibc. The image pins musl 1.2.4 or
  later. The static Go binaries use Go's own resolver.
- **GPUs.** NVIDIA's userspace libraries and container toolkit are built
  only for glibc. GPU pools would carry a glibc runtime for them alone, kept
  apart from the rest of the root, much as Talos ships glibc as a separate
  extension for NVIDIA. The files kubelet needs aren't enough for them. This
  is the one place an image variant comes back.
- **Binaries drivers copy onto the host.** A few CSI drivers and storage
  agents copy their own glibc binaries to the host and run them there.
  Those won't run on a root with so little of glibc, and `/var` is mounted
  `noexec` except for kubelet's and the CNI plugins' directories, which
  blocks most of them anyway. Drivers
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
  sigstore). The image's policy accepts any image for now.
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
    release: {version: 1.35.2-r3, kubernetes: 1.35.2, ...}   # see Upgrades
    controlPlane:
      instanceType: cx32
      replicas: 3
    datastore:
      type: Etcd            # Etcd | ExternalEtcd | Kine
      # kine:               # with type: Kine
      #   endpointSecretRef: {name: kine-dsn}
      events:               # optional; unset, events stay in the main datastore
        type: Etcd          # Etcd | KineNATS
---
kind: NodePool
spec:
  release: {...}            # defaults to the Cluster's
  runtimeClasses: [krun]    # RuntimeClasses this pool offers; needs /dev/kvm
  upgrade:
    strategy: InPlace       # Replace | InPlace
    method: Kexec           # with InPlace: Kexec | Reboot | Reinstall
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

- **The CA where there's no TPM, and losing it.** How the
  [cluster's CA](#the-clusters-ca) is handed over on clouds whose VMs have no
  TPM, how it's backed up in case every control-plane node is lost, and
  whether a site can keep its key in an HSM or KMS of its own.
- **Secure Boot keys.** Whether nodes trust crucible's own keys, enrolled
  in the firmware (possible on bare metal, and on clouds that allow custom
  UEFI keys), or a Microsoft-signed shim, which brings shim's review
  process. Either way the kernel, and `crucible-boot` if it's ever built,
  is signed with crucible's key.
- **Firmware and `BootNext`.** Which hardware honours `BootNext` and
  `BootOrder` reliably, and whether any target needs `crucible-boot`.
- **Image distribution.** Where to publish images, how to sign them, and
  how each provider takes them: cloud images (Hetzner snapshots). On bare
  metal the site servers serve them ([Upgrades](#what-a-release-is)).
- **The agent API's roles.** Whether crucible-operator gets a client
  certificate of its own, with only the calls it needs, and whether there's
  a read-only role. Today there's one: the node admin's
  ([The node agent's API](#the-node-agents-api)).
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
- **Load balancer for the API server in clouds.** The cloud's own, or the
  same proxy as on [bare metal](#more-control-plane-nodes).
- **Machine acceptance.** What a site's acceptance policy can match on
  (serials, EKs, an allowlist from a purchase order), and what happens to
  machines whose TPM has no EK certificate.
- **The boot server's availability.** One DaemonSet pod per control-plane
  node answering proxyDHCP, and what happens when a site's network blocks
  it.
- **Addresses across clusters at a site.** The site survey stops a cluster
  from taking an address already in use, but two clusters installing at
  once can still race for the same free range. Either the site declares a
  range per cluster, or crucible keeps a site-wide allocation somewhere
  both can see, which no single cluster owns.
- **UniFi's API.** Whether its official Network API covers switch ports,
  DHCP options and BGP well enough, or crucible needs the unofficial
  controller API.
- **Rotating the CAs.** The Kubernetes CA and the machine CA both expire,
  in ten years, and rotating either touches every node.

## Milestones

Bare metal is built first, and trusted, self-repairing nodes for stateless
workloads come before storage. Everything up to milestone 7 is tested in VMs:
QEMU with OVMF, a software TPM (swtpm), an emulated Redfish BMC, and virtual
disks and networks for Ceph. `BootNext`, HTTP Boot, TPMs and real BMCs also
need testing on hardware, from milestone 3 on.
The design of milestones 3 to 5 is in
[Trusting and repairing nodes](node-trust.md). What Rook and its storage
network add to each milestone is in the
[on-prem plan](on-prem.md#what-this-adds-to-each-milestone).

1. **Boot.** Build the image, `crucible-init` (both stages and the service
   supervisor) and a stub agent. Done when a UEFI VM boots the signed
   kernel, mounts the verity root, and supervises udevd and the agent.
2. **Kubernetes with Cilium and Multus.** CRI-O, kubelet and kubeadm in the
   image, and the agent's networking and machine config. Done when VMs form
   a cluster without kube-proxy, and pods on different nodes reach each
   other over a second, macvlan interface, which they still have after every
   node reboots at once.
3. **Trusted boot.** Disk encryption, TPM identity, signed machine configs,
   signed kexec, and revocation. Done when a node opens `/var` unattended
   after a reboot and a kexec, and refuses a swapped `/var`, another
   machine's config, an unsigned kernel and a revoked one.
4. **Network install.** The installer kernel, the boot server, attestation
   and acceptance, the `Machine` kind, the site survey, and the agent's gRPC
   API and machine CA. Done when blank machines become a cluster without
   anyone logging in to one, a reinstall keeps `/var` and the storage disks,
   and a fake boot server gets no secret and can't change an installed node.
5. **Repair.** The watchdog, power control over Redfish with IPMI as the
   fallback, and the operator's repair steps and limits. Done when nodes
   recover by themselves after they're hung, corrupted or cut off in the
   middle of an install, and a network partition wipes nothing. **On-prem
   clusters for stateless workloads are complete here**, apart from the
   day 2 work below.
6. **Rook, with Ceph's replication on its own network.** Done when a volume
   survives losing any one node, replication traffic stays on the storage
   interface, and a rolling reboot under load loses no writes. An iSCSI CSI
   driver with multipath, and LVM thin volumes through TopoLVM, are tested
   here too.
7. **Rook, with Ceph's client traffic on that network as well.** Done when
   CSI mounts use the storage interface and survive a monitor failover.
8. **An on-prem hub, and day 2.** The bare metal provider and the
   `selfManaged` API, the bootstrap token issuer, the seed running at the
   site, and pivot on top of Rook. Then the `crucible node` CLI, etcd
   snapshots and a restore drill, certificate renewal, and in-place upgrades
   that wait for Ceph. Done when `crucible bootstrap` and then pivot produce
   a working hub, and it upgrades itself one node at a time. **No production
   cluster before this**: one that can't be restored, or that stops after a
   year, isn't usable.

After those, in no fixed order:

- A [separate events store](#a-separate-store-for-events): a second etcd,
  then kine with NATS, compared under a hub's load.
- Kine as the main datastore.
- Firmware updates.
- Network devices: MikroTik in Render mode, then Apply, then UniFi once its
  API is checked.
- krun for agent sandboxes on a KVM pool: `exec`, logs, attach and
  port-forward through CRI-O, Agent Sandbox warm pools and how fast they
  start, and the admission policy. Choose krun or Kata on the results.
- Hetzner, with Replace rollouts, once someone asks for it.
