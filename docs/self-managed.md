# Self-managed clusters (design)

Status: proposal. Nothing here is built yet. The managed path (EKS, GKE, AKS,
DOKS, LKE) comes first.

This document covers two things: which clouds crucible supports next, and
how it will run Kubernetes where no cloud runs the control plane for it. The
answer to the second is a small kubeadm-based distribution of crucible's
own: an immutable OS image, kubeadm, and a node agent, all reconciled by the
cluster's own crucible-operator.

## Providers

| Provider | Kind | Plan |
| --- | --- | --- |
| AWS, GCP, Azure | managed | done |
| DigitalOcean, Linode | managed | next |
| Scaleway, OVHcloud | managed | if users ask |
| Hetzner | self-managed | if users ask; the first self-managed target |
| Bare metal, on-prem | self-managed | after Hetzner |

Not planned: Oracle Cloud (OKE). Not used as dependencies: Talos, k3s and
RKE2. crucible's distribution borrows ideas from all three (see below), but
it shouldn't rest on a project whose stewardship it can't count on.
kubeadm, etcd, kine and the systemd tooling are community projects with no
single vendor.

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
| Talos | No SSH; nodes managed only through an API | The node agent is the only way in |
| Talos | One declarative config document per node | A machine config rendered from the Cluster or NodePool and delivered as user-data |
| Talos | Read-only root that the initramfs pivots into | A UKI with a dm-verity root; only `/var` persists |
| Talos | A/B images, rollback, kexec into new kernels | systemd-sysupdate, boot assessment, `systemctl kexec` |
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

At boot, the initramfs checks the root filesystem against the hash in the
UKI, mounts it read-only and switches root into it. The root holds
containerd, kubelet, kubeadm and the node agent at fixed versions. Persistent
state (`/var/lib/kubelet`, `/var/lib/containerd`, `/var/lib/etcd`) lives on
a separate partition. Everything else is either part of the image or is
regenerated at boot.

Partitions are A/B. **systemd-sysupdate** writes a new version to the
inactive slot. **systemd-boot's automatic boot assessment** gives the new
entry a fixed number of tries; the node agent marks the boot good only once
kubelet is Ready. If that never happens, the next boot falls back to the old
slot, so a bad image rolls itself back without anyone logging in.

One image version pins the kernel, containerd and the Kubernetes minor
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
   - **InPlace**: set the node's target version. The node agent runs
     systemd-sysupdate, then:
     - **kexec** into the new UKI if the kernel changed. This skips
       firmware and POST, so the reboot takes seconds.
     - **soft-reboot** if only userspace changed. It switches to the new
       root without restarting the kernel. It needs systemd 254 or later.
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

## The node agent

A small daemon in the image runs as a systemd unit, not as a pod, so it
works before kubelet does and while kubelet is broken. It:

- applies the machine config at first boot and runs kubeadm;
- carries out upgrades (sysupdate, then kexec, soft-reboot or reboot) when
  the operator asks;
- marks a boot good once kubelet is Ready;
- reports the image version and boot slot through the Node object.

It is the only way into a node. Its API is the Node object: the operator
writes the target version as an annotation, and the agent reports through a
node condition. That avoids opening a port and needs no credentials beyond
the kubelet's own.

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
- **The agent's API.** Node annotations are simple. A per-machine CRD
  would give the agent a status of its own and a cleaner history.
- **Load balancer for the API server.** A cloud load balancer where there is
  one; kube-vip or a VIP on bare metal.

## Phasing

1. Build the image with mkosi and write the node agent, with only first boot
   and kubeadm init and join. Test it against the Fake provider and local
   VMs.
2. Add the `selfManaged` API, the bootstrap token issuer, and Replace
   rollouts.
3. Add InPlace upgrades with sysupdate, kexec and soft-reboot, and the boot
   assessment.
4. Add Hetzner as the first real provider, once someone asks for it.
5. Add Kine and bare metal.
