# Trusting and repairing nodes (design)

Status: partly built. [`node/README.md`](../node/README.md) describes what is.

How an on-prem node boots without being watched, proves what it is, and gets
repaired without a person, and what stops an attacker from using any of
that. It builds on [Self-managed clusters](self-managed.md).

The rule: **`/var` is the only state a node has. Everything else comes from a
signed image at every boot and can be thrown away.** Stateless workloads need
only this much, so it comes before Rook.

## What we defend against

| Attacker | Must not be able to | Stopped by |
| --- | --- | --- |
| A fake boot server on the site's network | Change the OS, reconfigure an installed node, or collect secrets | Secure Boot, the verity hash, signed machine configs |
| A fake machine asking to join | Get a token, a certificate or the CA | TPM attestation and acceptance |
| Someone who takes a disk | Read anything on `/var` | Encryption with a key only that machine's TPM releases |
| Someone who swaps or edits a disk | Run code on a node the cluster trusts | Verity for the root; the volume check for `/var` |
| Someone with an old signed image | Bring back a hole that was fixed | Revocation |
| Root on a running node | Start an unsigned kernel, or survive a reinstall | Signed kexec and lockdown; repair that discards state |

Not covered: someone who takes a **whole running server**. It starts by
itself, because it has to after a power cut, and its TPM opens its disk.
They get no login, but they do have the machine. [A key from the
network](#a-key-from-the-network) is for sites that need more.

## What's on /var

`/var` persists through reboots, kexec, upgrades and, by default, reinstalls.
Not everything on it is worth keeping, and a repair [resets](#by-the-cluster) it:

| On `/var` | Kept when the node is reset |
| --- | --- |
| The machine config, and the machine ID | Yes |
| etcd, on control-plane nodes | Yes |
| `/var/local`, which is for local volumes and other data of the site's own, and `/var/lib/rook` | Yes |
| Kubernetes certificates and kubeconfigs | On control-plane nodes; a worker joins again |
| Static pod manifests, and kubelet's config | On control-plane nodes |
| Images, containers, logs, pods' volumes, CNI plugins and state | No |

A **reset** deletes everything that isn't on the keep list, rather than a
list of things to delete, so something nobody thought of doesn't survive it.
That goes for a `hostPath` volume anywhere else on `/var` too.

A control-plane node keeps what kubeadm wrote, because it can't join again while
etcd still has it for a member. If that's what is broken, a reset doesn't help,
and the node is set aside.

### Encryption

`/var` is encrypted with a key that's kept in the TPM and nowhere on the
node's disk in the clear. The node makes it at its first boot. The TPM gives
it out only under the same **PCR 7**, the firmware's record of its Secure Boot
settings and of the certificate that verified the kernel. The node opens
`/var` with no network and no person. [`node/README.md`](../node/README.md#var)
describes it as built.

PCR 7 rather than PCR 4, which records the exact kernel: PCR 4 changes with
every release, and after a kexec it still describes the old one. The price is
that any kernel signed with our key can open `/var`, so keeping bad releases
from booting matters more (see [Revocation](#revocation)).

- Updating the firmware's keys or revocation list changes PCR 7, and the TPM
  then refuses the key. Storing it again for the new value before such a
  change isn't built yet.
- A **recovery key** opens `/var` when the TPM is lost. Each node seals its
  disk's key to a public key whose private half the site keeps offline, and
  keeps the result at the start of the partition, so the disk and the offline
  key are enough.

### A key from the network

Optional, and off by default. A node that needs a key from the site's network
to open `/var` stays shut when it's stolen, and still restarts without a
person. [`node/README.md`](../node/README.md#needing-a-key-server) says how to
turn it on.

**Two halves.** The TPM keeps the disk's key encrypted with a **boot key**
that the key servers have. Neither is any use alone: a server never sees the
disk's key. The node makes the boot key and gives it to every server, so they
never have to talk to each other, and any one of them is enough. It also
keeps it on `/var`, where only someone who has opened the disk can read it. Because only that wrapping changes, a node can start or stop
needing the server without encrypting `/var` again. Which of the two applies
is recorded in the TPM with the key, so nobody can turn it off by editing the
disk.

**At boot,** before `/var` is opened:

1. The node reads its signed machine config from the EFI system partition,
   because `/var` is still shut, and checks it against the site its TPM
   remembers. A config holds no secrets, so it can be there in the clear. It
   says how to configure the network, and has the key server's address and
   public key, apart from those of the server that gives out join tokens.
2. The node measures its site into PCR 14 and [attests](node-attestation.md),
   as it does for a join token. The request says that it wants its boot key,
   so the server makes no join token. PCR 14 stays open, because a node that
   hasn't joined needs it for its token; the agent closes it, as now.
3. The TPM gives out the encrypted half, and the node opens `/var`.

This runs in a program that `crucible-init` starts, as `crucible-var` is now.
PID 1 still reads nothing from the network.

**A server that only checks who's on the network isn't enough** (that's how
Clevis and Tang work): a thief who can reach it from outside gets the key too.
Here the server knows each machine, and refuses a stolen one once it's told.

**Withdrawing a machine isn't instant.** The key server can't ask the cluster
at boot, because the cluster may be waiting for it. It has a list of its own,
in a file that a person can edit on the server. [Withdrawing a
machine](#withdrawing-a-machine) is how the cluster keeps it in step.

**The server has to know a release before the nodes run it.** It refuses a
kernel it doesn't know, and firmware that logs something new, and then every
node that restarts stays shut. So an upgrade adds the release to the key
server first, and a firmware update is tried on one node.

**Boot keys need a backup.** Without them every node that uses one needs the
recovery key, which is why a config that asks for one has to have a
`recoveryKey` too. A server writes a boot key to its disk before it says that
it has it, and the node starts to need it only after that.

**When the server can't be reached** the node waits and goes on asking. It
doesn't panic, reboot in a loop or fall back to opening without it. The
recovery key still opens the disk, because what it seals is the disk's whole
key.

**The server can't run on the nodes that need it.** After a power cut
everything would wait for everything else. It needs its own machine, or
better two, that start without it: a [site
server](self-managed.md#site-servers), which can serve network boots, DHCP and
DNS as well. It doesn't protect against someone who takes that machine as
well, so it belongs in another room, or at least another rack. A boot key
alone opens nothing.

### Withdrawing a machine

Built. [How to set it up](resources.md#withdrawing-from-the-key-servers), and
[the protocol](node-attestation.md#withdrawing-a-machine).

**Retiring a machine withdraws it.** Setting `spec.retired` on its `Machine`
takes it out of the cluster, [as now](#replacing-a-control-plane-node), and
then has every key server refuse it its boot key. The second half doesn't wait
for the node to stop being Ready: a stolen machine is usually off, and a running
one doesn't need its boot key until it restarts. That's strict for a machine
that's only being replaced, but nothing about it is manual, and its disk can
still be [moved](#a-new-tpm-for-an-old-var) with the site's recovery key, which
needs no key server. No other field is added.

**The cluster can take machines away, never add them.** Accepting a machine
stays with whoever can write the key server's `clusters/` directory, as now. So
someone who takes over the cluster can at most have machines refused, which
keeps them shut until a person fixes it. They can't give a disk key to a
machine, or give one back to a machine that was withdrawn.

**The operator tells the key servers.** It sends each one `POST /v1/withdraw`
with the machine's ID, signed with a **withdraw key**:

- The cluster's file on the key server has the public half
  (`crucible keyserver cluster-file --withdraw-key withdraw.pub`), and the
  operator has the private half in a Secret. Whoever steals it can only
  withdraw machines.
- The signature covers the cluster's name, the machine's ID and the time, and
  the server refuses one more than a few minutes old, so a withdrawal can't be
  replayed into another cluster's file.
- The operator retries a server that doesn't answer, and says how far it got
  in a `Withdrawn` condition on the `Machine`, such as `withdrawn on 2 of 3 key
  servers`. It alerts while any server is left.
- A server that has withdrawn a machine says so again if asked again.

**A withdrawal sticks.** The server writes it to its disk before it answers,
and from then on refuses the machine even though its cluster's file still
lists it, and refuses new boot keys from it. It keeps the keys it has, so a
mistake can be undone, but only on the server: `crucible keyserver restore
<machine ID>`. Setting `retired` back to false doesn't undo it. Taking the
machine out of the cluster's file afterwards is tidy, not needed.

**Which servers.** The operator's config lists the key servers, each with its
address and public key, as the machine configs do, and the name of the
cluster's file on them. A server missing from it never hears of a withdrawal,
so it has to be kept in step with the machine configs. Whether the list should
come from a store outside the cluster instead is an [open
question](#open-questions).

**What was ruled out.**

- **Key servers reading the cluster's `Machine`s.** Each would need a
  long-lived token for the cluster. And a machine missing from what it read
  would have to count as withdrawn, so one bad read, or a deleted namespace,
  could shut every node out at its next boot.
- **A revocation list signed with the site key.** That key is kept offline, so
  withdrawing wouldn't be one step.

**Done when** a VM test, with two key servers, retires a machine that needs a
key from the network, and it stays shut at its next boot; one of the servers
is down when the machine is retired and refuses it once it's back; and
setting `retired` back to false doesn't give it its key again.

### A new TPM for an old /var

After a mainboard is replaced, the disk is fine but belongs to a
machine that's gone, because a machine's ID comes from its TPM. The new one
has to be accepted like any other, and needs the disk's key:

1. The installer on the new machine finds a finished `/var` that its TPM has
   no key for. It changes nothing, and announces the machine together with the
   disk's recovery record, which is no secret.
2. A person accepts the new `Machine` and signs a config for it.
3. They take the record to where the recovery key is kept. `crucible recovery
   transfer` opens it and encrypts the disk's key for the new machine, and
   only that comes back. `TPM2_MakeCredential` carries at most 32 bytes and
   the disk's key has 64, so it carries a random key, and the disk's key is
   encrypted with that, bound to both machines' IDs. Nothing on the network
   ever has the disk's key in the clear, except the node itself, and the
   recovery key never leaves.
4. The installer installs the node and keeps `/var`. The program that opens
   `/var` then measures the site into PCR 14, attests, and asks for the result
   of step 3. The installer can't ask: its kernel isn't one the server
   accepts. The TPM decrypts the result, the node checks that it opens `/var`,
   and the TPM keeps it under PCR 7 as if the node had made it.
5. The node writes a new recovery record in place of the old one. A person
   deletes the old `Machine`, so it can't attest if it's ever repaired. They also
   remove the transferred key from the new `Machine`: whoever can read it there
   and has the machine no longer needs the server.

Both locks in steps 3 and 4 are needed. Without the TPM's, the server could
read every disk it transfers. Without the server's, a thief with the machine
could start an OS of their own on it and ask the TPM to decrypt the key, which
`TPM2_ActivateCredential` does whatever was booted.

The TPM they encrypt to can read the disk, and anyone who has a copy of the
record can announce it from a machine of their own. So the command shows the
old machine's ID, and the person types the new one's from its console. The
command checks the TPM maker's certificate too, if there is one.

This encrypts to the attestation key before the machine asks, so that key has
to be the same at every boot. It is, because the TPM derives it from a fixed
template, and `node/test/transfer.py` depends on it.

[`node/README.md`](../node/README.md#a-new-tpm-for-the-same-node) has the steps.

A control-plane node keeps its name and its etcd data this way. If the rest of
the control plane is healthy, it's simpler to remove the member and install
the machine from blank.

### The volume check

Encryption alone doesn't stop a swap. Anyone can make a volume and seal its
key to a TPM from outside, and `/var` holds static pod manifests, which run
as root. So there is no header that says how `/var` is encrypted: the cipher
and the layout are fixed, and the key comes from the TPM. A `/var` that this
node didn't make decrypts to noise, and the node panics before it reads
anything on it.

Encryption also doesn't detect edits: changed sectors decrypt to garbage
rather than to an error. dm-integrity would catch them, at a cost in write
speed that has to be measured first.

## Signed machine configs

A machine config is signed with the **site key**: the seed holds it first,
then the cluster's operator. This settles "Trusting the boot server" in the
self-managed design. A config:

- names the one machine it's for, by the hash of its TPM's endorsement key;
- has a number that only goes up, and the TPM keeps the highest one seen, so
  an old config can't be replayed;
- holds **no secrets**. The join token is sent separately, encrypted to the
  machine's attested TPM key, and is valid once and briefly.

The agent checks the signature at every boot, not only when it installs.

**The first install** is the weak moment, because a blank machine doesn't
know the site key yet:

- **By default, the first key wins.** The installer stores the site key in
  the TPM, and from then on takes configs signed with that key and no other.
  A fake server could therefore capture a machine that's still blank. It gets
  hardware, but no secrets, and the real cluster sees that the machine never
  arrived.
- **A strict site delivers the key first**, through the BMC or at the
  console, and the installer refuses to run without it.

A new site key has to be signed by the old one.

## Kexec

Kexec replaces the kernel in seconds, without the minutes a server spends in
firmware. It also skips everything the firmware does: Secure Boot's check,
the TPM's measurements, and the hardware reset. So it's supported, for
upgrades, with these rules.

**Only signed kernels.** The node's kernel gets:

| Setting | Why |
| --- | --- |
| `KEXEC` off, `KEXEC_FILE` on | The older system call takes an unsigned kernel |
| `KEXEC_SIG_FORCE`, `KEXEC_BZIMAGE_VERIFY_SIG` | The running kernel checks the next one's signature |
| `INTEGRITY_PLATFORM_KEYRING`, `LOAD_UEFI_KEYS` | It checks against the keys the firmware trusts |
| `SECURITY_LOCKDOWN_LSM`, forced to integrity mode | Root can't patch the running kernel instead. Confidentiality mode would break Cilium |
| `INITRAMFS_FORCE` | `kexec_file_load` also takes an initramfs, which is never signed and would be unpacked over the built-in one. This ignores it. x86 doesn't offer the option, so the build changes one line of the kernel's Kconfig |

#36 adds these settings. Until it merges, the kernel inherits `KEXEC=y` from
the default configuration, and root on a node can start any kernel.

**The TPM is told.** Before it jumps, `crucible-init` extends a PCR with the
next kernel's hash. Attestation then shows the kernel the firmware started
and each one after it. `/var` opens as usual, because PCR 7 hasn't changed.

**A kexec doesn't prove a slot boots.** The firmware never started it, so the
agent doesn't put it first in `BootOrder`. It sets `BootNext`, and the slot is
committed the first time the node comes up healthy through the firmware. The
old slot isn't overwritten before then.

**A full reboot is required** for repairs, because bad hardware state can
survive a kexec, for revocations, and for firmware updates. A pool can also
set how long a node may go without one.

## Revocation

Any release we signed boots until it's revoked. When one has a hole worth
the trouble:

1. Every node moves to a newer release, in both slots.
2. The agent adds the old kernel's hash to the firmware's revocation list
   (dbx), in an update signed with the site's firmware key, and the firmware
   refuses it from then on.
3. The agent also refuses to kexec into a revoked release. The kernel's
   check is of the signature, and shouldn't be relied on to consult the list
   of hashes.

Ordinary upgrades revoke nothing, because the old slot is the way back.

## Repair

Being built: the second item of
[#53](https://github.com/hyperspike/crucible/issues/53).

A broken node should come back without a person. A repair that goes wrong can do
more harm than the fault, so the design starts from what must not happen: **a
network fault must never wipe a node.**

From outside, a dead node and one with a cut cable look the same. So the cluster
doesn't try to tell them apart:

- **The cluster can only cut a node's power on its own.** That loses nothing
  that's on the disk.
- **Everything else, the node has to fetch.** To be reinstalled or wiped, a
  machine boots the installer, reaches the site's server over the node network,
  and asks what to do. One with a cut cable can't ask, so nothing happens to it.
- **The node's signed config has the last word on wiping.** The installer
  refuses to wipe unless the site signed that this machine may be. So someone who
  takes over the cluster can't wipe the machines that matter.

### On the node

- **`crucible-init` restarts** a service that exits, as it does today. An agent
  that hangs will be restarted too, once it has orders to fetch.
- **The [hardware watchdog](../node/README.md#the-watchdog)** resets a node that
  hangs. Built. `crucible-init` feeds it as long as its own loop runs, the disk
  answers a small read within two minutes, and a process it kills does end. It
  does **not** depend on kubelet, the API server or the network, or an outage
  would reboot every node.
- **[Three failed boots in a row](../node/README.md#after-failed-boots)** start
  the installer, once. Built. A damaged root panics the kernel wherever it's
  read, so the node can only count: the first stage of `crucible-init` adds one,
  and the second clears it after five minutes, or when the node is shut down in
  order. Clearing it as soon as something starts would miss a root that's damaged
  further on. A node that waits for a key server has started too.
- **[The installer asks](../node/README.md#reinstalling)** before it touches a
  machine that has a node. Built. If there are no orders, or no server answers,
  it boots the disk again.
- **A node never decides to reinstall or wipe itself.** Alone, it keeps its pods
  running and keeps trying. If the installer finds its OS damaged, it says so,
  and the server has an accepted machine's OS written again, with all of `/var`
  kept.

### By the cluster

Built, and so are the [limits](#what-keeps-repair-from-doing-harm).
[How to use it](resources.md#repair).

crucible-operator takes a broken node up these steps. After each it waits 15
minutes for the node to be Ready.

| Step | When | Does | Keeps |
| --- | --- | --- | --- |
| 1. Reboot | Not Ready for 5 minutes | A full reboot, through the agent or the BMC | All of `/var` |
| 2. Reinstall | The reboot didn't help | Writes the OS again, deletes what isn't on the [keep list](#whats-on-var), and a worker joins again | The keep list |
| 3. Wipe | That didn't help, and the signed config allows it | Makes a new `/var` | Nothing |
| 4. Set aside | Nothing helped, or nothing more is allowed | Stops trying, and alerts | Everything |

- **Reset and reinstall used to be two steps.** Both need a reboot and a new
  join, so a reset alone saves only the minute it takes to write the OS.
- **Wiping is off unless the signed config says `"wipe": true`.** That's for
  workers that keep nothing, and a control-plane node's config can't say it. The
  installer decides by the config. The agent repeats it on its `Node`, so that the
  operator doesn't order what would be refused.
- **A wipe makes the old `/var` unreadable.** The installer clears its header, and
  then deletes its key from the TPM. Only the site's offline recovery key could
  open it after that, and only with an older copy of the header. The next boot
  makes a new `/var` with a new key. A wipe that's cut off goes on at the next try,
  and at no point is there half a node.
- **Control-plane nodes** are repaired only while etcd has a majority without
  them, and never wiped without a person, at least until
  [backups](https://github.com/hyperspike/crucible/issues/53) work. To replace
  one, a person [retires](#replacing-a-control-plane-node) its `Machine`.

### How a node gets its orders

The operator writes every order on the node's `Node`, as an annotation, and
then hands the same order to the node's agent, through [its
API](self-managed.md#the-node-agents-api). Built.

- **A running node's agent** reads its own `Node` every 30 seconds, through its
  [API server proxy](self-managed.md#more-control-plane-nodes) and with
  kubelet's certificate. The agent says there which machine and which boot
  this is, and the operator puts the order to reboot beside it. An order names
  the boot it's for and runs out after 15 minutes by the API server's clock. So
  it's followed once, and not by a node whose cable was cut until later. For a
  reinstall, it also says to start the installer. It's on the `Node` and not
  the `Machine` because a node can't read another's `Node`, with no permissions
  to keep up.
- **The same order, through the agent's API.** Right after the annotation is
  written, the operator calls the agent's `Order` with it, at the node's
  `InternalIP`, and waits five seconds at most. It does that in the background
  and only logs a failure: the annotation is still there, so a node that
  wasn't reached follows the order within 30 seconds anyway. That's worth
  doing for two reasons. An order takes effect in about a second, not up to
  30. And a node that can't read its `Node`, because its kubelet's certificate
  is broken or its API server proxy is cut off from the API servers, can still
  be rebooted by repair through its agent, where otherwise its power would have
  to be cut through the BMC.
- **The installer** asks the site's server, which
  [signs its answer](node-attestation.md#announcing-a-machine). It knows the
  server's key from the machine config, which it fetches and checks against the
  site that its TPM remembers. Built. The server has the node reinstalled while
  the last repair in the `Machine`'s status is a reinstall, and once for each. The
  same goes for a wipe. For a reinstall, the installer leaves a note for the
  node, which resets `/var` at its next boot, before it reads anything on it.
  Whoever could forge that note could erase the disk.
- **A node that does none of that** needs its power cut. With a
  [BMC](resources.md#power), the operator does that over Redfish, and sets a
  one-time network boot for step 2. Built.

**Why the annotations stay.** They're the record the controllers decide from:
what was ordered, when it runs out, and the agent's answer, which goes back as
an annotation however the order came. A call can be lost and leaves nothing
behind; the annotation survives the operator's restart, and reaches a node
that was down or cut off when the order was given. And they need nothing
beyond kubelet's own certificate, where the API needs a certificate for the
operator and port 7445 open from it to every node.

**An order is followed once**, whichever way it comes first. The agent follows
both through the same code, and each kind remembers the last order it took:

- A **reboot** is for one boot ID, and refused for any other, so one that comes
  late, by either way, can't reboot the node again. A reboot under way takes
  no second.
- A **snapshot**, a **renewal of certificates**, an **upgrade** and **pulling
  images** have IDs. The agent takes each ID once while it runs, and its answer
  on the `Node` says it's done after that. An upgrade also keeps its state on
  `/var`, across the reboot into the new release.
- **Removing an etcd member** is done once at a time, and removes only a member
  that's there, so doing it again changes nothing.

**Deadlines.** An order from the `Node` runs out by the API server's clock, as
it always did, and the agent checks that. An order through the API isn't
checked against the node's clock, which may be wrong: the operator calls as it
writes the order, and only then, so the call is itself fresh. The boot ID is
what keeps a reboot from being followed twice.

**The operator's certificate** comes from the machine CA, in a third group,
`crucible:node-operators`, which may call `Order` and nothing else. The
operator makes a key in memory and asks for it with a
CertificateSigningRequest for the signer `crucible.hyperspike.io/agent`, the
one the workers' agents use, and a control-plane node's agent signs it. It
signs only a request from crucible-operator's service account,
`system:serviceaccount:crucible-system:crucible-controller-manager`, or from
an admin of the cluster (`kubeadm:cluster-admins` or `system:masters`, as an
operator run from outside the cluster is), for a client certificate named
exactly `CN=crucible-operator,O=crucible:node-operators`, for a week at most.
The operator renews it at half that. Whoever can run a pod as that service
account can reboot nodes with it, which is no more than they can do already by
annotating `Node`s. A cluster without self-managed nodes has no `Node` with
`crucible.hyperspike.io/machine` on it, so the operator asks for nothing and
calls nothing there. `--node-orders-api=false` turns it off.

### Replacing a control-plane node

A control-plane node that's lost for good leaves its etcd member behind, and its
`Node`. A replacement can't join while they're there: `kubeadm join` refuses a
name that a `Node` has, and etcd counts the old member for its majority. So a
person sets `retired` on the old `Machine` ([how](resources.md#retiring-a-machine)),
and the operator takes both out. Built.

Only control-plane nodes can reach etcd: they hold its CA, and nothing else
holds a certificate for it. The operator doesn't get one either. It orders a
control-plane node that's Ready to remove the member, on that node's `Node`, as it
orders reboots. The order names the member, runs out after 15 minutes, and is
taken off once it's done. The agent removes the member through etcd's HTTP
gateway, says so on its `Node`, and only then does the operator delete the old
`Node`.

- **Only a node that isn't Ready** is retired, so a slip can't take a working
  member out.
- **The agent removes only a member that doesn't answer.** It asks the member
  first, with the same certificate, because the operator can't tell a node
  that's off from one that only the API server can't reach.
- **Never its own member,** and one at a time. etcd itself refuses a removal
  that would leave the members that are up without a majority.
- **A retired machine gets nothing** from the boot server, so it can't join
  again.

The replacement is a new machine, accepted like any other. Its config may be
the old one's, signed for the new machine, so it gets the old one's name and
address. It gets the cluster's keys from a control-plane node as the others did.

**Without a BMC** the operator can't help a node that's off or out of reach. The
watchdog still resets one that hangs, and the operator sets aside one that stays
away. So a BMC is worth having, but isn't required.

The agent's gRPC API helps: a node whose kubelet is broken, but whose agent
answers, gets its order to reboot through it ([How a node gets its
orders](#how-a-node-gets-its-orders)). Repair doesn't depend on it, though: the
annotation and the BMC do what they did without it.

### What keeps repair from doing harm

- **One node at a time.** If two or more are broken at once, and they're more
  than a third of the cluster, the operator does nothing but alert: the cause is
  more likely the network or the power. A cluster of four or five nodes stops at
  two.
- **Patience.** It does nothing for the first 10 minutes after it starts or the
  API server comes back, so a power cut at the site isn't taken for broken
  nodes.
- **No guessing.** If two nodes say that they're on the same machine, neither is
  repaired. A node taken over could say that of another's machine.
- **A memory.** Attempts are kept on the `Machine` until the node has been Ready
  for a day. A flapping node moves up the steps and is set aside, not rebooted
  for ever.
- **People come first.** A `Machine` can be paused for maintenance.
- **A trial run.** `Observe` only reports what it would do, and is where a new
  site starts. `Automatic` is for when it has been right for a while.
- **Fencing.** Pods with volumes move to another node only once the BMC says the
  old one is off. Pods without don't wait. This matters from Rook on.

### What an attacker could do with it

| Who | Could | Couldn't |
| --- | --- | --- |
| Someone who can write `Machine`s and `Node`s | Reboot and reinstall every node at once. The limits are the operator's, and this goes around it. Have etcd members removed whose nodes are off or cut off | Wipe a machine whose signed config doesn't allow it, or change its OS or config. Remove an etcd member that answers |
| Someone on the node network | Keep nodes from being repaired | Give orders: answers are signed |
| Someone with a BMC's password | Turn that machine off, or boot something else on it | Open its `/var` from another OS, if the firmware only trusts the site's key |

BMC passwords are kept in the cluster that the machines belong to, and no other.
Few BMCs have a certificate that can be checked, so the operator remembers the
one it saw first, before it sends the password. It touches only a machine with
the right serial number, so a wrong address doesn't turn off another one.

### Why not gossip

Nodes could tell each other whom they can see, and so tell a dead node from one
that only the API server can't reach. But no step depends on the difference:

- Cutting the power of a node that the cluster can't reach costs only the pods
  on it, and the cluster has already started those elsewhere.
- Deleting data takes a node that asks.
- Moving a volume takes proof that the old node is off, and its neighbours can't
  give that.

It would save a needless reboot now and then, for another protocol and another
key on every node.

### Building it

Each is a pull request with a VM test:

1. **The watchdog, and the installer asking first.** A frozen node and one with a
   damaged root come back alone.
2. **Reboots, the limits, and `Observe`.** A node whose kubelet is broken is
   rebooted. With two broken, or the network cut, none is.
3. **Reinstalling by order.** A node with corrupted state comes back with its
   keep list, and so does one whose install was cut off.
4. **Power over Redfish,** with an emulated BMC. A node that's off comes back.
   IPMI follows only if a machine needs it.
5. **Wiping.** A worker that allows it is wiped. One that doesn't, and a
   control-plane node, are set aside.
6. **Retiring.** A control-plane node that's lost for good is retired, its etcd
   member and node are removed, and a blank machine takes its place.

### After a power cut

Every node starts with no network service to depend on: the firmware boots
the disk, the TPM opens `/var`, and the machine config is already there. Only a
node that's set to need [a key from the network](#a-key-from-the-network) waits
for that.
Control-plane nodes form quorum, and workers keep retrying until they do. The
boot server runs in the cluster, so nothing about a normal boot may need it.

## What changes in the milestones

Trusted boot, network install and repair come before Rook (see
[Milestones](self-managed.md#milestones)). All three run in VMs, with a
software TPM, an emulated BMC and QEMU's watchdog, and each is tested by
attacking it:

- **Trusted boot:** refuses a swapped `/var`, an unencrypted one, a config
  for another machine, an older config, an unsigned kexec and a revoked
  kernel. `/var` opens unattended after a reboot, a kexec and an upgrade.
- **Network install:** a fake boot server can't change an installed node or
  collect a secret.
- **Repair:** nodes recover after they're hung, corrupted and powered off in
  the middle of an install, and a network partition wipes nothing.

## Open questions

- **Where the operator finds the key servers.** Its own config for now. A
  site with several clusters, or key servers that come and go, may want one
  list outside every cluster that they all read, such as on the site servers.

- **Which nodes need [a key from the network](#a-key-from-the-network),** and
  whether control-plane nodes should.
- **Machines without a TPM.** The proposal is to refuse them. Accepting one
  means trusting its network port.
- **Who holds the keys.** The firmware keys sign revocations, and a leaked
  site key can configure any node at the site. Whether the operator holds the
  site key itself or asks an HSM or KMS to sign.
- **Firmware that measures oddly.** PCR 7 has to be the same after every
  boot. Only real hardware will show whether it is.
