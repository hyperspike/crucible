# The node OS

What a self-managed crucible node runs, bare metal first. The design and its
milestones are in [docs/self-managed.md](../docs/self-managed.md). This is
milestone 2: nodes form a Kubernetes cluster with Cilium, and Multus gives
pods a second interface on a storage network.

```sh
make node-lint    # rustfmt, clippy, unit tests
make node-image   # dist/node: the signed kernel, root and hash tree
make node-test    # boot them in a UEFI VM with Secure Boot on
make node-addons  # dist/node/addons: Cilium, Multus, Whereabouts, CoreDNS and Rook
make node-test-install  # install a blank VM over the network
make node-test-cluster  # make a cluster of four VMs, reboot it and break it
make node-test-cluster CLUSTER_TESTS=repairs  # only a part: outages, repairs, powers, replacements,
                                              # renewals, restores, or ceph (not by default: 3 GB a VM)
make node-test-cluster CLUSTER_SITE=router     # with a RouterOS router's DHCP and DNS
```

The cluster test's site has crucible's own DHCP and DNS on a site server, or
with `CLUSTER_SITE=router`, MikroTik's Cloud Hosted Router's, configured by
`crucible site routeros` and then by the cluster's `NetworkDevice`. There the
boot server is on a subnet of its own, so machines install through the router
and without proxyDHCP.

They need only Docker, except that rendering the add-ons also needs Go and
Helm. The cluster test needs the internet, for its images, and about 6 GiB
of memory. Without `/dev/kvm` the VM is emulated, which is
slow but works, on an Apple Silicon Mac too. The first build compiles a
kernel; after that a change to the Rust code only relinks it.

## What's here

- `crates/init` — `crucible-init`, PID 1. Stage 1 runs from the initramfs
  and switches into the dm-verity root. Stage 2 mounts what a node needs and
  supervises the services in `service.rs`.
- `crates/agent` — `crucible-agent`. It reads the machine config, configures
  the network, builds `/etc`, runs kubeadm once, and reports when the node is
  up.
- `crates/var` — `crucible-var`, which makes and opens the encrypted `/var`.
  Stage 2 runs it before anything on `/var` is read.
- `crates/trust` — checks a machine config's signature, machine and serial
  number. `pkg/machineconfig` signs them, in Go.
- `crates/attest` — proves to the cluster which machine this is and what it
  booted, and gets its join token
  ([the protocol](../docs/node-attestation.md)).
- `crates/tpm` — the few TPM commands a node uses.
- `crates/dm` — creates device-mapper devices, for the root and `/var`.
- `crates/installer` — `crucible-installer`, which installs a node from the
  network (see [Installing](#installing)).
- `crates/efi` — the firmware's variables and boot entries.
- `crates/config`, `crates/net` — the machine config, and what applies its
  network part. The agent and the installer share them.
- `crates/init-api` — the protocol of the socket between them.
- `image/` — the kernel config, the files on the root, and the scripts that
  sign a kernel and lay out a disk.
- `test/boot.py` — checks that a signed image boots and shuts down cleanly,
  that the firmware refuses an unsigned kernel, and that a root with one
  byte changed panics instead of running.
- `test/var.py` — checks that the recovery key opens `/var` without the TPM,
  that nothing on `/var` can be read from the disk otherwise,
  that a node opens it again after a reboot, and that it refuses one that's
  unencrypted, swapped, empty, in another machine, or opened under other
  Secure Boot keys.
- `test/watchdog.py` — checks that a node whose disk stops answering is reset,
  and that one with nothing wrong isn't.
- `test/config.py` — checks that a node refuses a machine config that's
  unsigned, changed, older, for another machine or from another site.
- `test/bootkey.py` — checks that a node set to need a key server opens `/var`
  only with one, and that this can be turned off again.
- `test/transfer.py` — checks that a node keeps its `/var` when it gets
  another TPM.
- `test/attest.py` — checks that a node gets its join token from a server it
  can trust, and that a machine taken over with another site's config can't.
  `make node-test` runs it against a stand-in for the server, and `make
  node-test-install` against `crucible netboot`.
- `test/kexec.py`, `crates/kexec-test` — check that root can't kexec a kernel
  that's unsigned, altered or signed by someone else, and that a signed one
  ignores an initramfs handed over with it. The crate is PID 1 of a test
  kernel, and never in the image.
- `test/install.py` — checks that a machine nobody knows announces itself, that
  a blank machine becomes a node over the network, that a reinstall by order
  keeps `/var` and takes a newer config, that one to reset `/var` does so once,
  and also when the install was cut off, that a machine is wiped only if its
  config allows it, once, and also when that was cut off, that a node with a
  damaged root is repaired after three failed boots, and that without an order,
  or with an altered root, another site's config or a planted one, nothing
  changes.
- `test/cluster.py` — checks that four blank VMs become a cluster, the last three
  through its own `Machine`s, that pods on
  different nodes reach each other over Cilium and over a macvlan interface,
  that a BGP router learns the API server's address,
  that a pod in another namespace can't have that interface, and that all of
  it comes back after every node reboots at once. Then it powers off each of the
  three control-plane nodes in turn, and breaks kubelet on two nodes and then
  one, which is the only case that gets a node rebooted. A worker with spoiled
  state is reinstalled and joins again with its volume. When it breaks again it's
  wiped, and joins without the volume. A control-plane node is reinstalled
  without leaving etcd. An emulated BMC (`test/bmc.py`) turns on a worker
  that's off, and restarts one that hangs into the installer. Last, a
  control-plane node is lost for good: retiring its `Machine` takes its etcd
  member and its node out, and a blank machine joins in its place.

## The machine config

The agent waits for `/var/lib/crucible/machine.json`;
`crates/config` describes it. `test/cluster.py` makes one for
each role. It holds no secrets: the node
[attests](../docs/node-attestation.md) for its join token.

An installer leaves it at `crucible/machine.json` on the EFI system
partition. The node moves it to `/var` the next time it boots, beside the one
it has if this was a reinstall. Until then it isn't encrypted.

The config is signed, and the agent checks it at every boot:

- It's a [DSSE](https://github.com/secure-systems-lab/dsse) envelope, signed
  with the site's ECDSA P-256 key.
- It names the one machine it's for, by the SHA-256 of its TPM's endorsement
  key (the P-256 one, from the TCG's template L-2). The agent writes that to
  the console at every boot.
- Its serial number only goes up. The TPM remembers the last one.
- A machine belongs to the first site whose config it takes. The TPM
  remembers the site's key, and nothing signed by another is taken again
  until the TPM is cleared.

### Making a cluster

The first node's config has `"action": "Init"` and the public half of the
admin's key, which you make and keep:

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out admin.key
openssl pkey -in admin.key -pubout -outform DER | base64    # kubeadm.admin
```

The node makes the [cluster's CA](../docs/self-managed.md#the-clusters-ca). When
it attests, `crucible netboot` writes `<machine ID>.ca.crt` and
`<machine ID>.admin.crt` to the `--secrets` directory, and logs the CA's hash
for the other nodes' `caCertHashes`. With those and your key:

```sh
export KUBECONFIG=admin.conf
kubectl config set-cluster site --server https://<first node>:6443 --certificate-authority <machine ID>.ca.crt
kubectl config set-credentials admin --client-key admin.key --client-certificate <machine ID>.admin.crt
kubectl config set-context site --cluster site --user admin
kubectl config use-context site
```

The certificate is good for a day, so set up another way in before then. The
node's clock has to be right, or the server refuses it.

### More control-plane nodes

Their configs have `"action": "Join"` and `"controlPlane": true`, and their
kubeadm configuration has `controlPlane` and `caCertHashes`. Install them one at
a time. Every node's config lists some of the control-plane nodes' API servers,
and the node learns of the others from the cluster:

```json
"apiServers": ["10.0.0.11:6443", "10.0.0.12:6443", "10.0.0.13:6443"]
```

The agent listens on `127.0.0.1:7443` and passes connections on to one that
answers. kubeadm's `controlPlaneEndpoint` (on the first node) and
`apiServerEndpoint` (on the others) are that address.

A control-plane node gives a new one the cluster's keys over port 7444; see
[how it decides](../docs/self-managed.md#more-control-plane-nodes). The nodes'
network has to let them reach that port, 6443, and etcd's 2379 and 2380.

### An address for people

With a router that speaks BGP, the API server gets one address that leads to
whichever control-plane nodes work. Choose an address outside the nodes' network
and a DNS name for it, and put both in the `ClusterConfiguration` in the first
node's machine config. The other control-plane nodes get them from the cluster:

```yaml
apiServer:
  certSANs: ["10.20.0.1", "k8s.example.com"]
```

Adding them later means making each API server's certificate anew.

Then fill in
[`api-address.yaml`](../config/addons/baremetal/api-address.yaml) and apply it
after Cilium:

| Placeholder | What it is |
| --- | --- |
| `CRUCIBLE_API_ADDRESS` | The address, IPv4 |
| `CRUCIBLE_BGP_ASN` | The cluster's AS number, such as 64512. Private ones are 64512 to 65534 |
| `CRUCIBLE_BGP_ROUTER` | The router's address on the nodes' network |
| `CRUCIBLE_BGP_ROUTER_ASN` | The router's AS number, another one |

Give the router the control-plane nodes as peers, and let it take nothing but
that address from them. A node's word is all BGP has, and a node that announced
another address would otherwise get its traffic.

On a MikroTik router, for nodes 10.0.0.11 to 13 and the router at 10.0.0.1. This
follows the manual for RouterOS 7.26 and **hasn't been tried on a device**. The
test uses BIRD:

```
/routing/filter/rule/add chain=k8s-in rule="if (dst in 10.20.0.1/32) { accept }"
/routing/bgp/instance/add name=k8s as=64513 router-id=10.0.0.1 multipath=3
/routing/bgp/connection/add name=cp1 instance=k8s remote.address=10.0.0.11 remote.as=64512 local.role=ebgp input.filter=k8s-in
/routing/bgp/connection/add name=cp2 instance=k8s remote.address=10.0.0.12 remote.as=64512 local.role=ebgp input.filter=k8s-in
/routing/bgp/connection/add name=cp3 instance=k8s remote.address=10.0.0.13 remote.as=64512 local.role=ebgp input.filter=k8s-in
```

A route that reaches the end of a filter chain is rejected. The router's
firewall has to let the nodes reach TCP port 179, and people port 6443 of the
address. RouterOS 6 sets BGP up differently.

### Addresses for Services

The same peering announces the addresses of `LoadBalancer` Services, such as
the Gateway of Cilium's class that pivot serves the forge and Argo CD through,
once the Cluster has a range for them:

```yaml
spec:
  selfManaged:
    loadBalancer:
      addresses: ["10.20.1.0/24"]
```

Let the router take that range from the control-plane nodes as well, one
address at a time:

```
/routing/filter/rule/add chain=k8s-in rule="if (dst in 10.20.1.0/24 && dst-len == 32) { accept }"
```

See [Resources](../docs/resources.md#load-balancer-addresses) for what the
operator makes of it.

## /var

`/var` is encrypted with a key that only this machine's TPM has, so a node
needs a TPM 2.0 and Secure Boot. An installer leaves the partition empty, and
the node formats it the first time it boots.

The TPM gives out the key only while PCR 7, its record of the firmware's
Secure Boot settings and keys, is what it was then. Nothing on the disk says
how it's encrypted, so there's nothing to tamper with: a `/var` this node
didn't make decrypts to noise, and the node panics instead of starting.

- **A disk is never formatted twice.** A machine whose TPM has a key refuses
  an empty disk, and one without a key refuses a disk that's in use. To start
  over on purpose, clear the TPM in the firmware's setup and empty the
  partition. A worker can be [wiped](#wiping) by order instead.
- **A lost TPM key loses `/var`,** unless the node has a [recovery
  key](#the-recovery-key). Clearing the TPM, replacing the mainboard and
  changing the firmware's Secure Boot keys all do that.
- **It isn't authenticated.** Someone with the disk can't read it or choose
  what it says, but can damage it or put back older blocks.

### The recovery key

A site can keep one key offline that opens the `/var` of all its nodes:

```sh
crucible recovery keygen --private-key-out recovery.key
```

It prints the public key. Put that in each machine config as `recoveryKey`,
and take the private key offline. Each node then seals its disk's key to it at
the next boot and says `the site's recovery key can open /var` on the console.
A node that already has a `/var` gets one the same way, from a newer config.

When a TPM or a mainboard is gone, attach the disk to another Linux machine:

```sh
sudo crucible recovery open --partition /dev/sdb4 --private-key recovery.key \
  --disk-key-out /dev/shm/disk.key
```

It says which machine the disk is from, and prints the `cryptsetup` and
`mount` commands that read it.

- **The private key opens every one of those disks.** Use it on a machine you
  trust, and not on the nodes' network.
- **Changing `recoveryKey` doesn't change the disk's key.** Someone with the
  old private key and an old copy of the record can still open the disk. If
  the private key leaks, reinstall the nodes with an empty `/var`.
- **A node still unlocks itself at boot.** Requiring an offline key for that
  isn't built yet.

### Needing a key server

A node opens `/var` by itself, and so does a stolen one. A site can have its
nodes need a key from its network too ([the
design](../docs/node-trust.md#a-key-from-the-network)). It takes a [recovery
key](#the-recovery-key) and at least one
[`crucible keyserver`](../docs/node-attestation.md#boot-keys), on a machine
that isn't one of those nodes. In the machine config:

```json
"bootKey": {
  "servers": [
    {"url": "http://10.0.0.6:8081", "key": "<that server's public key>"},
    {"url": "http://10.0.0.7:8081", "key": "<the other one's>"}
  ]
}
```

- **Turning it on.** At the next boot the node gives its key to each server.
  Once one has it, the node says `from now on it takes a key server to open
  /var`. It tries the others again at each boot until they have it too.
- **Any one server is enough.** If none answers, the node waits and goes on
  asking. The URLs need IP addresses, because the node has no DNS that early.
- **Turning it off.** Set `"required": false` and keep the servers. Once the
  node has started with that, `bootKey` can go. A node that still needs a
  server refuses a config that names none.
- **Withdrawing a node.** Retiring its `Machine` has every key server refuse it,
  so a stolen one stays shut. See [Withdrawing from the key
  servers](../docs/resources.md#withdrawing-from-the-key-servers).
- **Replacing a server.** Add the new one beside the old one, wait until every
  node says that it `has this node's boot key`, then remove the old one. A node
  refuses a config if none of its servers has the key. One that lost its keys
  needs a new server key too, so that the nodes see it as new.
- **A reinstall** has to name a server that has the node's key. The installer
  can't check that. If it names none, the node waits; [order](#reinstalling)
  another reinstall, with a higher serial and a server that does.

### A new TPM for the same node

After a mainboard is replaced or a TPM cleared, the machine has another ID,
and its TPM has no key for the disk. To keep the node and its data:

1. Boot it from the network. It announces itself with the disk's recovery
   record, and then stops, as any machine without a config does.
2. Accept the new `Machine`, and sign a config for its ID. The config needs a
   `secrets` server, with an IP address in its URL.
3. Save the `Machine`, and take it to where the recovery key is:

   ```sh
   kubectl get machine <ID> -o json > machine.json
   crucible recovery transfer --machine machine.json --to <ID> \
     --private-key recovery.key > patch.json
   ```

   Read the ID for `--to` off the machine's own console. Whoever has the
   machine you name there can read the disk.
4. Apply it with `kubectl patch machine <ID> --type merge --patch-file
   patch.json`, and boot the machine from the network again. It's installed,
   keeps `/var`, and gets the disk's key once it has attested. If it starts
   before step 3 is done, it waits.
5. Remove `spec.varKey` once the node has started, and delete the old
   `Machine`. Someone who can read that field and has the machine can read the
   disk.

Without a cluster, the server writes the `Machine` to its `--secrets`
directory as `<ID>.announced.json`, and `varKey` goes in `<ID>.json` there.

## Installing

A blank machine boots the **installer** from the network: the node's kernel
with another initramfs. It needs UEFI HTTP Boot, a TPM 2.0 and Secure Boot
with crucible's key enrolled. `crucible netboot` serves it, on a machine on
the same network. The site's own DHCP server keeps giving out the addresses.

```sh
sudo crucible netboot --interface eth0 --images dist/node --machines machines/
```

`machines/` has each machine's signed [config](#the-machine-config), named
`<machine ID>.json`. `installDisk` in the config says which disk
to use. Every field is optional:

```json
{"installDisk": {"minSize": 400000000000, "model": "SAMSUNG*", "serial": "S4EVNX0"}}
```

A machine you don't know yet announces itself with its ID, serial number and
MAC addresses, if the server gives nodes their secrets. That takes a few more
flags:

| Flag | What it is |
| --- | --- |
| `--secrets-key`, `--site-key`, `--kernel-certificate` | What the server signs with, and what it expects of a node |
| `--namespace` | The namespace of the cluster's [`Machine`s](../docs/resources.md#machine). The machine appears there, and once you accept it, it gets a join token |
| `--secrets` | For a first cluster, instead of `--namespace`: a directory with `<machine ID>.json`, `{"joinToken": "..."}`, for each accepted machine. One that announces itself is logged, and written to `<machine ID>.announced.json` |
| `--tpm-makers` | The TPM makers' certificates, to tell a TPM from a program that pretends to be one |

### Without the site's DHCP server

`--dhcp` says which DHCP the server does. `proxy`, the default, answers only
the boot part, beside the site's DHCP server. `off` answers none, for a site
whose router sends the boot options itself. `serve` is a whole DHCP server, for
a [site server](../docs/self-managed.md#site-servers) on a network with no other:

```sh
sudo crucible netboot --interface eth0 --images dist/node --machines machines/ \
  --dhcp=serve --site-key site.pub --dhcp-range 10.0.0.100-10.0.0.149 \
  --dhcp-router 10.0.0.1 --dhcp-dns 10.0.0.5,10.0.0.6 --dhcp-domain site.example.com
```

Each node gets the address, gateway and hostname in its machine config, on the
NIC whose MAC the config gives. Only configs that `--site-key` signed count,
and a change counts at once. Two configs that claim one MAC, address or
hostname both get nothing, and the server logs why. Other machines get
addresses from `--dhcp-range`, which a second site server gives a range of its
own. They're kept in `--dhcp-leases`, `/var/lib/crucible/dhcp-leases.json` by
default, so a restart doesn't give one twice. It serves one subnet, the
interface's unless `--dhcp-subnet` says otherwise, and IPv4 only.

### DNS on a site server

`crucible dns` answers for the site's domain from the same machine configs:
each node is `<hostname>.<domain>`, at the address of the first interface in
its config, and `--api-name` is the API server's address. Every other name
goes to `--forward`, but only for clients in `--clients`, private networks by
default, so it's no open resolver. Names under the domain are never
forwarded.

```sh
crucible dns --machines machines/ --site-key site.pub --domain site.example.com \
  --api-name prod --api-address 10.0.0.100 --forward 10.0.0.1
```

It parses packets from anyone, so run it as a user of its own, apart from
the key server, with only the right to bind port 53: in systemd,
`AmbientCapabilities=CAP_NET_BIND_SERVICE`. It does A records, over UDP and
TCP, and nothing else.

### Through the router

A site whose MikroTik router does DHCP and DNS can have it send the boot
options and give the nodes their leases and names, with RouterOS v7. Before a
cluster runs, `crucible site routeros` writes a script for it from the machine
configs:

```sh
crucible site routeros --machines machines/ --site-key site.pub --cluster prod \
  --server site --boot-server http://10.0.0.5 \
  --domain site.example.com --api-name prod --api-address 10.0.0.100 > prod.rsc
```

Copy it to the router and run `/import prod.rsc`, or paste it into the
terminal.
`--server` is the name of the router's DHCP server on the nodes' network. Each
node gets a static lease on the NIC with its first address, and an A record;
machines that ask for UEFI HTTP Boot are sent to the installer on
`--boot-server`, and get addresses from the server's own pool. Run
`crucible netboot --dhcp=off` there, or two answers would race.

Every entry has the cluster's tags in its comment, and the script changes and
removes only entries with them: run it again after a change, and it adds what's
new and removes what's gone. Once the cluster is up, its
[`NetworkDevice`](../docs/resources.md#networkdevice) takes the entries over by
the same tags.

The installer fetches the root and the kernel into memory, and checks both
against hashes in its own signed command line, so it installs its own release
or nothing. It refuses a machine config the node would refuse. Only then does it write to the disk:

- **An empty disk** gets the node, if it's the only one that matches. If two
  do, the installer refuses.
- **A disk with this machine's node on it** is only written to if the site
  [orders it](#reinstalling).
- **A disk with another machine's node,** or one that never started, is
  installed over, and `/var` is kept if there is one. This machine's TPM
  couldn't have opened it.
- **Any other disk** is never written to, whatever `installDisk` says. Wipe it
  first to use it.

If it fails, it says why on the console, reboots and tries again.

A machine whose TPM has the key of a `/var` that isn't there is refused, unless
it's ordered to be [wiped](#wiping).

### Reinstalling

A machine that has a node on it can boot the installer without harm. The
installer asks the boot server what to do, and unless there's an order, it
changes nothing and boots the node again. To reinstall a machine:

```sh
kubectl patch machine <ID> --type merge -p '{"spec":{"reinstall":"2026-12-17"}}'
```

Then boot it from the network. With `--secrets`, put `"reinstall"` in
`<machine ID>.json` instead. Each value is good for one reinstall, so use a new
one the next time. `/var` is kept, and the node takes the machine config that
the server has now, after checking it again.

The installer also reads the whole kernel and root on the disk. If they're
damaged, the server has an accepted machine's OS written again without anyone
ordering it. That loses nothing: the node couldn't start, and `/var` is kept.

crucible-operator can have a broken node [reinstalled](../docs/resources.md#repair)
too. That also resets `/var` to its [keep
list](../docs/node-trust.md#whats-on-var), and a worker joins again. With
`--secrets`, `"reset"` in `<machine ID>.json` does the same, once for each value.

- **Only the `secrets` server in the machine config can order it.** It signs its
  answer, and the installer takes its key from the signed config. A config
  without a `secrets` server leaves the node as it is, whatever happens to it.
- **No answer means no change.** The node starts again from its disk.

### Wiping

A worker that keeps nothing of its own can be allowed to start over with an empty
`/var`. In its signed machine config:

```json
"wipe": true
```

crucible-operator then [wipes it](../docs/resources.md#repair) when reinstalling
didn't help. With `--secrets`, `"wipe"` in `<machine ID>.json` orders it, once for
each value.

- **Everything on `/var` is lost,** `/var/local` and `/var/lib/rook` included. The
  installer deletes its key from the TPM.
- **Without `"wipe": true` nothing is wiped,** whoever orders it. A control-plane
  node's config that has it is refused.
- **The installer goes by the config that the server has now,** and the operator by
  the one the node runs with. So a node that got `"wipe": true` while it was
  broken is wiped only after it has started with it once.
- **A disk that was replaced** by an empty one is taken too, by the same order.
- **A wipe makes a new [boot key](#needing-a-key-server).** A key server keeps four
  for each machine and refuses more, so after three wipes remove the old ones
  from its keys. Until then the node opens `/var` without a server.

### After failed boots

A node whose root is damaged panics before it can tell anyone. So
`crucible-init` counts each boot in a firmware variable, and clears the count
once the node has run for five minutes or is shut down in order. After three
failed boots in a row it starts the installer, once, which then asks as above.
If the server can't be reached, the firmware boots the disk again.

For this the installer keeps the way it was started as a boot entry of its own,
`crucible installer`. If it wasn't started from the network, there's no such
entry, and the node just keeps trying its disk.

**Keep secrets out of the configs.** They are signed but not encrypted, and
anyone who knows a machine's ID can fetch its config. Let nodes
[attest](../docs/node-attestation.md) for their join token instead. There is no
fallback yet for firmware without HTTP Boot.

## The image

| File in `dist/node` | What it is |
| --- | --- |
| `kernel.efi`, `kernel.signed.efi` | The kernel, with its initramfs and command line built in |
| `root.erofs`, `root.verity` | The root and its dm-verity hash tree |
| `installer.efi`, `installer.signed.efi` | The installer |
| `root.hash`, `cmdline` | The root hash, and the command line that carries it |

The root and hash partitions are found by their UUIDs, which are the two
halves of the root hash, so the kernel names no disk and no slot.

## The watchdog

The chipset's watchdog resets a node that hangs. `crucible-init` feeds it, and
stops if:

- its own loop doesn't run for a minute;
- the disk with `/var` doesn't answer one small read for two minutes;
- a service that was killed hasn't ended after two minutes;
- shutting down takes more than five minutes.

The reset follows within another minute. It says why on the console first, if it
still can. A node that isn't Ready, has no network or waits for a key server is
left alone: if those counted, an outage would reboot the whole site.

- **The drivers** are for Intel's chipsets (`iTCO_wdt`) and AMD's
  (`sp5100_tco`). A BMC's isn't supported yet. On a machine with neither, the
  node says `no watchdog` at boot and runs without one.
- **It starts with the kernel's drivers,** so a hang before that isn't covered.
- **A disk that answers with errors** isn't a hang. A reset rarely mends it, so
  it's only logged.

## Kexec and lockdown

Secure Boot checks only the kernel the firmware starts. So that root can't
replace it afterwards, the kernel starts others only through
`kexec_file_load`, and only if they're signed with a key in the firmware's
`db`. It's locked down in integrity mode, so it can't be patched while it
runs, and it uses no initramfs but the one built into it.

That last option isn't offered on x86, so the `Dockerfile` changes one line
of the kernel's Kconfig. Without it, root could start our signed kernel with
an `/init` of their own.

Nothing on a node uses kexec yet.

## Signing

`make node-image` signs with `db.key` and `db.crt` in `dist/node-keys`, and
makes a development key there the first time. Set `NODE_KEYS` to use another
directory. Never commit a key.
