# The node OS

What a self-managed crucible node runs, bare metal first. The design and its
milestones are in [docs/self-managed.md](../docs/self-managed.md). This is
milestone 2: nodes form a Kubernetes cluster with Cilium, and Multus gives
pods a second interface on a storage network.

```sh
make node-lint    # rustfmt, clippy, unit tests
make node-image   # dist/node: the signed kernel, root and hash tree
make node-test    # boot them in a UEFI VM with Secure Boot on
make node-addons  # dist/node/addons: Cilium, Multus, Whereabouts and CoreDNS
make node-test-cluster  # make a cluster of three VMs, and reboot it
```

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
- `crates/init-api` — the protocol of the socket between them.
- `image/` — the kernel config, the files on the root, and the scripts that
  sign a kernel and lay out a disk.
- `test/boot.py` — checks that a signed image boots and shuts down cleanly,
  that the firmware refuses an unsigned kernel, and that a root with one
  byte changed panics instead of running.
- `test/kexec.py`, `crates/kexec-test` — check that root can't kexec a kernel
  that's unsigned, altered or signed by someone else, and that a signed one
  ignores an initramfs handed over with it. The crate is PID 1 of a test
  kernel, and never in the image.
- `test/cluster.py` — checks that three VMs form a cluster, that pods on
  different nodes reach each other over Cilium and over a macvlan interface,
  that a pod in another namespace can't have that interface, and that all of
  it comes back after every node reboots at once.

## The machine config

The agent waits for `/var/lib/crucible/machine.json`, which the installer
will write; `crates/agent/src/config.rs` describes it. `test/cluster.py`
makes one for each role. It holds a private key and a token, so it's
readable only by root.

## The image

| File in `dist/node` | What it is |
| --- | --- |
| `kernel.efi`, `kernel.signed.efi` | The kernel, with its initramfs and command line built in |
| `root.erofs`, `root.verity` | The root and its dm-verity hash tree |
| `root.hash`, `cmdline` | The root hash, and the command line that carries it |

The root and hash partitions are found by their UUIDs, which are the two
halves of the root hash, so the kernel names no disk and no slot.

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
