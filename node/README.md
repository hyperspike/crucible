# The node OS

What a self-managed crucible node runs, bare metal first. The design and its
milestones are in [docs/self-managed.md](../docs/self-managed.md). This is
milestone 1: it boots and supervises services, and doesn't run Kubernetes
yet.

```sh
make node-lint    # rustfmt, clippy, unit tests
make node-image   # dist/node: the signed kernel, root and hash tree
make node-test    # boot them in a UEFI VM with Secure Boot on
```

All three need only Docker. Without `/dev/kvm` the VM is emulated, which is
slow but works, on an Apple Silicon Mac too. The first build compiles a
kernel; after that a change to the Rust code only relinks it.

## What's here

- `crates/init` — `crucible-init`, PID 1. Stage 1 runs from the initramfs
  and switches into the dm-verity root. Stage 2 mounts what a node needs and
  supervises the services in `service.rs`.
- `crates/agent` — `crucible-agent`, a stub that reports when the node is up.
- `crates/init-api` — the protocol of the socket between them.
- `image/` — the kernel config, the files on the root, and the scripts that
  sign a kernel and lay out a disk.
- `test/boot.py` — checks that a signed image boots and shuts down cleanly,
  that the firmware refuses an unsigned kernel, and that a root with one
  byte changed panics instead of running.

## The image

| File in `dist/node` | What it is |
| --- | --- |
| `kernel.efi`, `kernel.signed.efi` | The kernel, with its initramfs and command line built in |
| `root.erofs`, `root.verity` | The root and its dm-verity hash tree |
| `root.hash`, `cmdline` | The root hash, and the command line that carries it |

The root and hash partitions are found by their UUIDs, which are the two
halves of the root hash, so the kernel names no disk and no slot.

## Signing

`make node-image` signs with `db.key` and `db.crt` in `dist/node-keys`, and
makes a development key there the first time. Set `NODE_KEYS` to use another
directory. Never commit a key.
