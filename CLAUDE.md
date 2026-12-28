# CLAUDE.md

Guidance for coding agents working in this repository. `AGENTS.md` is a
symlink to this file; edit this one.

## What this is

crucible bootstraps Kubernetes clusters on AWS, GCP, Azure and DigitalOcean,
then hands each cluster its own cloud resources to reconcile. It is a
Kubebuilder (controller-runtime) operator plus a CLI, module
`hyperspike.io/crucible`, API group `crucible.hyperspike.io/v1alpha1`. It is
the provisioning half of [pivot](https://github.com/hyperspike/pivot)'s
roadmap (pivot#209); pivot itself stays a one-shot installer of Gitea and Argo
CD. Read `docs/architecture.md` before changing behaviour.

The rule the design rests on: **after bootstrap, every cluster reconciles its
own cloud resources, with its own identity.** A hub never holds credentials
that can change a workload cluster; it can only launch that account's seed.
Don't add a code path where one cluster's operator creates or changes
another cluster's cloud resources.

## Layout

- `api/v1alpha1/` — CRD types. `ProviderConfig` (cluster-scoped), the managed
  kinds `Network`, `Cluster`, `NodePool`, `Identity` (they share
  `ManagedSpec`/`ManagedStatus` in `common_types.go`, and implement
  `Managed` in `managed.go`), the hub-only `Seed`, and `Machine`, the bare
  metal inventory, which the boot server writes (`internal/attest/cluster.go`)
  and which has no controller.
- `pkg/provider/` — the `Provider` and `ExternalClient` interfaces every
  cloud implements, the registry, and `Ensure` (Observe, then Create or
  Update). `fake/` is an in-memory cloud for tests and dry runs. Real clouds
  go in `pkg/provider/<cloud>/`, register themselves in `init`, and are
  listed in `pkg/provider/all`, which every binary and `pkg/bootstrap`
  import.
- `internal/controller/` — `ManagedReconciler[T]` (`managed.go`) is the one
  reconciler for every managed kind; `kinds.go` wires each kind's client and
  dependencies, and `Setup`. `seed.go` is the hub's Seed controller.
  `repair.go` repairs broken bare metal nodes, within limits, and `bmc.go`
  checks their BMCs, with the client in `internal/redfish`.
  `providers.go` resolves a ProviderConfig and its credentials.
- `pkg/seed/` — `Run` (create a cluster's resources in order, then
  install), `Bundle`/`Plan` (parse and select a cluster's resources),
  `KubeInstaller` (server-side apply of the provider's add-ons,
  crucible-operator, argocd-agent and the cluster's own CRs), the agent's
  credentials (`AgentIssuer`, sealed to the seed's `SeedKey` with HPKE),
  and the `Launcher` interface the hub uses to start seeds.
  `LocalLauncher` runs seeds in-process for the Fake provider.
- `config/addons/<provider>/` — chart values for the add-ons the seed
  applies first (on EKS: Cilium, CoreDNS, the Pod Identity agent,
  Karpenter). `hack/seed-manifests.sh` (`make seed-manifests`) renders them
  from pinned upstream versions, with crucible-operator and argocd-agent,
  into what the seed image carries.
- `pkg/bootstrap/` — `Hub`, the one-call hub bootstrap shared by the CLI and
  pivot. It returns the kubeconfig and the hub's own resources rendered for
  git (`seed.Render`).
- `pkg/` is public API: pivot imports it, so keep it free of anything only
  the operator needs (that goes in `internal/`), and treat breaking changes
  as breaking. Providers are compiled in, not plugins; an out-of-process
  plugin interface is a later option, not a current one.
- `cmd/main.go` — crucible-operator. `cmd/crucible/` — the CLI: `bootstrap`
  (a hub, from outside) and `seed` (the entrypoint of a seed instance or
  function).
- `internal/netboot/` — the boot server for bare metal (`crucible netboot`):
  proxyDHCP, and the files the installer fetches. `InstallerPath` is part of
  the protocol with `node/crates/installer`.
- `internal/attest/` — gives nodes their join token once their TPM has proved
  what they booted; `docs/node-attestation.md` is the protocol.
- `internal/attest/` — the server's side of `docs/node-attestation.md`, for
  `crucible netboot` (machines from a cluster or a directory), `crucible
  keyserver` (`KeyStore`: boot keys, on a machine apart from the nodes) and
  `crucible backup serve` (`BackupStore`: snapshots of etcd, on the same
  machines).
- `internal/nodeapi/` — the Go side of the node agent's gRPC API, generated
  from `node/crates/agent/proto` by `make proto`; commit both. `crucible node`
  (`cmd/crucible/node.go`) is its client.
- `internal/nodeorders/` — crucible-operator's other client of it: hands the
  orders the controllers write on Nodes to the agents too (`Order`), with a
  certificate from a CertificateSigningRequest the control-plane agents sign.
  Best effort; the annotations stay the record.
- `node/` — the OS of self-managed nodes, in Rust (see
  `docs/self-managed.md`): `crates/init` is PID 1, `crates/agent` the node
  agent, `crates/init-api` the socket between them, `crates/var` what opens
  the encrypted `/var` with the TPM's key, `crates/trust` what checks a
  signed machine config (`pkg/machineconfig` signs it), `crates/attest` what
  gets a node its join token, `crates/recovery` what seals the disk's key to
  the site's offline key (`internal/recovery` opens it), `crates/boot-key` what
  makes the TPM need a key server as well, `crates/installer`
  what installs a blank machine. `Dockerfile` builds the
  kernel, udevd and the dm-verity root; `test/boot.py` boots them in a VM,
  `test/kexec.py` tries to kexec past Secure Boot (with `crates/kexec-test`),
  `test/var.py` attacks `/var`, `test/config.py` machine configs,
  `test/install.py` installs over the network, and `test/cluster.py` makes a
  cluster of three.
  Keep `crates/init` small, with only `libc` and `nix` as dependencies: if
  it exits, the kernel panics. Nothing in it may read from the network.
- `test/integration/` — a hub and a workload API server (envtest): the
  hub's Seed controller runs a whole seed into the workload. Part of
  `make test`; alone, `make test-integration`.
- `examples/` — `hub-<cloud>/`, `workload-<cloud>/` (the Seed side and the
  cluster's own resources, for AWS, GCP, Azure and DigitalOcean), `fake/`.
  Tests parse them, so keep them valid.
- `docs/` — user documentation, indexed from `docs/README.md`. Diagrams are
  draw.io, never Mermaid: change `hack/diagrams/generate.py` and run `make
  docs-diagrams`, which writes `docs/img/<name>.drawio` and the PNG the docs
  embed; commit both, and look at the PNG before you do.

## Commands

```sh
make build           # manifests, generate, fmt, vet, then bin/manager
make crucible        # bin/crucible, the CLI
make seed-manifests  # dist/seed: what the seed image carries (needs helm, network)
make helm-chart      # regenerate the Helm chart in dist/chart (needs kubebuilder)
make test            # both of the next two
make test-unit       # unit tests, the controllers' against envtest
make test-integration   # test/integration: a whole seed between two envtest API servers
make test-s3         # the backups' S3 client against SeaweedFS (needs Docker)
make lint            # golangci-lint, without gosec
make gosec           # gosec, the security linter, in golangci-lint
make node-lint       # node/: rustfmt, clippy and unit tests (needs Docker)
make node-test       # build the node image and boot it in a VM (needs Docker)
make node-test-install  # install a blank VM over the network (needs Docker)
make node-addons     # dist/node/addons: the add-ons of self-managed nodes, Rook's too (needs helm, network)
make node-test-cluster   # make a cluster of four node VMs and break it; CLUSTER_TESTS picks parts, CLUSTER_SITE servers or router (slow without KVM)
make manifests generate   # regenerate CRDs, RBAC and deepcopy
make proto           # regenerate internal/nodeapi from the agent's .proto (needs protoc)
make docs-diagrams   # regenerate docs/img (needs the draw.io desktop app)
```

CI runs `make node-test-cluster` only on `main`, not on pull requests. Before
merging a change to how nodes join, reboot or are repaired, run it on the
branch: `gh workflow run node.yml --ref <branch>`.

## Conventions

- After changing `api/v1alpha1` types or any `+kubebuilder` marker (RBAC
  markers included), run `make manifests generate` and commit the results,
  and `make helm-chart`: the chart in `dist/chart` carries the CRDs and RBAC
  too, and CI fails when it's stale. Edit only its `Chart.yaml` and
  `values.yaml` by hand; the templates are regenerated.
- A provider's `Observe` finds resources only by `status.externalID` or by
  crucible's tags (`TagManagedBy`, `TagCluster`, `TagResource`), never by
  name alone. Adoption depends on it: the seed creates resources, and the
  cluster's own operator must find them without being told their IDs.
- `Run` and every `ExternalClient` method must be idempotent; a seed can be
  launched twice.
- `DeletionPolicy` defaults to `Orphan`. A cluster reconciles its own
  Cluster object, so deleting that object must never delete the cluster
  unless someone asked for it explicitly.
- Controllers write status once, at the end of a reconcile, with `Ready` and
  `Synced` conditions and `observedGeneration`. Clouds have no watch, so
  managed kinds requeue on a poll interval; that's the one place polling is
  right.
- Comments explain why. Doc comments on CRD fields become the CRD schema
  description, so keep them accurate.
- A change in user-facing behaviour updates the doc that describes it, in
  the same PR.
- Commits and PR titles use Conventional Commits with a scope, e.g.
  `feat(seed): ...`, `fix(provider/aws): ...`, `docs(architecture): ...`.
- Work on a branch and open a PR against `main`; don't commit to `main`
  directly.
