# Bootstrapping a hub

A hub is the first cluster: it runs pivot (Gitea and Argo CD) and the
argocd-agent principal that workload clusters connect to. It is the only
cluster you create by hand.

![Bootstrapping a hub](img/hub-bootstrap.png)

## 1. Describe the hub

Write the hub's resources: a ProviderConfig, a Network, a Cluster with
`role: Hub`, at least one NodePool, and the Identity crucible-operator runs
as (none on DigitalOcean). [`examples/hub-aws/hub.yaml`](../examples/hub-aws/hub.yaml),
[`examples/hub-gcp/hub.yaml`](../examples/hub-gcp/hub.yaml),
[`examples/hub-azure/hub.yaml`](../examples/hub-azure/hub.yaml) and
[`examples/hub-digitalocean/hub.yaml`](../examples/hub-digitalocean/hub.yaml)
are complete examples on AWS, Google Cloud, Azure and DigitalOcean.

The ProviderConfig's `credentials.source` is what crucible-operator uses
**after** the handoff, usually `WorkloadIdentity`. The bootstrap ignores it
and uses your own credentials (your AWS profile, `gcloud` or `az` login,
`DIGITALOCEAN_ACCESS_TOKEN` and so on).

On DigitalOcean there is no workload identity: `credentials.source` is
`Secret`, and the hub needs an API token of its own, separate from the one
you bootstrap with. Pass it with `--cluster-token-file`; the bootstrap writes
it to the hub as the Secret `credentials.secretRef` names, and it never goes
in git. See [DigitalOcean](digitalocean.md#credentials).

## 2. Bootstrap

```sh
make seed-manifests     # dist/seed: crucible-operator's manifests and the add-ons
crucible bootstrap -f hub/ --cluster hub \
  --operator dist/seed/install.yaml --addons dist/seed/addons
```

`make seed-manifests` renders what crucible installs from pinned upstream
charts, so it needs `helm` and network access. A release ships the same
files, as `install.yaml` and `seed-manifests.tar.gz`.

This:

1. creates the Network, Cluster, Identities and NodePools, in that order,
   each Ready before the next (a managed control plane can take 10 to 20
   minutes);
2. writes `hub.kubeconfig` (or `--kubeconfig-out`), and the hub's own
   resources, ready for git, to `hub.crucible.yaml` (or `--manifests-out`);
3. applies the provider's add-ons from `--addons`: on EKS, which crucible
   creates without add-ons, the CNI (Cilium), CoreDNS and the EKS Pod
   Identity agent, and Karpenter if the Cluster has `aws.karpenter` (see
   [AWS](aws.md#installing-what-eks-would-have));
4. installs crucible-operator from `--operator`, writes the hub's token from
   `--cluster-token-file` if its ProviderConfig reads one from a Secret, and
   applies the hub's own resources to it, so the operator adopts what was
   just created;
5. waits, for up to `--wait` (15 minutes), for every Deployment it applied to
   be Available. `--wait 0` skips this.

It's safe to run again if it's interrupted: every step finds what an earlier
run made by its tags.

`--skip-install` stops after the cloud resources. `--timeout` changes how long
each resource may take to become Ready, and `--poll-interval` how often it is
checked.

## 3. Install pivot

```sh
KUBECONFIG=hub.kubeconfig pivot run --crucible ...
```

pivot installs Gitea, Argo CD and the rest, and pushes the `infra` repo.
`--crucible` makes it a hub: pivot takes over crucible-operator, installing
it from its signed chart so Argo CD delivers it from now on, and issues
`argocd/argocd-agent-ca`, the CA crucible-operator gives each workload
cluster's argocd-agent a certificate from. It's an intermediate of pivot's
own CA, so crucible-operator never holds that CA's key.

## 4. Hand the hub its own definition

Commit `hub.crucible.yaml` into the `infra` repo, so Argo CD owns
them from now on. A change to the hub's control plane version or system pool
is then a commit, and crucible-operator on the hub carries it out with the
hub's own Identity. Your credentials aren't needed after this.

## On bare metal

There's no cloud to ask for a control plane, so the seed runs on a host at the
site, a laptop or a small server on the machines' network, as `crucible seed
site`. It's the site's boot server too, and the first machine makes the
cluster. [`examples/site-baremetal/hub.yaml`](../examples/site-baremetal/hub.yaml)
is a complete example: a `BareMetal` ProviderConfig, a self-managed Cluster
without a Network, and a NodePool. See [Resources](resources.md#bare-metal).

You need, as for [`crucible netboot`](self-managed.md#bare-metal-provisioning):
the node image in `--images`, each machine's signed config in `--machines`,
the boot server's key (`--secrets-key`), the site's public key (`--site-key`)
and the kernel's certificate (`--kernel-certificate`). `--secrets` holds the
first machine's file, the one whose config says `kubeadm init`, which accepts
it. Its config's `kubeadm.admin` is the public half of `--admin-key`.

```sh
make seed-manifests
crucible seed site -f site/ --cluster hub \
  --api-server https://10.10.0.11:6443 --admin-key admin.key \
  --interface eth0 --images dist/node --machines machines --secrets secrets \
  --secrets-key boot.key --site-key site.pub --kernel-certificate kernel.crt \
  --operator dist/seed/install.yaml --addons dist/seed/addons
```

This:

1. serves the boot from `--secrets`, and waits, for up to
   `--first-machine-wait` (two hours), for the first machine to be installed
   and make the cluster. It sends back the cluster's CA and a certificate for
   the admin's key, which the seed reaches the cluster with, at
   `--api-server`;
2. applies the bare metal add-ons (Cilium, which reaches the API server
   through each node's own proxy, Multus, Whereabouts and CoreDNS), installs
   crucible-operator, and applies the hub's own resources, as on a cloud. The
   seed counts the Cluster as up once its API server answers, and doesn't
   wait for the NodePools: their machines join after this;
3. records the first machine as a `Machine` in `--namespace`
   (`crucible-system`), accepted;
4. writes `hub.kubeconfig` and `hub.crucible.yaml`, and `hub.node-ca.crt`
   and `hub.node-admin.crt`: the machine CA and a certificate for the
   admin's key from it, for [`crucible node`](self-managed.md#the-node-agents-api).
   Keep those offline with the admin's key;
5. hands the boot server over to the cluster. Every machine that boots is
   recorded as a `Machine` from then on, and each one you
   [accept](resources.md#machine) gets a join token of its own from the
   cluster, good for an hour.

It then keeps serving the boot until it's stopped, because the cluster has no
boot server of its own yet. `--exit` stops instead; run `crucible netboot
--namespace` somewhere then, or no new machine can join. Run it again after
an interruption and it finds the cluster made, and adopts the rest.

The admin's certificate is good for a day, and so is `hub.kubeconfig`: set up
another way in, such as pivot's, before it runs out.

## crucible-operator's Helm chart

`crucible bootstrap` installs crucible-operator from `install.yaml` once.
From then on it's delivered by Argo CD like any other component, from the
Helm chart each release publishes to `oci://ghcr.io/hyperspike/charts/crucible`
(chart version `0.1.1` is release `v0.1.1`). `pivot run --crucible`
installs it from there.

The chart is signed with the hyperspike chart key, the same key as
forge-operator's and valkey-operator's charts; its public half is in
[`KEYS`](../KEYS), fingerprint `55BF F4B5 AB35 D4F3 6BE2 AB6A 5B95 0B7F 0061 721A`.
To check a chart yourself:

```sh
gpg --dearmor <KEYS >crucible.gpg
helm pull oci://ghcr.io/hyperspike/charts/crucible --version 0.1.1 --verify --keyring crucible.gpg
```

Keep the release name `crucible` and the namespace `crucible-system`: the
hub's Identity for crucible-operator binds the ServiceAccount
`crucible-system/crucible-controller-manager`. Pass crucible-operator's
flags, such as `--agent-ca-secret`, in `manager.args`, keeping
`--leader-elect`.
