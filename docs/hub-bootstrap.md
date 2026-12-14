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
crucible bootstrap -f hub/ --cluster hub --operator dist/install.yaml
```

This:

1. creates the Network, Cluster, Identities and NodePools, in that order,
   each Ready before the next (a managed control plane can take 10 to 20
   minutes);
2. writes `hub.kubeconfig` (or `--kubeconfig-out`), and the hub's own
   resources, ready for git, to `hub.crucible.yaml` (or `--manifests-out`);
3. installs crucible-operator from `--operator`, writes the hub's token from
   `--cluster-token-file` if its ProviderConfig reads one from a Secret, and
   applies the hub's own resources to it, so the operator adopts what was
   just created.

It's safe to run again if it's interrupted: every step finds what an earlier
run made by its tags.

`--skip-install` stops after the cloud resources. `--timeout` changes how long
each resource may take to become Ready, and `--poll-interval` how often it is
checked.

## 3. Install pivot

```sh
KUBECONFIG=hub.kubeconfig pivot run ...
```

pivot installs Gitea, Argo CD and the rest, and pushes the `infra` repo.

## 4. Hand the hub its own definition

Commit `hub.crucible.yaml` into the `infra` repo, so Argo CD owns
them from now on. A change to the hub's control plane version or system pool
is then a commit, and crucible-operator on the hub carries it out with the
hub's own Identity. Your credentials aren't needed after this.
