# AWS

The AWS provider (`pkg/provider/aws`) builds a cluster from a VPC, an EKS
control plane, EKS managed node groups for system nodes, and IAM roles bound
to ServiceAccounts with EKS Pod Identity. Two choices shape it:

- **No EKS add-ons.** Clusters are created with
  `bootstrapSelfManagedAddons: false`, and crucible never creates an add-on.
  The seed installs Cilium (which replaces kube-proxy), CoreDNS and the EKS
  Pod Identity agent as ordinary manifests, so git can own them like
  everything else. See [Installing what EKS would have](#installing-what-eks-would-have).
- **Karpenter owns workload nodes.** A `NodePool` is a small managed node
  group for system pods. Everything else is Karpenter's, and crucible creates
  the AWS resources Karpenter needs.

## What crucible creates

| Kind | AWS resources |
| --- | --- |
| `Network` | A VPC with DNS hostnames on. In each zone, a private and a public subnet, a NAT gateway with its Elastic IP in the public subnet, and a route table for the private subnet. An internet gateway, and one route table for the public subnets. |
| `Cluster` | An EKS cluster in the Network's private subnets, using access entries only (no `aws-auth` ConfigMap), and its control-plane IAM role. With `spec.aws.karpenter`, also Karpenter's resources (see [Karpenter](#karpenter)). |
| `NodePool` | An EKS managed node group on Amazon Linux 2023 (Arm for Graviton types), on-demand, in the cluster's subnets, with its own node role. |
| `Identity` | An IAM role that only EKS Pod Identity can assume, from this account, and a Pod Identity association to the ServiceAccount. |

The subnets come from splitting the Network's `cidr` into eight parts. The
private subnets take the first parts, one per zone; the last part is split
again into the public subnets. A `/16` gives `/19` private subnets and `/22`
public ones. The range must be a `/22` or larger, and has at most seven
zones. Without `zones`, the Network uses the region's first three zones.

Private subnets are tagged `kubernetes.io/role/internal-elb`, and public ones
`kubernetes.io/role/elb`, so the AWS Load Balancer Controller finds them.

Each private subnet routes to the internet through the NAT gateway in its
own zone, so losing a zone cuts off only that zone's nodes. A NAT gateway
that fails is replaced in its zone, and only that zone's route moves to the
new one. A Network made when it had one NAT gateway keeps it, its address
and its private route table for the first zone, and gains the others the
next time it's reconciled; the other zones' private subnets move to their
own route tables then.

### Names and tags

Everything carries `crucible.hyperspike.io/managed-by: crucible` and
`crucible.hyperspike.io/resource: <Kind>/<name>`. Everything that belongs to a
cluster also carries `crucible.hyperspike.io/cluster`. VPC resources are
found by these tags alone, with `crucible.hyperspike.io/tier` (`public` or
`private`) on subnets and route tables, and `crucible.hyperspike.io/zone`
on what a Network has one of per zone: private route tables, NAT gateways
and their addresses. Resources with fixed names are looked up by name,
and crucible refuses to adopt one that lacks its tags:

| Resource | Name |
| --- | --- |
| EKS cluster | the Cluster's name |
| node group | the NodePool's name |
| control-plane role | `crucible-<cluster>-control-plane` |
| node group role | `crucible-<cluster>-pool-<nodepool>` |
| Identity role | `crucible-<cluster>-id-<identity>` |
| Karpenter node role | `crucible-<cluster>-karpenter-node` |
| interruption queue | `crucible-<cluster>-karpenter` |

Role names longer than 64 characters are shortened, with a hash added.

### Drift

crucible owns each role it makes. A policy attached by hand is detached on
the next reconcile, and an inline policy it didn't write is deleted. A
node group's desired size is not drift: inside `minSize` and `maxSize` it
belongs to whatever scales the pool.

Some changes can't be applied in place, and are reported in the Synced
condition instead:

- a Network's `cidr`. Create a new Network.
- a NodePool's `instanceType`. Create a new NodePool, then delete the old one.
- a Cluster's `version` by more than one minor release, or backwards. EKS
  upgrades one minor release at a time. After the control plane is upgraded,
  crucible upgrades each node group to match.

## Credentials

The provider uses the AWS SDK's default credential chain, which covers both
sources AWS supports:

- `Environment`: variables, a CLI profile, or a Lambda function's role. Used
  by `crucible bootstrap` and seeds.
- `WorkloadIdentity`: EKS Pod Identity. Used by crucible-operator once a
  cluster manages itself.

`Secret` is refused. The provider checks the credentials' account against
`spec.aws.accountID` and refuses to act in another account.

Whoever creates an EKS cluster is given an admin access entry on it, which is
how the seed installs crucible-operator. `Kubeconfig` hands the seed a
15-minute EKS token for its own identity; nothing long-lived is written
down.

### The seed's access to the cluster

A seed doesn't keep its access entry. Once it has installed everything and
the cluster's own crucible-operator and argocd-agent are running, it
deletes the access entry of its own role, and only that one: the nodes',
Karpenter's, and any you add yourself stay. From then on the seed's role
has no access to the cluster's API server. When the seed runs again (a hub
renewing the agent's certificate, or a Seed launched again), it creates
the entry anew, with `AmazonEKSClusterAdminPolicy` for the whole cluster,
does what it came to, and deletes it again. If a run fails, the entry
stays, for the next run.

This takes away standing access, not the power to get it back: the seed's
role can still create access entries (it holds `eks:*` in its account, to
create clusters), so anyone who can act as that role can give it access
again, and AWS CloudTrail records it when they do. `crucible bootstrap`
doesn't do this, so whoever bootstraps a hub keeps their access; neither
does `crucible seed --keep-access`.

## The seed function

On AWS a hub bootstraps a workload cluster by invoking a Lambda function
installed in the workload account (`method: Function`), or by launching an
instance from a seed AMI (`method: Instance`; see
[The seed instance](#the-seed-instance)). The function runs
the seed image (`make seed-image`), which is `crucible seed` plus what it
installs: the add-ons, crucible-operator, and argocd-agent. Its role holds the
rights to create the cluster. The hub's role can only invoke it.

### Installing it in a workload account

Push the seed image to ECR in the workload account (Lambda only runs images
from there), then, with the workload account's credentials:

```sh
crucible account init aws --region us-east-1 \
  --image 222222222222.dkr.ecr.us-east-1.amazonaws.com/crucible-seed:v0.1.1 \
  --hub-role arn:aws:iam::111111111111:role/crucible-hub-id-crucible-operator
```

It creates, or brings in line:

- the role `crucible-seed`, which Lambda assumes, with
  `AWSLambdaBasicExecutionRole` for logs and an inline policy for what the
  seed creates (see [What crucible creates](#what-crucible-creates)): EC2
  and EKS, IAM roles named `crucible-*` (and passing them), SQS queues and
  EventBridge rules named `crucible-*`, and the EKS service-linked roles.
  EKS gives this role an admin access entry on each cluster it creates,
  which is how the seed installs crucible-operator, and the seed deletes
  it once it has handed over (see
  [The seed's access to the cluster](#the-seeds-access-to-the-cluster));
- the function `crucible-seed` from the image, with a **timeout of 900
  seconds** (the maximum), **reserved concurrency of 1**, so that a second
  invocation (one the hub makes after it restarts, say) is throttled until
  the first finishes, instead of racing it, and the seed's private key in
  `CRUCIBLE_SEED_KEY`;
- a resource policy that lets the hub's role, and no one else, invoke it.

It prints the function's ARN, the seed's public key for each Seed's
`publicKey`, and the statement the hub's role needs in the hub's own
account:

```json
{
  "Effect": "Allow",
  "Action": "lambda:InvokeFunction",
  "Resource": "arn:aws:lambda:us-east-1:222222222222:function:crucible-seed"
}
```

Run it again to change the image, the memory (`--memory`) or the hub: it
keeps the seed key, so existing Seeds keep working. It won't adopt a role
or function of that name that it didn't make. Anyone who can read the
function's configuration in the workload account can read the seed key.
The hub's role can only invoke the function.

### On the hub

The hub's ProviderConfig for the workload account names that account, and
uses the hub's own identity (`WorkloadIdentity`, the default). The launcher
doesn't check the credentials' account, because the hub's role lives in the
hub's account; it checks that the function is in `spec.aws.accountID`
instead. `spec.function` is the function's ARN, or its name in the
ProviderConfig's region, and `spec.publicKey` the key `account init`
printed. See
[`examples/workload-aws/seed.yaml`](../examples/workload-aws/seed.yaml).

### How a seed runs

The hub invokes the function synchronously and waits for its answer. A run
can't last more than 15 minutes, and an EKS control plane alone can take that
long, so the function stops 30 seconds before its timeout and answers "not
done". The hub then invokes it again, and the next run adopts what the last
one made. A seed usually takes two or three invocations.

The hub keeps invoking through throttling (an earlier invocation is still
running), server errors and dropped connections. It marks the Seed `Failed`
when the function reports an error, when the function can't be invoked at
all (it doesn't exist, or the hub isn't allowed to), or when the seed hasn't
finished two hours after it was launched. If the hub's crucible-operator
restarts, it invokes the function again, and reserved concurrency keeps the
two runs apart.

## The seed instance

A seed can also run on an EC2 instance from a seed AMI (`method:
Instance`), for seeds that outgrow Lambda's limits: 15 minutes per
invocation, 10 GB of memory, an image from ECR. The instance runs `crucible
seed --ec2` once, reports its outcome on its own tags, and is terminated by
the hub once it has succeeded.

The hub still only launches the seed. EC2 can't let a role in another
account launch instances, so `crucible account init` makes a launcher role
in the workload account that only the hub's role can assume, and whose
policy allows exactly one thing: launching one of the seed AMIs, as the
seed instance's type and role (`iam:PassRole` on that role alone), in the
seed subnet and security group, with no key pair, IMDSv2 only, and tagged
as a seed. It can also terminate instances tagged as seeds, and describe
instances and security groups. It can't read or change an instance's user
data after launch, attach a key pair or a launch template, or tag anything
it didn't just launch. The seed AMI only ever reads its user data as a
payload, never runs it, so the most a compromised hub can do with the seed's
role is ask for a cluster that matches a spec, as with the function.

### Building the seed AMI

The AMI is an image with systemd, `crucible`, what it installs (`make
seed-manifests` writes it to `dist/seed`), and the unit
[`hack/seed-instance/crucible-seed.service`](../hack/seed-instance/crucible-seed.service),
enabled. It must not run user data: on an image with cloud-init, disable it
(`touch /etc/cloud/cloud-init.disabled`), because cloud-init runs user data
that starts with `#!` or `#cloud-config`, gzipped or not, as root, and anyone
who can launch the AMI would run their own code with the seed's role. Give
it no SSH keys and no SSM agent: nobody needs to log in to a seed. From an
Amazon Linux 2023 instance in the region, as root:

```sh
# on your machine
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o crucible ./cmd/crucible
make seed-manifests
# copy crucible, dist/seed and the unit to the build instance, then as root:
install -m 0755 crucible /usr/local/bin/crucible
mkdir -p /etc/crucible && cp -r seed/. /etc/crucible/
install -m 0644 crucible-seed.service /etc/systemd/system/
systemctl enable crucible-seed
touch /etc/cloud/cloud-init.disabled
systemctl disable --now amazon-ssm-agent sshd
rm -f /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys
# on your machine
aws ec2 create-image --instance-id <build instance> --name crucible-seed-v0.1.1
```

The unit exits at once on an instance without user data, such as the one
the AMI is built on. An AMI is regional: copy it to each region you seed
clusters in, and run `account init` there.

### Installing it in a workload account

With the workload account's credentials:

```sh
crucible account init aws --method Instance --region us-east-1 \
  --ami ami-0123456789abcdef0 --subnet subnet-0abc... \
  --hub-role arn:aws:iam::111111111111:role/crucible-hub-id-crucible-operator
```

`--subnet` is where seed instances run. It must reach the internet, as a
public subnet that gives instances public addresses or a private one with a
NAT gateway: the seed calls AWS's APIs and the new cluster's endpoint. Give
`--ami` once for each AMI the hub may launch, such as the old and the new
one while you upgrade. `account init` creates, or brings in line:

- the role and instance profile `crucible-seed-instance`, which EC2
  assumes, with the same inline policy as the seed function's role, and
  `ssm:GetParameter` on the seed key. EKS gives this role an admin access
  entry on each cluster it creates, which the seed deletes once it has
  handed over (see
  [The seed's access to the cluster](#the-seeds-access-to-the-cluster));
- the seed's private key, as the SSM SecureString parameter
  `/crucible/seed-instance/key`, which only that role and the account's
  administrators can read;
- the security group `crucible-seed-instance` in the subnet's VPC, with no
  inbound rules. Its tags record the subnet and instance type (`t3.small`,
  or `--instance-type`) for the hub, which reads them;
- the role `crucible-seed-launcher`, which only the hub's role can assume,
  with the policy above.

It prints the launcher role's ARN, the seed's public key for each Seed's
`publicKey`, and the statement the hub's role needs in the hub's own
account:

```json
{
  "Effect": "Allow",
  "Action": "sts:AssumeRole",
  "Resource": "arn:aws:iam::222222222222:role/crucible-seed-launcher"
}
```

Run it again to change the AMIs, the subnet, the instance type or the hub:
it keeps the seed key. It won't adopt a role, instance profile or security
group of those names that it didn't make.

### On the hub

The ProviderConfig is the same as for the function: the workload account's
ID and the region, with the hub's own identity. The launcher assumes
`crucible-seed-launcher` in `spec.aws.accountID`. The Seed names an AMI and
the seed's public key, which is required, because the user data can be read
back by the account's administrators:

```yaml
spec:
  providerConfigRef:
    name: prod-use1-seed
  method: Instance
  image: ami-0123456789abcdef0
  publicKey: crucible-seed-public-1:...
```

### How a seed instance runs

The hub launches the instance with the payload, gzipped, as its user data
(EC2 takes 16 KiB of it, which is plenty for one cluster), tagged with the
Seed's launch, and with the launch as the request's client token, so
launching twice makes one instance. Before launching, it looks for an
instance with that tag and adopts it. The Seed's `status.launchID` is the
instance's ID.

The seed reads its key from SSM, opens the payload, creates the cluster with
the instance's role, installs, and tags its instance
`crucible.hyperspike.io/seed-outcome: succeeded` or `failed`, with the error
in `crucible.hyperspike.io/seed-error`. The hub polls for that tag. An
instance that stops without an outcome, or has none two hours after it was
launched, has failed. A terminated instance is lost, and the hub launches
another. Rebooting a seed instance runs the seed again, which is safe,
unless it has already succeeded.

When the seed has failed, the hub marks the Seed `Failed` and leaves the
instance for you to look at: its console output (`aws ec2
get-console-output --instance-id <id>`) has the seed's log. Terminate it
when you're done. To retry, delete the Seed and create it again. A renewal
of the agent's certificate launches an instance of its own, and the hub
terminates it whether the renewal succeeds or not.

## Installing what EKS would have

A cluster made by crucible has no CNI, no CoreDNS and no kube-proxy. Its
nodes join but stay `NotReady` until a CNI is running, so the system
NodePool's node group can be Active while its nodes aren't Ready yet. The
seed (and `crucible bootstrap`, with `--addons`) applies these add-ons
before crucible-operator, in this order:

1. The [EKS Pod Identity agent](https://github.com/aws/eks-pod-identity-agent),
   a host-network DaemonSet. Until it runs, no Identity's credentials reach
   a pod, cilium-operator's and crucible-operator's included.
2. **Cilium**, in ENI IPAM mode and replacing kube-proxy. Pods get addresses
   from the VPC, so the EKS control plane reaches webhooks without host
   networking, and there's no kube-proxy whose version has to track the
   control plane's. cilium-operator allocates the network interfaces, with
   an Identity bound to `kube-system/cilium-operator` and the `CiliumENI`
   built-in policy (see the examples, and
   [Cilium's permissions](#ciliums-permissions)).
   A job in the cluster makes Cilium's CA and Hubble's certificates the
   first time, and a CronJob renews them, so no two clusters share a key.
3. **CoreDNS**, as the Service `kube-system/kube-dns` at the tenth address of
   the cluster's Service range (`status.serviceCIDR`), where kubelet points
   pods.
4. **Karpenter**, with a default EC2NodeClass and NodePool, when the Cluster
   has `aws.karpenter` (see [Karpenter](#karpenter)).

The add-ons are rendered from upstream charts by `make seed-manifests`
([`hack/seed-manifests.sh`](../hack/seed-manifests.sh) pins their versions)
with the values in [`config/addons/aws/`](../config/addons/aws/), and baked
into the seed image under `/etc/crucible/addons/aws/`. What differs per
cluster is a `${CRUCIBLE_*}` placeholder that the seed fills in from the
cluster it just made: its name, region, API server host, DNS address,
Karpenter's node role and queue. A placeholder the seed can't fill is an
error, not an empty string. The seed applies them once; to own them from
git afterwards, deliver the same charts and values with Argo CD.

Node roles have `AmazonEKSWorkerNodePolicy` (which lets the agent exchange
Pod Identity tokens), `AmazonEC2ContainerRegistryPullOnly` and
`AmazonSSMManagedInstanceCore`, and no CNI permissions: those are
cilium-operator's.

### Cilium's permissions

The `CiliumENI` built-in policy is scoped to the Identity's cluster. The
seed's Cilium values (`eni.eniTags`) have cilium-operator tag each network
interface it creates `crucible.hyperspike.io/cluster: <cluster>`, in the
same call that creates it, and garbage-collect only detached interfaces
with that tag (`eni.gcTags`). The policy, written as the inline policy
`crucible-CiliumENI`, then allows:

| Action | On |
| --- | --- |
| `CreateNetworkInterface` | a new interface only if the request tags it as the cluster's; subnets and security groups only in the cluster's VPC |
| `CreateTags` | a new interface, as part of creating it, with the cluster's tag |
| `AttachNetworkInterface`, `DetachNetworkInterface`, `ModifyNetworkInterfaceAttribute`, `DeleteNetworkInterface` | interfaces tagged as the cluster's; for the first three, instances tagged `eks:cluster-name: <cluster>` (what EKS tags a managed node group's instances with) or `kubernetes.io/cluster/<cluster>: owned` (what the `Karpenter` policy requires on the instances Karpenter launches) |
| `AssignPrivateIpAddresses`, `UnassignPrivateIpAddresses` | interfaces tagged as the cluster's, and any interface in the cluster's VPC |
| EC2's `Describe*` calls Cilium makes | everything |

Two things can't be scoped closer:

- **Addresses on a node's primary interface.** Cilium gives pods addresses
  on each node's first interface too (`eni.nodeSpec.firstInterfaceIndex`
  is 0), which EC2 creates with the instance. A managed node group doesn't
  tag it, and IAM has no condition that ties an interface to the tags of
  the instance it's attached to, so assigning and unassigning addresses is
  allowed on any interface in the cluster's VPC. The VPC is the cluster's
  Network's, so this reaches other clusters only if they share its VPC.
  Setting `firstInterfaceIndex: 1` keeps pods off the primary interface,
  at the cost of an interface's worth of addresses per node, but the
  policy doesn't depend on it.
- **Describe calls.** EC2's `Describe*` actions don't support resource
  ARNs or tag conditions, so they're allowed on everything, as in any EC2
  policy.

The VPC comes from the EKS cluster, so the Identity waits for its Cluster:
until the EKS cluster exists, the Identity reports that it can't be
scoped yet. Interfaces Cilium made before the seed set `eni.eniTags`
(clusters made by an earlier crucible) don't carry the tag: cilium-operator
can no longer attach, modify or delete them, but it can still assign and
unassign their addresses, and EC2 deletes them with their instance. To keep
them working, tag them `crucible.hyperspike.io/cluster: <cluster>`.

## Karpenter

Set `spec.aws.karpenter` on the Cluster:

```yaml
apiVersion: crucible.hyperspike.io/v1alpha1
kind: Cluster
metadata:
  name: prod-use1
spec:
  # ...
  aws:
    karpenter: {}            # interruptionQueue defaults to true
```

crucible then creates:

- the **node role** `crucible-<cluster>-karpenter-node`, with the node
  policies above, and an **EKS access entry** of type `EC2_LINUX` for it, so
  Karpenter's nodes can join;
- the **interruption queue**, an SQS queue fed by EventBridge rules for spot
  interruptions, rebalance recommendations, instance state changes and AWS
  Health scheduled changes;
- a **`karpenter.sh/discovery: <cluster>` tag** on the private subnets and
  the EKS cluster security group.

Unsetting `spec.aws.karpenter` removes all of them. Instance profiles that
Karpenter made for the node role are deleted with it.

The seed then installs Karpenter itself: the chart, in `kube-system` with
the ServiceAccount `karpenter`, set up from the Cluster's status, and an
EC2NodeClass and NodePool called `default` (Amazon Linux 2023, on-demand,
amd64 and arm64, up to 100 CPUs). Replace them from git as you like. What
follows is what the seed sets, for when you write them yourself.

Karpenter's controller gets its permissions from an Identity with the
`Karpenter` built-in policy:

```yaml
apiVersion: crucible.hyperspike.io/v1alpha1
kind: Identity
metadata:
  name: karpenter
spec:
  # ...
  clusterRef:
    name: prod-use1
  serviceAccount:
    namespace: kube-system
    name: karpenter
  aws:
    builtinPolicies: [Karpenter]
```

The policy follows Karpenter's own CloudFormation template, scoped to the
cluster: Karpenter may only launch, tag and terminate instances tagged
`kubernetes.io/cluster/<cluster>: owned`, may pass only the cluster's node
role, and may read only the cluster's queue. crucible writes it as an inline
policy named `crucible-Karpenter` and keeps it current.

The Cluster's status has what the Karpenter chart and its EC2NodeClass need:

```console
$ kubectl get cluster prod-use1 -o jsonpath='{.status.aws}'
{"clusterSecurityGroupID":"sg-0abc...","karpenterNodeRole":"crucible-prod-use1-karpenter-node","interruptionQueue":"crucible-prod-use1-karpenter"}
```

```yaml
# Helm values for the karpenter chart
settings:
  clusterName: prod-use1
  interruptionQueue: crucible-prod-use1-karpenter
serviceAccount:
  name: karpenter
---
apiVersion: karpenter.k8s.aws/v1
kind: EC2NodeClass
metadata:
  name: default
spec:
  role: crucible-prod-use1-karpenter-node
  amiSelectorTerms:
    - alias: al2023@latest
  subnetSelectorTerms:
    - tags:
        karpenter.sh/discovery: prod-use1
  securityGroupSelectorTerms:
    - tags:
        karpenter.sh/discovery: prod-use1
```

Run Karpenter on the system NodePool, so that it never manages the nodes it
runs on.

## Deleting

With `deletionPolicy: Delete`, resources are deleted in the order AWS needs:

- a NodePool's node group, then its role;
- a Cluster's Karpenter resources, then the control plane, then its role. EKS
  refuses to delete a cluster that still has node groups, so delete the
  NodePools first;
- a Network's NAT gateways, then their addresses, route tables, subnets,
  internet gateway and VPC. Load balancers or nodes left in the VPC block this, and
  the error says so.
