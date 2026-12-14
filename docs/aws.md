# AWS

The AWS provider (`pkg/provider/aws`) builds a cluster from a VPC, an EKS
control plane, EKS managed node groups for system nodes, and IAM roles bound
to ServiceAccounts with EKS Pod Identity. Two choices shape it:

- **No EKS add-ons.** Clusters are created with
  `bootstrapSelfManagedAddons: false`, and crucible never creates an add-on.
  The CNI, CoreDNS, kube-proxy (or a replacement) and the EKS Pod Identity
  agent are installed as ordinary manifests, so git owns them like
  everything else.
- **Karpenter owns workload nodes.** A `NodePool` is a small managed node
  group for system pods. Everything else is Karpenter's, and crucible creates
  the AWS resources Karpenter needs.

## What crucible creates

| Kind | AWS resources |
| --- | --- |
| `Network` | A VPC with DNS hostnames on. In each zone, a private and a public subnet. An internet gateway, one NAT gateway (in the first zone) and its Elastic IP, and a route table per tier. |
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

### Names and tags

Everything carries `crucible.hyperspike.io/managed-by: crucible` and
`crucible.hyperspike.io/resource: <Kind>/<name>`. Everything that belongs to a
cluster also carries `crucible.hyperspike.io/cluster`. VPC resources are
found by these tags alone. Resources with fixed names are looked up by name,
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

## The seed function

On AWS a hub bootstraps a workload cluster by invoking a Lambda function
installed in the workload account (`method: Function`). The function runs
the seed image (`make seed-image`), which is `crucible seed` plus the
crucible-operator and argocd-agent manifests it installs. Its role holds the
rights to create the cluster. The hub's role can only invoke it.

### Installing it in a workload account

`crucible account init` will do this; until then, by hand:

1. Push the seed image to ECR in the workload account. Lambda only runs
   images from ECR.
2. Create the function from the image, with:
   - a **timeout of 900 seconds**, the maximum;
   - **reserved concurrency of 1**, so a second invocation (one the hub
     makes after it restarts, say) is throttled until the first finishes,
     instead of racing it to create the same resources;
   - an **execution role** that can create what the workload's resources
     need: the same permissions `crucible bootstrap` uses for a hub (EC2,
     EKS, IAM, SQS and EventBridge, for the resources in
     [What crucible creates](#what-crucible-creates)). EKS gives this role
     an admin access entry on the cluster it creates, which is how the seed
     installs crucible-operator.
3. Let the hub invoke it, with a resource policy naming the hub's
   crucible-operator role (`crucible-<hub>-id-crucible-operator`, from the
   hub's `crucible-operator` Identity):

   ```sh
   aws lambda add-permission --function-name crucible-seed \
     --statement-id crucible-hub --action lambda:InvokeFunction \
     --principal arn:aws:iam::111111111111:role/crucible-hub-id-crucible-operator
   ```

   and allow the same in that role's own policy:

   ```json
   {
     "Effect": "Allow",
     "Action": "lambda:InvokeFunction",
     "Resource": "arn:aws:lambda:us-east-1:222222222222:function:crucible-seed"
   }
   ```

### On the hub

The hub's ProviderConfig for the workload account names that account, and
uses the hub's own identity (`WorkloadIdentity`, the default). The launcher
doesn't check the credentials' account, because the hub's role lives in the
hub's account; it checks that the function is in `spec.aws.accountID`
instead. `spec.function` is the function's ARN, or its name in the
ProviderConfig's region. See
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

## Installing what EKS would have

A cluster made by crucible has no CNI, no CoreDNS and no kube-proxy. Its
nodes join but stay `NotReady` until a CNI is running, so the system
NodePool's node group can be Active while its nodes aren't Ready yet. The
seed must apply these before crucible-operator:

1. A CNI: the Amazon VPC CNI chart, Cilium, or another. If it needs AWS
   permissions (the VPC CNI does), give it an Identity, for instance with
   `policyARNs: [arn:aws:iam::aws:policy/AmazonEKS_CNI_Policy]`. Node roles
   don't carry CNI permissions.
2. CoreDNS, and kube-proxy unless the CNI replaces it.
3. The [EKS Pod Identity agent](https://github.com/aws/eks-pod-identity-agent),
   a DaemonSet. Until it runs, no Identity's credentials reach a pod,
   crucible-operator's included.

Node roles have `AmazonEKSWorkerNodePolicy` (which lets the agent exchange
Pod Identity tokens), `AmazonEC2ContainerRegistryPullOnly` and
`AmazonSSMManagedInstanceCore`.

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
- a Network's NAT gateway, then its address, route tables, subnets, internet
  gateway and VPC. Load balancers or nodes left in the VPC block this, and
  the error says so.

## Not yet

- `method: Instance`: an EC2 instance from a seed AMI. Only `Function` is
  supported.
- One NAT gateway per zone. Today a Network has one, so losing its zone
  cuts the private subnets off from the internet.
- Removing the seed's admin access entry after handover.
