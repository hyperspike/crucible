package v1alpha1

import (
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// ClusterRole says what a cluster is for.
// +kubebuilder:validation:Enum=Hub;Workload
type ClusterRole string

const (
	// RoleHub runs pivot (Gitea, Argo CD) and the argocd-agent principal.
	// It is bootstrapped from outside by the crucible CLI.
	RoleHub ClusterRole = "Hub"
	// RoleWorkload runs an argocd-agent that pulls from a hub. It is
	// bootstrapped by a Seed the hub launches in the workload's account.
	RoleWorkload ClusterRole = "Workload"
)

// EndpointAccess says where the Kubernetes API can be reached from.
// +kubebuilder:validation:Enum=Public;Private;PublicAndPrivate
type EndpointAccess string

const (
	EndpointPublic           EndpointAccess = "Public"
	EndpointPrivate          EndpointAccess = "Private"
	EndpointPublicAndPrivate EndpointAccess = "PublicAndPrivate"
)

// AgentMode is the argocd-agent mode a workload cluster runs in.
// +kubebuilder:validation:Enum=Autonomous;Managed
type AgentMode string

const (
	// AgentAutonomous: the workload cluster's own Argo CD owns its
	// Applications and the hub only observes. A compromised hub cannot
	// change the workload.
	AgentAutonomous AgentMode = "Autonomous"
	// AgentManaged: Applications are defined on the hub and the agent
	// applies them.
	AgentManaged AgentMode = "Managed"
)

// HubReference tells a workload cluster how to reach its hub.
type HubReference struct {
	// principal is the argocd-agent principal's address, host:port.
	// +kubebuilder:validation:MinLength=1
	// +required
	Principal string `json:"principal"`

	// mode the agent runs in.
	// +kubebuilder:default=Autonomous
	// +optional
	Mode AgentMode `json:"mode,omitempty"`
}

// ClusterSpec defines a managed Kubernetes control plane.
// +kubebuilder:validation:XValidation:rule="self.role != 'Workload' || has(self.hub)",message="hub is required for a Workload cluster"
// +kubebuilder:validation:XValidation:rule="has(self.selfManaged) || (has(self.providerConfigRef) && has(self.networkRef))",message="providerConfigRef and networkRef are required, unless the cluster is selfManaged"
type ClusterSpec struct {
	ManagedSpec `json:",inline"`

	// role is Hub or Workload.
	// +required
	Role ClusterRole `json:"role"`

	// version is the Kubernetes minor version, such as "1.37". The provider
	// picks the patch release.
	// +kubebuilder:validation:Pattern=`^1\.[0-9]+$`
	// +required
	Version string `json:"version"`

	// networkRef names the Network the cluster runs in. A self-managed
	// cluster on bare metal has none.
	// +optional
	NetworkRef LocalReference `json:"networkRef,omitzero"`

	// endpointAccess says where the API server can be reached from.
	// +kubebuilder:default=Public
	// +optional
	EndpointAccess EndpointAccess `json:"endpointAccess,omitempty"`

	// hub is how a Workload cluster reaches its hub.
	// +optional
	Hub *HubReference `json:"hub,omitempty"`

	// aws settings, for a Cluster on AWS.
	// +optional
	AWS *AWSCluster `json:"aws,omitempty"`

	// gcp settings, for a Cluster on Google Cloud.
	// +optional
	GCP *GCPCluster `json:"gcp,omitempty"`

	// azure settings, for a Cluster on Azure.
	// +optional
	Azure *AzureCluster `json:"azure,omitempty"`

	// digitalOcean settings, for a Cluster on DigitalOcean.
	// +optional
	DigitalOcean *DigitalOceanCluster `json:"digitalOcean,omitempty"`

	// selfManaged settings, for a cluster whose control plane runs on its
	// own nodes, as on bare metal. Such a Cluster needs no
	// providerConfigRef: on bare metal there's no cloud resource for it, and
	// it only carries these settings.
	// +optional
	SelfManaged *SelfManagedCluster `json:"selfManaged,omitempty"`
}

// SelfManagedCluster holds what a self-managed cluster's operator does
// that a managed cloud would otherwise do for it.
// +kubebuilder:validation:XValidation:rule="!has(self.rook) || has(self.storageNetwork)",message="rook needs a storageNetwork: Ceph replicates over it"
type SelfManagedCluster struct {
	// backup takes snapshots of etcd and keeps them off the cluster.
	// Unset, none are taken.
	// +optional
	Backup *EtcdBackup `json:"backup,omitempty"`

	// certificates says when kubeadm's certificates on the control-plane
	// nodes are renewed. They're renewed whether or not it's set: unset,
	// the defaults apply.
	// +optional
	Certificates *SelfManagedCertificates `json:"certificates,omitempty"`

	// release is the node image every node is to run. Changing it rolls the
	// new release out, one node at a time, control-plane nodes first; setting
	// the one before again rolls back. Unset, nodes keep what they run.
	// +optional
	Release *NodeRelease `json:"release,omitempty"`

	// upgrade says how a release is rolled out.
	// +optional
	Upgrade *NodeUpgrade `json:"upgrade,omitempty"`

	// storageNetwork is the network the nodes' storage interface is on,
	// kept apart from the nodes' own. The operator gives pods in rook-ceph
	// a second interface on it, a macvlan on the storage interface with an
	// address from podCIDR, for Ceph's replication.
	// +optional
	StorageNetwork *StorageNetwork `json:"storageNetwork,omitempty"`

	// rook has the operator create a CephCluster on the machines'
	// storageDisks, with a replicated block pool and a shared filesystem,
	// and a StorageClass for each, the block one the default. The Rook
	// operator must be installed. The CephCluster is a starting point: once
	// it exists the operator changes only its spec.storage.nodes, from the
	// Machines, so leave that field out of git.
	// +optional
	Rook *Rook `json:"rook,omitempty"`
	// loadBalancer gives Services of type LoadBalancer addresses from the
	// site, which the control-plane nodes announce to the site's router
	// over BGP, as they do the API server's address.
	// +optional
	LoadBalancer *SelfManagedLoadBalancer `json:"loadBalancer,omitempty"`
}

// SelfManagedLoadBalancer is where Services of type LoadBalancer get their
// addresses on a self-managed cluster.
type SelfManagedLoadBalancer struct {
	// addresses are the ranges, in CIDR notation, that Services' addresses
	// come from. They must be routed to the site's router, and overlap
	// neither the nodes' networks nor the API server's address, which has
	// a pool of its own.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:MaxLength=43
	// +kubebuilder:validation:XValidation:rule="self.all(a, isCIDR(a) && cidr(a) == cidr(a).masked())",message="addresses must be network addresses in CIDR notation, such as 10.20.1.0/24"
	// +listType=set
	// +required
	Addresses []string `json:"addresses"`
}

// StorageNetwork is the network Ceph replicates over.
type StorageNetwork struct {
	// interface is the storage interface's name on every node, as the
	// machine config names it.
	// +kubebuilder:validation:Pattern=`^[a-z][a-z0-9]{0,14}$`
	// +kubebuilder:default="storage0"
	// +optional
	Interface string `json:"interface,omitempty"`

	// mtu of the pods' interfaces on the storage network. Unset, it's the
	// storage interface's own. Jumbo frames (9000) need every switch port
	// on the way to pass them.
	// +kubebuilder:validation:Minimum=1280
	// +kubebuilder:validation:Maximum=9216
	// +optional
	MTU int32 `json:"mtu,omitempty"`

	// cluster is the side of the network Ceph's daemons replicate on.
	// +required
	Cluster StorageNetworkRange `json:"cluster"`
}

// StorageNetworkRange is one side of the storage network.
type StorageNetworkRange struct {
	// podCIDR is the range pods' addresses on the storage network come
	// from. It must not overlap the nodes' own addresses there, nor
	// anything else on that network.
	// +kubebuilder:validation:XValidation:rule="isCIDR(self) && cidr(self) == cidr(self).masked()",message="podCIDR must be a network address in CIDR notation, such as 192.168.200.0/24"
	// +kubebuilder:validation:MaxLength=43
	// +required
	PodCIDR string `json:"podCIDR"`
}

// Rook is a Ceph cluster on the cluster's own nodes. It has no settings yet.
type Rook struct{}

// SelfManagedCertificates is when the operator orders a control-plane
// node to renew kubeadm's certificates, one node at a time.
type SelfManagedCertificates struct {
	// renewBefore is how long before the earliest of a control-plane
	// node's certificates runs out that the node renews them. The
	// CertificatesValid condition turns False at half of it.
	// +kubebuilder:default="720h"
	// +optional
	RenewBefore *metav1.Duration `json:"renewBefore,omitempty"`
}

// DefaultRenewCertificatesBefore is renewBefore when it isn't set.
const DefaultRenewCertificatesBefore = 30 * 24 * time.Hour

// RenewBeforeOrDefault is how long before they run out certificates are
// renewed.
func (c *SelfManagedCertificates) RenewBeforeOrDefault() time.Duration {
	if c == nil || c.RenewBefore == nil {
		return DefaultRenewCertificatesBefore
	}
	return c.RenewBefore.Duration
}

// CertificatesStatus is what the operator knows of the cluster's
// certificates.
type CertificatesStatus struct {
	// expires is the earliest certificate of any node.
	// +optional
	Expires *CertificateExpiry `json:"expires,omitempty"`

	// ordered is a renewal a control-plane node has been told to do, and
	// hasn't answered yet.
	// +optional
	Ordered *CertificateRenewalOrdered `json:"ordered,omitempty"`

	// lastRenewed is the latest renewal that worked.
	// +optional
	LastRenewed *CertificateRenewal `json:"lastRenewed,omitempty"`

	// lastOrdered is when a renewal was last ordered. One that fails or
	// runs out is ordered again an hour later, not at once.
	// +optional
	LastOrdered *metav1.Time `json:"lastOrdered,omitempty"`

	// lastFailure says why the latest renewal that was ordered didn't
	// work. It's cleared by one that does.
	// +optional
	LastFailure string `json:"lastFailure,omitempty"`
}

// CertificateExpiry is when a node's earliest certificate runs out.
type CertificateExpiry struct {
	// node it's on.
	// +required
	Node string `json:"node"`

	// time it runs out.
	// +required
	Time metav1.Time `json:"time"`

	// file it's in, such as pki/apiserver.crt, relative to
	// /etc/kubernetes, or kubelet's, absolute.
	// +optional
	File string `json:"file,omitempty"`
}

// CertificateRenewalOrdered is an order to renew a node's certificates.
type CertificateRenewalOrdered struct {
	// id of the order.
	// +required
	ID string `json:"id"`

	// node that's to renew them.
	// +required
	Node string `json:"node"`

	// before is when the order runs out.
	// +required
	Before metav1.Time `json:"before"`
}

// CertificateRenewal is one renewal that worked.
type CertificateRenewal struct {
	// node whose certificates were renewed.
	// +required
	Node string `json:"node"`

	// time the node answered.
	// +required
	Time metav1.Time `json:"time"`

	// expires is when the earliest of them runs out now.
	// +optional
	Expires *metav1.Time `json:"expires,omitempty"`
}

// NodeRelease is a signed kernel and its root, as `make node-image` writes
// them to release.json. A new root always comes with a new kernel, whose
// signed command line names the root's hash.
type NodeRelease struct {
	// version names the release, for people. Nothing checks it.
	// +kubebuilder:validation:MaxLength=64
	// +optional
	Version string `json:"version,omitempty"`

	// kubernetes is the version of the release's kubelet and kubeadm, such
	// as 1.37.4. Its minor has to be spec.version's.
	// +kubebuilder:validation:Pattern=`^[0-9]+\.[0-9]+\.[0-9]+$`
	// +required
	Kubernetes string `json:"kubernetes"`

	// blocks is how many 4 KiB blocks the root has.
	// +kubebuilder:validation:Minimum=1
	// +required
	Blocks int64 `json:"blocks"`

	// root is the root's dm-verity hash, in lower-case hex.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +required
	Root string `json:"root"`

	// kernel is the Authenticode digest of the signed kernel, in lower-case
	// hex. The site servers serve the release under it.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +required
	Kernel string `json:"kernel"`
}

// UpgradeMethod is how a node takes a new release.
// +kubebuilder:validation:Enum=Kexec;Reboot;Reinstall
type UpgradeMethod string

const (
	// UpgradeKexec writes the other slot and kexecs into it: the fastest.
	UpgradeKexec UpgradeMethod = "Kexec"
	// UpgradeReboot writes the other slot and reboots through the firmware,
	// for hardware where kexec is unreliable.
	UpgradeReboot UpgradeMethod = "Reboot"
	// UpgradeReinstall has the boot server's installer write the release,
	// keeping /var. Nodes with one slot, or whose firmware variables can't be
	// written, are upgraded this way whatever the method.
	UpgradeReinstall UpgradeMethod = "Reinstall"
)

// NodeUpgrade says how a release is rolled out.
type NodeUpgrade struct {
	// method is how each node takes it.
	// +kubebuilder:default=Kexec
	// +optional
	Method UpgradeMethod `json:"method,omitempty"`

	// maxUnavailable is how many workers are upgraded at once. Control-plane
	// nodes always go one at a time.
	// +kubebuilder:default=1
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxUnavailable int32 `json:"maxUnavailable,omitempty"`

	// nodeDeadline is how long a node has to come back on the release, from
	// its order. One that doesn't stops the rollout.
	// +kubebuilder:default="30m"
	// +optional
	NodeDeadline *metav1.Duration `json:"nodeDeadline,omitempty"`
}

// MethodOrDefault is how nodes take a release.
func (u *NodeUpgrade) MethodOrDefault() UpgradeMethod {
	if u == nil || u.Method == "" {
		return UpgradeKexec
	}
	return u.Method
}

// MaxUnavailableOrDefault is how many workers go at once.
func (u *NodeUpgrade) MaxUnavailableOrDefault() int {
	if u == nil || u.MaxUnavailable < 1 {
		return 1
	}
	return int(u.MaxUnavailable)
}

// NodeDeadlineOrDefault is how long a node has.
func (u *NodeUpgrade) NodeDeadlineOrDefault() time.Duration {
	if u == nil || u.NodeDeadline == nil || u.NodeDeadline.Duration <= 0 {
		return 30 * time.Minute
	}
	return u.NodeDeadline.Duration
}

// ReleaseStatus is where a rollout is.
type ReleaseStatus struct {
	// nodes is the kernel digest of the release each node says it runs.
	// +optional
	Nodes map[string]string `json:"nodes,omitempty"`

	// upgrading are the nodes ordered to take the release, and not back on it
	// yet.
	// +optional
	Upgrading []NodeUpgradeOrder `json:"upgrading,omitempty"`

	// started is when the rollout of spec.selfManaged.release began.
	// +optional
	Started *metav1.Time `json:"started,omitempty"`

	// kernel is the release the rollout is of, so a new one starts anew.
	// +optional
	Kernel string `json:"kernel,omitempty"`

	// lastFailure says why the rollout stopped, until it's done or the
	// release changes.
	// +optional
	LastFailure string `json:"lastFailure,omitempty"`
}

// NodeUpgradeOrder is an order to one node.
type NodeUpgradeOrder struct {
	// node that was ordered.
	// +required
	Node string `json:"node"`

	// id of the order.
	// +required
	ID string `json:"id"`

	// method it takes the release by.
	// +required
	Method UpgradeMethod `json:"method"`

	// before is when it has to be back on the release.
	// +required
	Before metav1.Time `json:"before"`
}

// EtcdBackup is where and how often etcd's snapshots go. A snapshot holds
// etcd's data and the cluster's keys, sealed to the site's recovery key,
// which the control-plane nodes' machine configs name: a node whose config
// has no recoveryKey takes none.
type EtcdBackup struct {
	// every is how often a snapshot is taken. 0 takes none.
	// +kubebuilder:default="1h"
	// +optional
	Every *metav1.Duration `json:"every,omitempty"`

	// targets are where each snapshot goes. It goes to all of them.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=4
	// +kubebuilder:validation:XValidation:rule="self.filter(t, has(t.siteServers)).size() <= 1",message="siteServers is one target, however many servers there are"
	// +required
	Targets []BackupTarget `json:"targets"`
}

// BackupTarget is one place snapshots go.
// +kubebuilder:validation:XValidation:rule="has(self.s3) != has(self.siteServers)",message="a target is either s3 or siteServers"
type BackupTarget struct {
	// s3 is a bucket of any S3-compatible store.
	// +optional
	S3 *S3BackupTarget `json:"s3,omitempty"`

	// siteServers are the backup servers that each control-plane node's
	// signed machine config names in backupServers. The node attests to
	// each, as it does for its boot key, so they need no credentials, and
	// whoever can change this object can't send snapshots anywhere else.
	// +optional
	SiteServers *SiteServersBackupTarget `json:"siteServers,omitempty"`
}

// SiteServersBackupTarget has no settings: the servers come from the
// machine configs, and each keeps snapshots by its own rule.
type SiteServersBackupTarget struct{}

// S3BackupTarget is a bucket. The operator presigns an upload of each
// snapshot for the node that takes it, so only the operator has the
// bucket's credentials. They should be allowed only to write: the bucket's
// object lock and lifecycle rules, not the cluster, should decide when a
// snapshot is deleted, so that a cluster that's been taken over can't
// destroy its own backups.
type S3BackupTarget struct {
	// endpoint is the store's URL, such as https://minio.example:9000.
	// Unset, it's AWS's S3. Set, buckets are addressed by path.
	// +kubebuilder:validation:Pattern=`^https?://`
	// +optional
	Endpoint string `json:"endpoint,omitempty"`

	// region of the bucket.
	// +kubebuilder:default="us-east-1"
	// +optional
	Region string `json:"region,omitempty"`

	// bucket the snapshots go to.
	// +kubebuilder:validation:MinLength=3
	// +required
	Bucket string `json:"bucket"`

	// prefix of the snapshots' keys, such as "hub/".
	// +optional
	Prefix string `json:"prefix,omitempty"`

	// caBundle is PEM certificates that the store's certificate is
	// checked against, instead of the usual ones, for a store with a
	// private CA.
	// +optional
	CABundle string `json:"caBundle,omitempty"`

	// credentialsSecretRef names a Secret in the Cluster's namespace with
	// the keys accessKeyID and secretAccessKey, and optionally
	// sessionToken.
	// +required
	CredentialsSecretRef LocalReference `json:"credentialsSecretRef"`
}

// EveryOrDefault is how often snapshots are taken; 0 means never.
func (b *EtcdBackup) EveryOrDefault() time.Duration {
	if b.Every == nil {
		return time.Hour
	}
	return b.Every.Duration
}

// EtcdBackupStatus is what the operator knows of a cluster's snapshots.
type EtcdBackupStatus struct {
	// latest is the latest snapshot that reached every target.
	// +optional
	Latest *EtcdSnapshot `json:"latest,omitempty"`

	// ordered is a snapshot a node has been told to take, and hasn't
	// reported yet.
	// +optional
	Ordered *EtcdSnapshotOrder `json:"ordered,omitempty"`

	// lastOrdered is when a snapshot was last ordered, whether or not it
	// was taken. One that fails is tried again a few minutes later, not at
	// once.
	// +optional
	LastOrdered *metav1.Time `json:"lastOrdered,omitempty"`

	// lastFailure says why the latest snapshot that was ordered didn't
	// reach every target. It's cleared by one that does.
	// +optional
	LastFailure string `json:"lastFailure,omitempty"`
}

// EtcdSnapshot is one snapshot.
type EtcdSnapshot struct {
	// id of the snapshot, also part of its name in each target.
	// +required
	ID string `json:"id"`

	// time it was ordered.
	// +required
	Time metav1.Time `json:"time"`

	// node that took it.
	// +required
	Node string `json:"node"`

	// revision is etcd's revision just before the snapshot: it has at
	// least this one.
	// +optional
	Revision int64 `json:"revision,omitempty"`

	// size of the sealed snapshot, in bytes.
	// +optional
	Size int64 `json:"size,omitempty"`

	// locations are where it is, such as s3://bucket/hub/20270101T000000Z.backup.
	// +optional
	Locations []string `json:"locations,omitempty"`
}

// EtcdSnapshotOrder is an order to take a snapshot.
type EtcdSnapshotOrder struct {
	// id of the snapshot.
	// +required
	ID string `json:"id"`

	// time it was ordered.
	// +required
	Time metav1.Time `json:"time"`

	// node that's to take it.
	// +required
	Node string `json:"node"`

	// before is when the order runs out.
	// +required
	Before metav1.Time `json:"before"`
}

// AWSCluster holds EKS-specific settings.
//
// crucible creates EKS clusters without EKS add-ons: the default
// vpc-cni, kube-proxy and CoreDNS are not installed, and no add-on is
// ever created. The cluster's CNI, DNS and the EKS Pod Identity agent are
// installed as ordinary manifests, so they are owned from git like
// everything else.
type AWSCluster struct {
	// karpenter, when set, creates what Karpenter needs from AWS: the IAM
	// role its nodes run as (with an EKS access entry, so they can join),
	// the SQS interruption queue and the EventBridge rules that feed it,
	// and karpenter.sh/discovery tags on the cluster's private subnets and
	// security group. Karpenter's own permissions come from an Identity
	// with the Karpenter built-in policy.
	// +optional
	Karpenter *AWSKarpenter `json:"karpenter,omitempty"`
}

// AWSKarpenter configures the AWS resources Karpenter uses.
type AWSKarpenter struct {
	// interruptionQueue creates an SQS queue that EventBridge feeds with
	// spot interruptions, rebalance recommendations, scheduled maintenance
	// and instance state changes, so Karpenter can drain a node before it
	// goes away.
	// +kubebuilder:default=true
	// +optional
	InterruptionQueue *bool `json:"interruptionQueue,omitempty"`
}

// InterruptionQueueEnabled reports whether the interruption queue is
// wanted. It defaults to true when the field is unset.
func (k *AWSKarpenter) InterruptionQueueEnabled() bool {
	return k != nil && (k.InterruptionQueue == nil || *k.InterruptionQueue)
}

// AWSClusterStatus is what an EKS cluster's add-ons need to know about
// it.
type AWSClusterStatus struct {
	// clusterSecurityGroupID is the security group EKS made for the
	// cluster. Karpenter's EC2NodeClass selects it.
	// +optional
	ClusterSecurityGroupID string `json:"clusterSecurityGroupID,omitempty"`

	// karpenterNodeRole is the name of the IAM role Karpenter's nodes run
	// as: the EC2NodeClass's spec.role.
	// +optional
	KarpenterNodeRole string `json:"karpenterNodeRole,omitempty"`

	// interruptionQueue is the name of Karpenter's SQS interruption queue:
	// the chart's settings.interruptionQueue.
	// +optional
	InterruptionQueue string `json:"interruptionQueue,omitempty"`
}

// GCPCluster holds GKE-specific settings.
type GCPCluster struct {
	// nodeAutoprovisioning turns on GKE's node auto-provisioning: the
	// cluster autoscaler creates node pools, and deletes them again, for
	// pods that no NodePool fits, within these limits. It is GCP's
	// counterpart to Karpenter. Its node pools run as the Cluster's node
	// service account, in every zone of the cluster, with private nodes.
	// They aren't NodePool objects: GKE owns them.
	// +optional
	NodeAutoprovisioning *GCPNodeAutoprovisioning `json:"nodeAutoprovisioning,omitempty"`
}

// GCPNodeAutoprovisioning bounds what GKE's node auto-provisioning may
// create. The limits are for the whole cluster, nodes of NodePools
// included: once they are reached, no more nodes are added, by
// auto-provisioning or by a NodePool's autoscaler.
type GCPNodeAutoprovisioning struct {
	// maxCPU is the most vCPUs the cluster's nodes may have in total.
	// +kubebuilder:validation:Minimum=1
	// +required
	MaxCPU int64 `json:"maxCPU"`

	// maxMemoryGB is the most memory, in GB, the cluster's nodes may
	// have in total.
	// +kubebuilder:validation:Minimum=1
	// +required
	MaxMemoryGB int64 `json:"maxMemoryGB"`
}

// GCPClusterStatus is what a GKE cluster's workloads need to know about
// it.
type GCPClusterStatus struct {
	// nodeServiceAccount is the email of the Google service account the
	// cluster's nodes run as. crucible grants it only what nodes need:
	// roles/container.defaultNodeServiceAccount and
	// roles/artifactregistry.reader.
	// +optional
	NodeServiceAccount string `json:"nodeServiceAccount,omitempty"`
	// workloadPool is the cluster's Workload Identity pool,
	// PROJECT_ID.svc.id.goog. Every cluster in a project shares it.
	// +optional
	WorkloadPool string `json:"workloadPool,omitempty"`
	// dnsEndpoint is the control plane's DNS-based endpoint. It is how a
	// cluster with endpointAccess Private is reached from outside its
	// network, with Google credentials that IAM allows to connect.
	// +optional
	DNSEndpoint string `json:"dnsEndpoint,omitempty"`
}

// Default address ranges of an AKS cluster's pods and Services.
const (
	DefaultAzurePodCIDR     = "10.244.0.0/16"
	DefaultAzureServiceCIDR = "10.245.0.0/16"
)

// AzureCluster holds AKS-specific settings.
//
// AKS clusters use Azure CNI Overlay: pods get addresses from podCIDR,
// not from the Network, so neither range may overlap the Network's cidr.
// Both are fixed once the cluster exists.
type AzureCluster struct {
	// podCIDR is the range pod addresses come from. Each node takes a /24
	// of it.
	// +kubebuilder:default="10.244.0.0/16"
	// +optional
	PodCIDR string `json:"podCIDR,omitempty"`

	// serviceCIDR is the range Service addresses come from. The cluster's
	// DNS Service gets its tenth address.
	// +kubebuilder:default="10.245.0.0/16"
	// +optional
	ServiceCIDR string `json:"serviceCIDR,omitempty"`

	// nodeAutoProvisioning, when set, turns on AKS's Node Auto
	// Provisioning: Karpenter, run by AKS in the control plane, makes and
	// removes workload nodes in the cluster's subnet for pending pods.
	// NodePools stay the cluster's system nodes. Unsetting it turns Node
	// Auto Provisioning off, which AKS refuses while any of its nodes
	// remain.
	// +optional
	NodeAutoProvisioning *AzureNodeAutoProvisioning `json:"nodeAutoProvisioning,omitempty"`
}

// AzureNodeAutoProvisioning configures AKS's Node Auto Provisioning.
type AzureNodeAutoProvisioning struct {
	// defaultNodePools is whether AKS makes its own Karpenter NodePools,
	// default (general-purpose D-series, on-demand, amd64) and
	// system-surge (for cluster add-ons), and its AKSNodeClass default.
	// None makes none: Karpenter starts nodes only for NodePools you
	// write yourself. Changing Auto to None may drain and remove the
	// nodes of AKS's NodePools.
	// +kubebuilder:validation:Enum=Auto;None
	// +kubebuilder:default=Auto
	// +optional
	DefaultNodePools AzureDefaultNodePools `json:"defaultNodePools,omitempty"`
}

// AzureDefaultNodePools is whether AKS makes default Karpenter NodePools.
type AzureDefaultNodePools string

// AzureDefaultNodePools values.
const (
	AzureDefaultNodePoolsAuto AzureDefaultNodePools = "Auto"
	AzureDefaultNodePoolsNone AzureDefaultNodePools = "None"
)

// NodeAutoProvisioningOf is a Cluster's Node Auto Provisioning settings,
// or nil when it's off.
func (a *AzureCluster) NodeAutoProvisioningOf() *AzureNodeAutoProvisioning {
	if a == nil {
		return nil
	}
	return a.NodeAutoProvisioning
}

// DefaultPools is defaultNodePools, or Auto when unset.
func (n *AzureNodeAutoProvisioning) DefaultPools() AzureDefaultNodePools {
	if n == nil || n.DefaultNodePools == "" {
		return AzureDefaultNodePoolsAuto
	}
	return n.DefaultNodePools
}

// PodRange is the pod range, or its default when unset.
func (a *AzureCluster) PodRange() string {
	if a == nil || a.PodCIDR == "" {
		return DefaultAzurePodCIDR
	}
	return a.PodCIDR
}

// ServiceRange is the Service range, or its default when unset.
func (a *AzureCluster) ServiceRange() string {
	if a == nil || a.ServiceCIDR == "" {
		return DefaultAzureServiceCIDR
	}
	return a.ServiceCIDR
}

// DigitalOceanCluster holds DOKS-specific settings.
//
// Pods and Services take addresses from ranges outside the VPC, so
// neither may overlap the Network's cidr or each other. DOKS fixes both
// when it creates the cluster: changing either afterwards is reported, not
// applied.
type DigitalOceanCluster struct {
	// podCIDR is the range pod addresses come from. Unset, DOKS picks its
	// default.
	// +optional
	PodCIDR string `json:"podCIDR,omitempty"`

	// serviceCIDR is the range Service addresses come from. Unset, DOKS
	// picks its default.
	// +optional
	ServiceCIDR string `json:"serviceCIDR,omitempty"`
}

// AzureClusterStatus is what an AKS cluster's workloads need to know
// about it.
type AzureClusterStatus struct {
	// oidcIssuerURL is the cluster's service account token issuer. Azure
	// workload identity federates managed identities with it.
	// +optional
	OIDCIssuerURL string `json:"oidcIssuerURL,omitempty"`

	// nodeResourceGroup is the resource group AKS keeps the cluster's
	// nodes, load balancers and disks in.
	// +optional
	NodeResourceGroup string `json:"nodeResourceGroup,omitempty"`

	// kubeletIdentityClientID is the client ID of the managed identity
	// the cluster's kubelets pull images with.
	// +optional
	KubeletIdentityClientID string `json:"kubeletIdentityClientID,omitempty"`
}

// ClusterStatus defines the observed state of Cluster.
type ClusterStatus struct {
	ManagedStatus `json:",inline"`

	// endpoint is the API server's URL.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`

	// version is the Kubernetes version the control plane runs, patch
	// release included.
	// +optional
	Version string `json:"version,omitempty"`

	// serviceCIDR is the range the cluster's Service addresses come from.
	// The seed puts the cluster's DNS at its tenth address, where kubelet
	// points pods.
	// +optional
	ServiceCIDR string `json:"serviceCIDR,omitempty"`

	// aws is what the EKS cluster's add-ons need to know about it.
	// +optional
	AWS *AWSClusterStatus `json:"aws,omitempty"`

	// gcp is what the GKE cluster's workloads need to know about it.
	// +optional
	GCP *GCPClusterStatus `json:"gcp,omitempty"`

	// azure is what the AKS cluster's workloads need to know about it.
	// +optional
	Azure *AzureClusterStatus `json:"azure,omitempty"`

	// backup is what the operator knows of etcd's snapshots, for a
	// selfManaged cluster with a backup.
	// +optional
	Backup *EtcdBackupStatus `json:"backup,omitempty"`

	// certificates is what the operator knows of a selfManaged cluster's
	// certificates, and their renewal.
	// +optional
	Certificates *CertificatesStatus `json:"certificates,omitempty"`

	// release is where the rollout of spec.selfManaged.release is, rebuilt
	// from what each node says it runs.
	// +optional
	Release *ReleaseStatus `json:"release,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Role",type=string,JSONPath=`.spec.role`
// +kubebuilder:printcolumn:name="Version",type=string,JSONPath=`.status.version`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.status.endpoint`,priority=1

// Cluster is a managed Kubernetes control plane. A cluster's own Cluster
// object lives in that cluster and is reconciled by the crucible-operator
// running there, so the cluster manages itself.
type Cluster struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of Cluster
	// +required
	Spec ClusterSpec `json:"spec"`

	// status defines the observed state of Cluster
	// +optional
	Status ClusterStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ClusterList contains a list of Cluster
type ClusterList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Cluster `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Cluster{}, &ClusterList{})
		return nil
	})
}
