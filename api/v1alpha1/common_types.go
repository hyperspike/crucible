package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ProviderName names a cloud that crucible can provision on.
// +kubebuilder:validation:Enum=AWS;GCP;Azure;DigitalOcean;BareMetal;Fake
type ProviderName string

const (
	ProviderAWS          ProviderName = "AWS"
	ProviderGCP          ProviderName = "GCP"
	ProviderAzure        ProviderName = "Azure"
	ProviderDigitalOcean ProviderName = "DigitalOcean"
	// ProviderBareMetal is the machines at a site, which the boot server
	// lists as Machines. It has no cloud to create anything in: it reads
	// the cluster its operator runs on, and only that one.
	ProviderBareMetal ProviderName = "BareMetal"
	// ProviderFake is an in-memory provider for tests and dry runs. It
	// never calls a cloud.
	ProviderFake ProviderName = "Fake"
)

// DeletionPolicy says what happens to the cloud resource when its
// Kubernetes object is deleted.
// +kubebuilder:validation:Enum=Orphan;Delete
type DeletionPolicy string

const (
	// DeletionOrphan leaves the cloud resource in place. It is the default,
	// because a cluster reconciles its own resources: pruning its Cluster
	// from git must not delete the cluster it is running on.
	DeletionOrphan DeletionPolicy = "Orphan"
	// DeletionDelete deletes the cloud resource, and waits until it is gone
	// before the object's finalizer is removed.
	DeletionDelete DeletionPolicy = "Delete"
)

// Condition types every managed resource reports.
const (
	// ConditionReady is True when the cloud resource exists, matches the
	// spec and is usable.
	ConditionReady = "Ready"
	// ConditionSynced is True when the last reconcile reached the cloud API
	// without an error. It is False, with the error as its message, when
	// it did not.
	ConditionSynced = "Synced"
	// ConditionAgentCertificateReady is on a Seed: False while renewing
	// the workload argocd-agent's client certificate is failing.
	ConditionAgentCertificateReady = "AgentCertificateReady"
	// ConditionBackedUp is on a self-managed Cluster with a backup: False
	// when the latest snapshot that reached every target is older than
	// twice the schedule, or there's none.
	ConditionBackedUp = "BackedUp"
	// ConditionCertificatesValid is on a self-managed Cluster: False when a
	// node's earliest certificate runs out within half of
	// spec.selfManaged.certificates.renewBefore, or no node has said when
	// its certificates run out.
	ConditionCertificatesValid = "CertificatesValid"
	// ConditionUpgraded is on a self-managed Cluster with a release: True
	// once every node runs it, False while it's rolled out, or when the
	// rollout is refused or stopped, with the reason.
	ConditionUpgraded = "Upgraded"
	// ConditionStorageReady is on a self-managed Cluster with a
	// storageNetwork: True once its NetworkAttachmentDefinition, and with
	// rook its CephCluster, are applied; False, with the reason, when
	// they can't be, such as before Rook's CRDs are installed.
	ConditionStorageReady = "StorageReady"
	// ConditionLoadBalancerReady is on a self-managed Cluster with a
	// loadBalancer: True once the pool of its Services' addresses, and
	// their announcement, are applied; False, with the reason, when they
	// can't be, such as before Cilium's CRDs are installed.
	ConditionLoadBalancerReady = "LoadBalancerReady"
)

// Labels and tags crucible puts on what it creates.
const (
	// TagManagedBy marks a cloud resource as crucible's. Observe only adopts
	// an existing resource that carries it, so crucible never takes over a
	// resource someone else made by accident of naming.
	TagManagedBy = "crucible.hyperspike.io/managed-by"
	// TagCluster names the crucible Cluster a cloud resource belongs to.
	TagCluster = "crucible.hyperspike.io/cluster"
	// TagResource is the kind and name of the object that owns a cloud
	// resource, such as "Network/main".
	TagResource = "crucible.hyperspike.io/resource"
	// LabelNodePool is on a bare metal node: the NodePool it belongs to.
	// On a cloud the pool is the cloud's; on bare metal it's the nodes
	// with this label, which their machine configs give them.
	LabelNodePool = "crucible.hyperspike.io/node-pool"
)

// Finalizer holds a managed object until its DeletionPolicy is carried out.
const Finalizer = "crucible.hyperspike.io/finalizer"

// LocalReference names an object in the same namespace.
type LocalReference struct {
	// name of the object.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}

// SecretKeyReference names one key of a Secret.
type SecretKeyReference struct {
	// namespace of the Secret.
	// +kubebuilder:validation:MinLength=1
	// +required
	Namespace string `json:"namespace"`
	// name of the Secret.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
	// key in the Secret's data.
	// +kubebuilder:validation:MinLength=1
	// +required
	Key string `json:"key"`
}

// LocalSecretKeyReference names one key of a Secret in the same
// namespace.
type LocalSecretKeyReference struct {
	// name of the Secret.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
	// key in the Secret's data.
	// +kubebuilder:validation:MinLength=1
	// +required
	Key string `json:"key"`
}

// ManagedSpec is the part of the spec every cloud-backed kind shares.
type ManagedSpec struct {
	// providerConfigRef names the ProviderConfig whose cloud and
	// credentials this resource is created with. Every kind needs one,
	// apart from a self-managed Cluster on bare metal, which has no cloud.
	// +optional
	ProviderConfigRef LocalReference `json:"providerConfigRef,omitzero"`

	// region overrides the ProviderConfig's default region.
	// +optional
	Region string `json:"region,omitempty"`

	// deletionPolicy says whether deleting this object deletes the cloud
	// resource (Delete) or leaves it in place (Orphan, the default).
	// +kubebuilder:default=Orphan
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// ManagedStatus is the part of the status every cloud-backed kind shares.
type ManagedStatus struct {
	// observedGeneration is the generation of the spec last reconciled.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// externalID is the cloud's identifier for the resource, such as a VPC
	// ID or an EKS cluster ARN. It is recorded once the resource is created
	// or adopted.
	// +optional
	ExternalID string `json:"externalID,omitempty"`

	// conditions: Ready and Synced.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// ServiceAccountReference names a Kubernetes ServiceAccount.
type ServiceAccountReference struct {
	// namespace of the ServiceAccount.
	// +kubebuilder:validation:MinLength=1
	// +required
	Namespace string `json:"namespace"`
	// name of the ServiceAccount.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}
