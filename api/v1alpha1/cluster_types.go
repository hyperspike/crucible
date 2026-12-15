package v1alpha1

import (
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

	// networkRef names the Network the cluster runs in.
	// +required
	NetworkRef LocalReference `json:"networkRef"`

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

	// azure settings, for a Cluster on Azure.
	// +optional
	Azure *AzureCluster `json:"azure,omitempty"`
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
