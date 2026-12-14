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
