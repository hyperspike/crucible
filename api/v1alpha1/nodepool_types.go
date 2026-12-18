package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// NodePoolSpec defines a provider-managed group of nodes.
//
// A NodePool is meant for the system nodes that run crucible, Argo CD and
// Karpenter. Workload nodes belong to Karpenter (or the provider's
// autoscaler), so crucible and Karpenter never manage the same nodes.
// +kubebuilder:validation:XValidation:rule="self.minSize <= self.maxSize",message="minSize must not exceed maxSize"
// +kubebuilder:validation:XValidation:rule="has(self.providerConfigRef)",message="providerConfigRef is required"
type NodePoolSpec struct {
	ManagedSpec `json:",inline"`

	// clusterRef names the Cluster the pool belongs to.
	// +required
	ClusterRef LocalReference `json:"clusterRef"`

	// instanceType is the provider's machine type, such as "m7g.large",
	// "e2-standard-4" or "s-4vcpu-8gb".
	// +kubebuilder:validation:MinLength=1
	// +required
	InstanceType string `json:"instanceType"`

	// minSize is the fewest nodes the pool scales to.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:default=2
	// +optional
	MinSize int32 `json:"minSize"`

	// maxSize is the most nodes the pool scales to.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=3
	// +optional
	MaxSize int32 `json:"maxSize"`

	// labels are added to every node in the pool.
	// +optional
	Labels map[string]string `json:"labels,omitempty"`
}

// NodePoolStatus defines the observed state of NodePool.
type NodePoolStatus struct {
	ManagedStatus `json:",inline"`

	// nodes is how many nodes the provider reports in the pool.
	// +optional
	Nodes int32 `json:"nodes,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterRef.name`
// +kubebuilder:printcolumn:name="Type",type=string,JSONPath=`.spec.instanceType`
// +kubebuilder:printcolumn:name="Nodes",type=integer,JSONPath=`.status.nodes`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// NodePool is a provider-managed group of system nodes.
type NodePool struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of NodePool
	// +required
	Spec NodePoolSpec `json:"spec"`

	// status defines the observed state of NodePool
	// +optional
	Status NodePoolStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// NodePoolList contains a list of NodePool
type NodePoolList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []NodePool `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &NodePool{}, &NodePoolList{})
		return nil
	})
}
