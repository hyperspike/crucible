package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// NetworkSpec defines the private network a cluster runs in: a VPC on
// AWS, GCP and DigitalOcean, a virtual network on Azure.
// +kubebuilder:validation:XValidation:rule="has(self.providerConfigRef)",message="providerConfigRef is required"
type NetworkSpec struct {
	ManagedSpec `json:",inline"`

	// cidr is the network's IPv4 range.
	// +kubebuilder:default="10.0.0.0/16"
	// +optional
	CIDR string `json:"cidr,omitempty"`

	// zones to spread subnets across. Empty lets the provider choose: three
	// zones where the region has them. Ignored by providers whose subnets
	// are regional (GCP, Azure, DigitalOcean).
	// +kubebuilder:validation:MaxItems=6
	// +listType=set
	// +optional
	Zones []string `json:"zones,omitempty"`
}

// NetworkStatus defines the observed state of Network.
type NetworkStatus struct {
	ManagedStatus `json:",inline"`

	// subnetIDs are the cloud IDs of the subnets crucible created.
	// +listType=atomic
	// +optional
	SubnetIDs []string `json:"subnetIDs,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="CIDR",type=string,JSONPath=`.spec.cidr`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="External ID",type=string,JSONPath=`.status.externalID`

// Network is the private network a Cluster runs in.
type Network struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of Network
	// +required
	Spec NetworkSpec `json:"spec"`

	// status defines the observed state of Network
	// +optional
	Status NetworkStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// NetworkList contains a list of Network
type NetworkList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Network `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Network{}, &NetworkList{})
		return nil
	})
}
