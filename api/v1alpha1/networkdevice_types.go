package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// NetworkPlatform is the system a network device runs.
// +kubebuilder:validation:Enum=RouterOS
type NetworkPlatform string

const (
	// PlatformRouterOS is MikroTik RouterOS v7.
	PlatformRouterOS NetworkPlatform = "RouterOS"
)

// NetworkDeviceMode says whether crucible changes a device itself.
// +kubebuilder:validation:Enum=Render;Apply
type NetworkDeviceMode string

const (
	// ModeRender writes the changes as a script, for an administrator to
	// run. crucible needs no credentials for the device.
	ModeRender NetworkDeviceMode = "Render"
	// ModeApply makes the changes on the device. A device's credentials can
	// change all of it, not only this cluster's entries.
	ModeApply NetworkDeviceMode = "Apply"
)

// NetworkDeviceDHCP is what the device's DHCP server does for the cluster.
type NetworkDeviceDHCP struct {
	// server is the name of the device's DHCP server on the nodes' network.
	// Each node gets a static lease there, for the NIC with its address.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][-A-Za-z0-9_.]*$`
	// +required
	Server string `json:"server"`

	// pool is that server's address pool, which machines nobody knows get
	// their addresses from. Empty is looked up on the device, or in Render
	// mode, by the script.
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9][-A-Za-z0-9_.]*$`
	// +optional
	Pool string `json:"pool,omitempty"`

	// bootServer is where the installer is served, such as http://10.0.0.5.
	// Machines that ask for UEFI HTTP Boot are sent there. Without it, the
	// device sends no boot options. Only one cluster on a DHCP server should
	// set it: the device answers with the first that matches.
	// +kubebuilder:validation:Pattern=`^https?://[^'"\\$ ;{}\[\]]+$`
	// +optional
	BootServer string `json:"bootServer,omitempty"`
}

// NetworkDeviceDNS is what the device's DNS server answers for the cluster.
// +kubebuilder:validation:XValidation:rule="has(self.apiName) == has(self.apiAddress)",message="apiName and apiAddress go together"
type NetworkDeviceDNS struct {
	// domain is the site's. Each node is <node name>.<domain>.
	// +kubebuilder:validation:Pattern=`^([a-z0-9]([-a-z0-9]*[a-z0-9])?\.)*[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=253
	// +required
	Domain string `json:"domain"`

	// apiName is the API server's name under domain, for people and programs
	// outside the cluster. Needs apiAddress.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=63
	// +optional
	APIName string `json:"apiName,omitempty"`

	// apiAddress is the API server's address that apiName is for, the one
	// people use, which BGP announces.
	// +kubebuilder:validation:Format=ipv4
	// +optional
	APIAddress string `json:"apiAddress,omitempty"`

	// ttl is the records' time to live, as RouterOS writes it.
	// +kubebuilder:validation:Pattern=`^([0-9]+[wdhms])+$`
	// +kubebuilder:default="5m"
	// +optional
	TTL string `json:"ttl,omitempty"`
}

// NetworkDeviceSpec is a site's network device, and what this cluster needs
// of it.
// +kubebuilder:validation:XValidation:rule="has(self.dhcp) || has(self.dns)",message="a NetworkDevice needs dhcp, dns or both"
// +kubebuilder:validation:XValidation:rule="self.mode != 'Apply' || (has(self.address) && has(self.credentialsSecretRef))",message="Apply needs address and credentialsSecretRef"
type NetworkDeviceSpec struct {
	// platform is the system the device runs.
	// +required
	Platform NetworkPlatform `json:"platform"`

	// clusterRef names the crucible Cluster whose entries these are. Its name
	// is in the tags of every entry on the device, which is how crucible finds
	// them: the entries `crucible site routeros` wrote for this cluster are
	// taken over.
	// +required
	ClusterRef LocalReference `json:"clusterRef"`

	// address is the device's REST API, such as https://10.0.0.1. Only
	// https: the credentials go in every request.
	// +kubebuilder:validation:Pattern=`^https://[^/?#]+$`
	// +optional
	Address string `json:"address,omitempty"`

	// certificateSHA256 pins the device's TLS certificate, by the SHA-256 of
	// its DER, in hex. Routers mostly have one of their own making. Without
	// it, the certificate must be from a CA the operator trusts.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +optional
	CertificateSHA256 string `json:"certificateSHA256,omitempty"`

	// credentialsSecretRef names a Secret of type kubernetes.io/basic-auth
	// with this cluster's own user on the device, so that the device's log
	// says which cluster changed what, and one can be shut out alone.
	// +optional
	CredentialsSecretRef *LocalReference `json:"credentialsSecretRef,omitempty"`

	// mode is Render, the default, to write the changes as a script into a
	// ConfigMap for an administrator to run, or Apply, to make them.
	// +kubebuilder:default=Render
	// +optional
	Mode NetworkDeviceMode `json:"mode,omitempty"`

	// dhcp is what the device's DHCP server does for the cluster.
	// +optional
	DHCP *NetworkDeviceDHCP `json:"dhcp,omitempty"`

	// dns is what the device's DNS server answers for the cluster.
	// +optional
	DNS *NetworkDeviceDNS `json:"dns,omitempty"`

	// deletionPolicy says whether deleting this object removes the cluster's
	// entries from the device (Delete) or leaves them (Orphan, the default).
	// In Render mode, Delete leaves a script that removes them.
	// +kubebuilder:default=Orphan
	// +optional
	DeletionPolicy DeletionPolicy `json:"deletionPolicy,omitempty"`
}

// NetworkDeviceStatus is what crucible last did on the device.
type NetworkDeviceStatus struct {
	// observedGeneration is the generation of the spec last reconciled.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// version is the device's system version, in Apply mode.
	// +optional
	Version string `json:"version,omitempty"`

	// renderedRef names the ConfigMap with the script, in Render mode.
	// +optional
	RenderedRef *LocalReference `json:"renderedRef,omitempty"`

	// leases is how many nodes have a static lease, and a record.
	// +optional
	Leases int32 `json:"leases,omitempty"`

	// conditions: Ready and Synced.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Platform",type=string,JSONPath=`.spec.platform`
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Leases",type=integer,JSONPath=`.status.leases`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// NetworkDevice is a router a cluster's nodes depend on, which several
// clusters may share. The cluster's operator keeps the device's DHCP leases,
// boot options and DNS records for the cluster's nodes, and touches no entry
// without the cluster's tags. See docs/self-managed.md, "Network devices".
type NetworkDevice struct {
	metav1.TypeMeta `json:",inline"`
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec NetworkDeviceSpec `json:"spec"`

	// +optional
	Status NetworkDeviceStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// NetworkDeviceList is a list of NetworkDevices.
type NetworkDeviceList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []NetworkDevice `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &NetworkDevice{}, &NetworkDeviceList{})
		return nil
	})
}
