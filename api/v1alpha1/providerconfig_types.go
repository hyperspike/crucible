package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// CredentialSource says where crucible gets cloud credentials from.
// +kubebuilder:validation:Enum=WorkloadIdentity;Secret;Environment
type CredentialSource string

const (
	// CredentialsWorkloadIdentity uses the identity bound to crucible's
	// ServiceAccount: EKS Pod Identity, GKE Workload Identity or Azure
	// Workload Identity. It is what a cluster uses once it manages itself.
	CredentialsWorkloadIdentity CredentialSource = "WorkloadIdentity"
	// CredentialsSecret reads an API token from a Secret. DigitalOcean has
	// no workload identity, so it uses this: the seed writes the cluster's
	// own token there.
	CredentialsSecret CredentialSource = "Secret"
	// CredentialsEnvironment uses the SDK's default chain: environment
	// variables, a CLI profile, or a function's execution role. The
	// bootstrap CLI and seeds use it.
	CredentialsEnvironment CredentialSource = "Environment"
)

// Credentials says how to authenticate to the cloud.
// +kubebuilder:validation:XValidation:rule="self.source != 'Secret' || has(self.secretRef)",message="secretRef is required when source is Secret"
type Credentials struct {
	// source of the credentials.
	// +kubebuilder:default=WorkloadIdentity
	// +optional
	Source CredentialSource `json:"source,omitempty"`

	// secretRef is the Secret key holding an API token, when source is
	// Secret.
	// +optional
	SecretRef *SecretKeyReference `json:"secretRef,omitempty"`
}

// AWSConfig holds AWS-specific settings.
type AWSConfig struct {
	// accountID the resources are created in. crucible refuses to act if
	// the credentials belong to another account.
	// +kubebuilder:validation:Pattern=`^[0-9]{12}$`
	// +required
	AccountID string `json:"accountID"`
}

// GCPConfig holds Google Cloud-specific settings.
type GCPConfig struct {
	// project ID the resources are created in.
	// +kubebuilder:validation:MinLength=1
	// +required
	Project string `json:"project"`
}

// AzureConfig holds Azure-specific settings.
type AzureConfig struct {
	// subscriptionID the resources are created in.
	// +kubebuilder:validation:MinLength=1
	// +required
	SubscriptionID string `json:"subscriptionID"`
	// tenantID of the subscription.
	// +kubebuilder:validation:MinLength=1
	// +required
	TenantID string `json:"tenantID"`
	// resourceGroup the resources are created in. crucible creates it if
	// it does not exist.
	// +kubebuilder:validation:MinLength=1
	// +required
	ResourceGroup string `json:"resourceGroup"`
}

// DigitalOceanConfig holds DigitalOcean-specific settings.
type DigitalOceanConfig struct {
	// project is the DigitalOcean project, by name or ID, that crucible
	// puts its DOKS clusters, NAT gateways and seed Droplets in. It must
	// already exist. Unset, they land in the team's default project.
	// +kubebuilder:validation:MinLength=1
	// +optional
	Project string `json:"project,omitempty"`
}

// ProviderConfigSpec defines a cloud account and how to reach it.
// +kubebuilder:validation:XValidation:rule="self.provider != 'AWS' || has(self.aws)",message="aws is required for provider AWS"
// +kubebuilder:validation:XValidation:rule="self.provider != 'GCP' || has(self.gcp)",message="gcp is required for provider GCP"
// +kubebuilder:validation:XValidation:rule="self.provider != 'Azure' || has(self.azure)",message="azure is required for provider Azure"
// +kubebuilder:validation:XValidation:rule="self.provider != 'DigitalOcean' || (has(self.credentials) && self.credentials.source != 'WorkloadIdentity')",message="DigitalOcean has no workload identity: set credentials.source to Secret"
type ProviderConfigSpec struct {
	// provider is the cloud.
	// +required
	Provider ProviderName `json:"provider"`

	// region is the default region for resources that use this config.
	// +kubebuilder:validation:MinLength=1
	// +required
	Region string `json:"region"`

	// credentials says how to authenticate.
	// +optional
	Credentials Credentials `json:"credentials,omitzero"`

	// aws settings, required when provider is AWS.
	// +optional
	AWS *AWSConfig `json:"aws,omitempty"`

	// gcp settings, required when provider is GCP.
	// +optional
	GCP *GCPConfig `json:"gcp,omitempty"`

	// azure settings, required when provider is Azure.
	// +optional
	Azure *AzureConfig `json:"azure,omitempty"`

	// digitalOcean settings, for provider DigitalOcean.
	// +optional
	DigitalOcean *DigitalOceanConfig `json:"digitalOcean,omitempty"`
}

// ProviderConfigStatus defines the observed state of ProviderConfig.
type ProviderConfigStatus struct {
	// conditions: Ready is True when the credentials resolve.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Cluster,shortName=pc
// +kubebuilder:printcolumn:name="Provider",type=string,JSONPath=`.spec.provider`
// +kubebuilder:printcolumn:name="Region",type=string,JSONPath=`.spec.region`
// +kubebuilder:printcolumn:name="Credentials",type=string,JSONPath=`.spec.credentials.source`

// ProviderConfig is a cloud account crucible creates resources in, and
// the credentials it uses there. It is cluster-scoped: every managed
// resource names one with spec.providerConfigRef.
type ProviderConfig struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the cloud account
	// +required
	Spec ProviderConfigSpec `json:"spec"`

	// status defines the observed state of ProviderConfig
	// +optional
	Status ProviderConfigStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// ProviderConfigList contains a list of ProviderConfig
type ProviderConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []ProviderConfig `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &ProviderConfig{}, &ProviderConfigList{})
		return nil
	})
}
