package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// AWSBuiltinPolicy names a policy crucible writes for a well-known
// component, scoped to the Identity's cluster.
// +kubebuilder:validation:Enum=Karpenter;CiliumENI
type AWSBuiltinPolicy string

const (
	// AWSPolicyKarpenter is Karpenter's controller policy: launching and
	// terminating nodes tagged for the cluster, managing their instance
	// profiles, passing the cluster's Karpenter node role, and reading the
	// interruption queue.
	AWSPolicyKarpenter AWSBuiltinPolicy = "Karpenter"
	// AWSPolicyCiliumENI is cilium-operator's policy in ENI mode: creating,
	// attaching and deleting the network interfaces pods take their
	// addresses from, and assigning those addresses, on the cluster's
	// instances.
	AWSPolicyCiliumENI AWSBuiltinPolicy = "CiliumENI"
)

// AWSIdentity is the IAM side of an Identity on AWS. crucible creates an
// IAM role that only EKS Pod Identity can assume, and associates it with
// the ServiceAccount.
type AWSIdentity struct {
	// builtinPolicies are policies crucible writes and keeps current,
	// scoped to this Identity's cluster.
	// +listType=set
	// +optional
	BuiltinPolicies []AWSBuiltinPolicy `json:"builtinPolicies,omitempty"`

	// policyARNs are managed policies attached to the role.
	// +listType=set
	// +optional
	PolicyARNs []string `json:"policyARNs,omitempty"`

	// inlinePolicy is an IAM policy document attached to the role.
	// +optional
	InlinePolicy string `json:"inlinePolicy,omitempty"`
}

// GCPIdentity is the IAM side of an Identity on Google Cloud. By default
// crucible grants the roles on the project directly to the
// ServiceAccount's principal in Workload Identity Federation for GKE, with
// no Google service account to impersonate and no ServiceAccount
// annotation. With googleServiceAccount, the roles go to a Google service
// account that the ServiceAccount impersonates instead.
type GCPIdentity struct {
	// roles granted on the project to the ServiceAccount's principal, such
	// as roles/storage.objectViewer or projects/PROJECT/roles/custom, or to
	// its Google service account with googleServiceAccount. crucible owns
	// that member's unconditional project bindings: a role granted to it
	// by hand is removed on the next reconcile.
	// +listType=set
	// +optional
	Roles []string `json:"roles,omitempty"`

	// googleServiceAccount, when true, makes a Google service account for
	// the Identity and grants roles to it rather than to the
	// ServiceAccount's principal. The principal gets
	// roles/iam.workloadIdentityUser on that account alone, and the
	// ServiceAccount is annotated iam.gke.io/gcp-service-account, so its
	// pods get the Google service account's credentials. Use it for the
	// few Google APIs that don't accept federated principals. Turning it
	// off deletes the account and grants the roles to the principal again.
	// +optional
	GoogleServiceAccount bool `json:"googleServiceAccount,omitempty"`
}

// AzureRoleAssignment grants a role at a scope.
type AzureRoleAssignment struct {
	// role is the role definition's name, such as "DNS Zone Contributor",
	// its ID (a GUID), or its full resource ID.
	// +kubebuilder:validation:MinLength=1
	// +required
	Role string `json:"role"`
	// scope is the resource ID the role applies to, such as a DNS zone's.
	// Empty means the ProviderConfig's resource group.
	// +optional
	Scope string `json:"scope,omitempty"`
}

// AzureIdentity is the Entra side of an Identity on Azure. crucible
// creates a user-assigned managed identity, federates it with the
// cluster's OIDC issuer for the ServiceAccount, and grants it the role
// assignments.
type AzureIdentity struct {
	// roleAssignments granted to the managed identity. crucible owns the
	// identity's role assignments in the subscription: one made by hand
	// is removed on the next reconcile.
	// +listType=atomic
	// +optional
	RoleAssignments []AzureRoleAssignment `json:"roleAssignments,omitempty"`
}

// IdentitySpec binds a cloud identity to a Kubernetes ServiceAccount.
// +kubebuilder:validation:XValidation:rule="has(self.providerConfigRef)",message="providerConfigRef is required"
type IdentitySpec struct {
	ManagedSpec `json:",inline"`

	// clusterRef names the Cluster whose ServiceAccount is bound.
	// +required
	ClusterRef LocalReference `json:"clusterRef"`

	// serviceAccount the cloud identity is bound to.
	// +required
	ServiceAccount ServiceAccountReference `json:"serviceAccount"`

	// aws permissions, for an AWS Cluster.
	// +optional
	AWS *AWSIdentity `json:"aws,omitempty"`

	// gcp permissions, for a GCP Cluster.
	// +optional
	GCP *GCPIdentity `json:"gcp,omitempty"`

	// azure permissions, for an Azure Cluster.
	// +optional
	Azure *AzureIdentity `json:"azure,omitempty"`
}

// IdentityStatus defines the observed state of Identity.
type IdentityStatus struct {
	ManagedStatus `json:",inline"`

	// principal is the cloud identity: a role ARN, a Workload Identity
	// principal (principal://iam.googleapis.com/...), a Google service
	// account's email, or a managed identity's client ID.
	// +optional
	Principal string `json:"principal,omitempty"`

	// serviceAccountAnnotations are what the ServiceAccount must carry for
	// its pods to use this identity, such as Azure workload identity's
	// client ID or the Google service account GKE's metadata server
	// impersonates. crucible adds them to the ServiceAccount once it exists.
	// +optional
	ServiceAccountAnnotations map[string]string `json:"serviceAccountAnnotations,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.clusterRef.name`
// +kubebuilder:printcolumn:name="Service Account",type=string,JSONPath=`.spec.serviceAccount.name`
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=="Ready")].status`

// Identity is a cloud identity bound to a ServiceAccount in a Cluster:
// an IAM role through EKS Pod Identity, project roles granted to the
// ServiceAccount's principal through Workload Identity Federation for
// GKE, or an Azure managed identity through a federated credential.
// crucible-operator and Karpenter run with these.
// DigitalOcean has no workload identity, and reports the Identity as
// unsupported.
type Identity struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of Identity
	// +required
	Spec IdentitySpec `json:"spec"`

	// status defines the observed state of Identity
	// +optional
	Status IdentityStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// IdentityList contains a list of Identity
type IdentityList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Identity `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Identity{}, &IdentityList{})
		return nil
	})
}
