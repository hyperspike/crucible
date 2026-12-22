package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// SeedMethod says how a seed runs in the workload's cloud account.
// +kubebuilder:validation:Enum=Function;Instance
type SeedMethod string

const (
	// SeedFunction invokes a seed function already installed in the
	// workload account (AWS Lambda, Cloud Run job, Azure Container Apps
	// job). The hub needs permission to invoke it and nothing else: the
	// function's own role holds the rights to create the cluster.
	SeedFunction SeedMethod = "Function"
	// SeedInstance launches a short-lived VM from the crucible seed image
	// (an AMI on AWS, a Droplet image on DigitalOcean), which runs the
	// seed and is deleted. It is the only method on DigitalOcean. On GCP
	// the hub starts the seed instance `crucible account init` made,
	// which runs the seed and powers off.
	SeedInstance SeedMethod = "Instance"
)

// SeedPhase is where a Seed is in its life.
// +kubebuilder:validation:Enum=Pending;Launched;Joined;Complete;Renewing;Failed
type SeedPhase string

const (
	// SeedPending: the hub has not launched the seed yet.
	SeedPending SeedPhase = "Pending"
	// SeedLaunched: the seed is running in the workload account.
	SeedLaunched SeedPhase = "Launched"
	// SeedJoined: the workload cluster's argocd-agent connected to the
	// hub's principal.
	SeedJoined SeedPhase = "Joined"
	// SeedComplete: the workload cluster's own crucible-operator reports
	// its Cluster Ready, and the seed's cloud resources are cleaned up.
	SeedComplete SeedPhase = "Complete"
	// SeedRenewing: the workload is Complete, and the hub has launched the
	// seed again to renew its argocd-agent's client certificate. Nothing
	// else in the workload changes; the seed returns to Complete either
	// way.
	SeedRenewing SeedPhase = "Renewing"
	// SeedFailed: the seed reported an error. The message is in the Ready
	// condition.
	SeedFailed SeedPhase = "Failed"
)

// SeedSpec defines a one-shot bootstrap of a workload cluster.
// +kubebuilder:validation:XValidation:rule="self.method != 'Function' || has(self.function)",message="function is required for method Function"
// +kubebuilder:validation:XValidation:rule="self.method != 'Instance' || has(self.image)",message="image is required for method Instance"
// +kubebuilder:validation:XValidation:rule="self.method != 'Function' || has(self.publicKey)",message="publicKey is required for method Function"
type SeedSpec struct {
	// providerConfigRef names the ProviderConfig the hub launches the seed
	// with. Its credentials should allow launching the seed and nothing
	// more.
	// +required
	ProviderConfigRef LocalReference `json:"providerConfigRef"`

	// method is how the seed runs.
	// +kubebuilder:default=Function
	// +optional
	Method SeedMethod `json:"method,omitempty"`

	// function is the seed function, for method Function: a Lambda
	// function's name or ARN on AWS, a Cloud Run job's name or full name
	// (projects/<project>/locations/<region>/jobs/<job>) on GCP, or a
	// Container Apps job's name or resource ID on Azure. A name alone is
	// in the ProviderConfig's region, or on Azure its resource group.
	// +optional
	Function string `json:"function,omitempty"`

	// image is the seed VM image, for method Instance: an AMI ID on AWS, or
	// on DigitalOcean a custom image's or snapshot's numeric ID, or an
	// image slug. On GCP it is the seed instance `crucible account init
	// gcp --instance-zone` made, zones/<zone>/instances/<name> or
	// projects/<project>/zones/<zone>/instances/<name>: its image is fixed
	// there, out of the hub's reach.
	// +optional
	Image string `json:"image,omitempty"`

	// publicKey is the seed's public key, as `crucible account init` or
	// `crucible keygen` prints it (crucible-seed-public-1:...). The hub
	// seals the private key of the workload's argocd-agent client
	// certificate to it, so the key never crosses the cloud's invoke API
	// in the clear: only the seed, which holds the matching private key,
	// can open it. It is required for method Function. Without it, as on
	// a DigitalOcean seed Droplet, whose user data the hub's own token can
	// read anyway, the key is passed as it is.
	// +kubebuilder:validation:Pattern=`^crucible-seed-public-1:[A-Za-z0-9_-]+$`
	// +optional
	PublicKey string `json:"publicKey,omitempty"`

	// clusterToken names a key of a Secret, in the Seed's namespace,
	// holding the new cluster's own API token. It is required when the
	// cluster's ProviderConfig takes its credentials from a Secret
	// (DigitalOcean): the seed writes the token to the new cluster as that
	// Secret, for the cluster's crucible-operator. Make it a token for this
	// cluster alone, never the one the hub launches seeds with, so it can
	// be revoked without breaking anything else.
	// +optional
	ClusterToken *LocalSecretKeyReference `json:"clusterToken,omitempty"`

	// manifests names a ConfigMap, in the Seed's namespace, holding the
	// workload cluster's own crucible resources: its ProviderConfig,
	// Network, Cluster, NodePools and Identities. The seed creates them in
	// the cloud, then applies them to the new cluster, where its
	// crucible-operator adopts them.
	// +required
	Manifests LocalReference `json:"manifests"`

	// git is the repo the workload cluster's Argo CD pulls its resources
	// from, and the credentials to read it. The seed registers the repo
	// with the new cluster's Argo CD. When the credentials change, the hub
	// launches the seed again to deliver them. Without git, the workload's
	// Argo CD knows no repo until one is added there.
	// +optional
	Git *SeedGit `json:"git,omitempty"`

	// cluster is the name of the Cluster in manifests that the seed
	// bootstraps.
	// +kubebuilder:validation:MinLength=1
	// +required
	Cluster string `json:"cluster"`
}

// SeedGit is a git repo and how to read it.
type SeedGit struct {
	// url of the repo, as the workload cluster reaches it: https, and
	// without credentials.
	// +kubebuilder:validation:MaxLength=2048
	// +kubebuilder:validation:Pattern=`^https://[^\s/@]+/[^\s@]+$`
	// +required
	URL string `json:"url"`

	// credentials names a Secret, in the Seed's namespace, with the keys
	// username and token, as forge-operator writes a User's token. Make it
	// a credential for this cluster alone that can only read its repo: the
	// workload's administrators can read it.
	// +required
	Credentials LocalReference `json:"credentials"`

	// ca names a ConfigMap, in the Seed's namespace, whose key ca.crt has
	// the PEM CA certificates of the repo's server, when they aren't
	// publicly trusted.
	// +optional
	CA *LocalReference `json:"ca,omitempty"`
}

// SeedStatus defines the observed state of Seed.
type SeedStatus struct {
	// observedGeneration is the generation of the spec last reconciled.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// phase of the bootstrap.
	// +optional
	Phase SeedPhase `json:"phase,omitempty"`

	// launchID identifies the running seed: the seed function's ARN on
	// AWS, the Cloud Run job execution's full name on GCP, the Container
	// Apps job execution's resource ID on Azure, or an instance's ID (a
	// Droplet's on DigitalOcean).
	// +optional
	LaunchID string `json:"launchID,omitempty"`

	// agentCertificate is the workload argocd-agent's client certificate,
	// as the hub last issued it to a seed that succeeded.
	// +optional
	AgentCertificate *SeedAgentCertificate `json:"agentCertificate,omitempty"`

	// git is the git access the workload's Argo CD was given.
	// +optional
	Git *SeedGitStatus `json:"git,omitempty"`

	// conditions: Ready is True once the phase is Complete, and stays True
	// while the agent's certificate is renewed. AgentCertificateReady is
	// False while a renewal is failing.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// AnnotationRenewAgent on a Complete Seed asks the hub to renew the
// workload agent's certificate now, rather than when it's due: set it to
// a new value, such as the time, each time.
const AnnotationRenewAgent = "crucible.hyperspike.io/renew-agent"

// SeedGitStatus says which git access a seed delivered.
type SeedGitStatus struct {
	// source identifies the spec.git a seed last delivered: its url, and
	// the versions of the Secret and ConfigMap it names. It holds nothing
	// derived from the token. The hub launches the seed again once it
	// differs.
	// +optional
	Source string `json:"source,omitempty"`

	// pendingSource is the source in the running launch. It becomes source
	// once that launch succeeds.
	// +optional
	PendingSource string `json:"pendingSource,omitempty"`
}

// SeedAgentCertificate is the workload argocd-agent's client certificate.
type SeedAgentCertificate struct {
	// notAfter is when the certificate a seed last delivered expires. The
	// hub renews it before then, by launching the seed again.
	// +optional
	NotAfter *metav1.Time `json:"notAfter,omitempty"`

	// pendingNotAfter is when the certificate in the running launch
	// expires. It becomes notAfter once that launch succeeds.
	// +optional
	PendingNotAfter *metav1.Time `json:"pendingNotAfter,omitempty"`

	// renewals counts the certificates issued after the first. Each
	// renewal is a launch of its own, told apart by this count.
	// +optional
	Renewals int32 `json:"renewals,omitempty"`

	// renewRequest is the value of the Seed's
	// crucible.hyperspike.io/renew-agent annotation the last renewal was
	// made for. Setting the annotation to a new value renews the
	// certificate now.
	// +optional
	RenewRequest string `json:"renewRequest,omitempty"`

	// lastAttempt is when the hub last launched a renewal, whether or not
	// it succeeded. A failed renewal is tried again an hour later.
	// +optional
	LastAttempt *metav1.Time `json:"lastAttempt,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Cluster",type=string,JSONPath=`.spec.cluster`
// +kubebuilder:printcolumn:name="Method",type=string,JSONPath=`.spec.method`
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`

// Seed is a hub's request to bootstrap one workload cluster. The hub's
// crucible-operator launches the seed in the workload's cloud account;
// the seed creates the cluster, installs crucible-operator and
// argocd-agent on it, and hands it its own resources. From then on the
// workload cluster reconciles itself, and the hub holds no credentials
// that can change it.
type Seed struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of Seed
	// +required
	Spec SeedSpec `json:"spec"`

	// status defines the observed state of Seed
	// +optional
	Status SeedStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SeedList contains a list of Seed
type SeedList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Seed `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Seed{}, &SeedList{})
		return nil
	})
}
