package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// TPMCertificate says what is known of a machine's TPM from its maker's
// certificate.
// +kubebuilder:validation:Enum=Verified;Unverified;Missing
type TPMCertificate string

const (
	// TPMVerified: a maker the site trusts certified the TPM's key.
	TPMVerified TPMCertificate = "Verified"
	// TPMUnverified: there is a certificate, but it isn't for this key, or
	// not from a maker the site trusts.
	TPMUnverified TPMCertificate = "Unverified"
	// TPMMissing: the TPM has no certificate, as in most virtual machines.
	TPMMissing TPMCertificate = "Missing"
)

// MachineSpec is what the site decided about a machine.
type MachineSpec struct {
	// accepted makes the machine one of the site's: once its TPM has proved
	// what it booted, it gets a token to join this cluster with. Check that
	// the machine is yours first, by its serial number for example.
	// +optional
	Accepted bool `json:"accepted,omitempty"`

	// acceptWithoutCertificate accepts the machine even though its TPM's
	// certificate isn't Verified. A program can then pretend to be a TPM, and
	// to have booted whatever it likes, so set it only for a machine whose ID
	// you got from the machine itself.
	// +optional
	AcceptWithoutCertificate bool `json:"acceptWithoutCertificate,omitempty"`

	// varKey gives the machine the key of a /var that another machine made,
	// for a disk that outlived its machine's TPM. `crucible recovery transfer`
	// makes it. It's encrypted to this machine's TPM, which decrypts it
	// whatever OS is running. So remove it once the node has started: until
	// then, whoever can read it and has the machine can get the disk's key.
	// +kubebuilder:validation:MaxLength=5464
	// +optional
	VarKey []byte `json:"varKey,omitempty"`

	// reinstall has the machine's OS written again the next time it boots the
	// installer, and takes its newest machine config. /var is kept. It's done
	// once for each value, so use a new one, such as the time, to do it again.
	// Without it the installer leaves a machine that has a node on it alone,
	// unless that node's OS is damaged.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:Pattern=`^[A-Za-z0-9.:_-]*$`
	// +optional
	Reinstall string `json:"reinstall,omitempty"`
}

// MachineStatus is what the machine said of itself. Only what's in certificate
// and certificateIssuer is proved: the rest is the word of the software that
// ran on it.
type MachineStatus struct {
	// certificate says whether a maker vouches for the machine's TPM.
	// +optional
	Certificate TPMCertificate `json:"certificate,omitempty"`

	// certificateIssuer is who issued the TPM's certificate, if it's Verified.
	// +optional
	CertificateIssuer string `json:"certificateIssuer,omitempty"`

	// manufacturer of the machine, as its firmware has it.
	// +optional
	Manufacturer string `json:"manufacturer,omitempty"`

	// model of the machine, as its firmware has it.
	// +optional
	Model string `json:"model,omitempty"`

	// serial number of the machine, as its firmware has it.
	// +optional
	Serial string `json:"serial,omitempty"`

	// macs are the addresses of the machine's network cards.
	// +listType=atomic
	// +optional
	MACs []string `json:"macs,omitempty"`

	// endorsementKey is the TPM's endorsement key, a TPMT_PUBLIC. The
	// machine's name is its SHA-256.
	// +optional
	EndorsementKey []byte `json:"endorsementKey,omitempty"`

	// endorsementCertificate is the TPM maker's certificate for that key, in
	// DER, if the TPM has one.
	// +optional
	EndorsementCertificate []byte `json:"endorsementCertificate,omitempty"`

	// attestationKey is the key the TPM attests with, a TPMT_PUBLIC.
	// +optional
	AttestationKey []byte `json:"attestationKey,omitempty"`

	// recoveryRecord is what the site's recovery key needs to open the /var on
	// the machine's disk. It's no secret. If the disk came from another
	// machine, `crucible recovery transfer` makes varKey from it.
	// +optional
	RecoveryRecord []byte `json:"recoveryRecord,omitempty"`

	// lastAnnounced is when the machine last booted the installer.
	// +optional
	LastAnnounced *metav1.Time `json:"lastAnnounced,omitempty"`

	// lastAttested is when the machine last attested and got what it asked
	// for, such as a token to join with.
	// +optional
	LastAttested *metav1.Time `json:"lastAttested,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:validation:XValidation:rule="self.metadata.name.matches('^[0-9a-f]{64}$')",message="a Machine's name is its ID, the SHA-256 of its TPM's endorsement key in lower-case hex"
// +kubebuilder:printcolumn:name="Accepted",type=boolean,JSONPath=`.spec.accepted`
// +kubebuilder:printcolumn:name="TPM",type=string,JSONPath=`.status.certificate`
// +kubebuilder:printcolumn:name="Model",type=string,JSONPath=`.status.model`
// +kubebuilder:printcolumn:name="Serial",type=string,JSONPath=`.status.serial`
// +kubebuilder:printcolumn:name="Attested",type=date,JSONPath=`.status.lastAttested`

// Machine is a bare metal machine at the cluster's site. The boot server makes
// one for each machine that boots the installer, named after its TPM, and the
// machine gets nothing until someone accepts it. Deleting a Machine, or no
// longer accepting it, doesn't remove a node that has already joined.
type Machine struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec is what the site decided about the machine
	// +optional
	Spec MachineSpec `json:"spec,omitzero"`

	// status is what the machine said of itself
	// +optional
	Status MachineStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// MachineList contains a list of Machine
type MachineList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Machine `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &Machine{}, &MachineList{})
		return nil
	})
}
