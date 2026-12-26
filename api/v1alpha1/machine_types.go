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

	// paused keeps the operator from repairing the machine's node, for
	// maintenance. It also forgets the repairs so far, so a machine that was
	// set aside gets another chance once it's no longer paused.
	// +optional
	Paused bool `json:"paused,omitempty"`

	// retired takes the machine out of the cluster for good, such as when it's
	// broken beyond repair, about to be replaced, or stolen. The operator
	// removes its node, and for a control-plane node its etcd member first, so
	// that a replacement can join. That's only done once the node isn't Ready,
	// so turn the machine off first. A retired machine gets nothing from the
	// boot server, and the operator has every key server it knows withdraw it
	// at once, which only a person on each key server can undo: setting this
	// back to false doesn't.
	// +optional
	Retired bool `json:"retired,omitempty"`

	// storageDisks are the machine's disks for Ceph, by a name that doesn't
	// change from boot to boot. With spec.selfManaged.rook on the Cluster,
	// each becomes an OSD once the machine's node has joined. Name only
	// disks Ceph may wipe, never the one the OS is installed on.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:Pattern=`^/dev/disk/by-(id|path)/[^/]+$`
	// +kubebuilder:validation:items:MaxLength=255
	// +listType=set
	// +optional
	StorageDisks []string `json:"storageDisks,omitempty"`

	// bmc is the machine's management controller. With it the operator can
	// repair a node that's off, or that doesn't follow orders.
	// +optional
	BMC *BMC `json:"bmc,omitempty"`

	// release is the kernel digest of the release the boot server's installer
	// writes the next time this machine boots it, from its directory of
	// releases. Unset, it's the boot server's own. The operator sets it as it
	// rolls a release out by reinstalling, so that a node repaired in the
	// middle of a rollout is reinstalled with the release it's meant to have.
	// +kubebuilder:validation:Pattern=`^[0-9a-f]{64}$`
	// +optional
	Release string `json:"release,omitempty"`
}

// BMC is how to reach a machine's management controller, over Redfish.
type BMC struct {
	// address of the BMC, such as https://10.0.0.21.
	// +kubebuilder:validation:MaxLength=255
	// +kubebuilder:validation:Pattern=`^https://[^/?#@\s]+/?$`
	// +required
	Address string `json:"address"`

	// credentialsSecretRef names a Secret of the type kubernetes.io/basic-auth
	// in the Machine's namespace, with the username and password.
	// +required
	CredentialsSecretRef LocalSecretReference `json:"credentialsSecretRef"`

	// certificateSHA256 is the SHA-256 of the BMC's certificate, in hex. Without
	// it the operator keeps to the certificate that it saw first. Set it if the
	// BMC got another one.
	// +kubebuilder:validation:Pattern=`^[0-9a-fA-F]{64}$`
	// +optional
	CertificateSHA256 string `json:"certificateSHA256,omitempty"`

	// serial is the machine's serial number as the BMC has it, if that isn't
	// the one in the status. The operator touches no machine with another.
	// +kubebuilder:validation:MaxLength=128
	// +optional
	Serial string `json:"serial,omitempty"`
}

// LocalSecretReference names a Secret in the same namespace.
type LocalSecretReference struct {
	// name of the Secret.
	// +kubebuilder:validation:MinLength=1
	// +required
	Name string `json:"name"`
}

// BMCStatus is what's remembered of a BMC.
type BMCStatus struct {
	// address that the rest is about.
	Address string `json:"address"`

	// certificateSHA256 is the certificate that it had when the operator first
	// saw it.
	CertificateSHA256 string `json:"certificateSHA256"`
}

// What a node's agent and the operator tell each other, in annotations of the
// Node. A node can read and write only its own.
const (
	// AnnotationMachine is the ID of the machine that the node runs on.
	AnnotationMachine = "crucible.hyperspike.io/machine"
	// AnnotationBoot is the kernel's ID of the node's current boot.
	AnnotationBoot = "crucible.hyperspike.io/boot"
	// AnnotationMayWipe is "true" if the node's machine config lets it be wiped.
	// The installer looks in the config itself, so this only says whether it's
	// worth trying.
	AnnotationMayWipe = "crucible.hyperspike.io/may-wipe"
	// AnnotationReboot orders the node to reboot, if it's the ID of its current
	// boot. So an order is good once.
	AnnotationReboot = "crucible.hyperspike.io/reboot"
	// AnnotationRebootBefore is when that order runs out, in Unix time. A node
	// that was cut off and is back doesn't follow an old one.
	AnnotationRebootBefore = "crucible.hyperspike.io/reboot-before"
	// AnnotationRebootTo is RebootToInstaller if the node is to start the
	// installer, and not itself.
	AnnotationRebootTo = "crucible.hyperspike.io/reboot-to"
	RebootToInstaller  = "installer"
	// AnnotationRemoveMember orders a control-plane node to remove the etcd
	// member of another, retired one, by the other's name. Only control-plane
	// nodes can reach etcd.
	AnnotationRemoveMember = "crucible.hyperspike.io/remove-etcd-member"
	// AnnotationRemoveMemberBefore is when that order runs out, in Unix time.
	AnnotationRemoveMemberBefore = "crucible.hyperspike.io/remove-etcd-member-before"
	// AnnotationRemovedMember is the node's answer: the name of the member that
	// it removed, or found already gone.
	AnnotationRemovedMember = "crucible.hyperspike.io/removed-etcd-member"
	// AnnotationBackup orders a control-plane node to take a snapshot of
	// etcd: a BackupOrder, as JSON.
	AnnotationBackup = "crucible.hyperspike.io/backup"
	// AnnotationBackedUp is the node's answer: a BackupReport, as JSON.
	AnnotationBackedUp = "crucible.hyperspike.io/backed-up"
	// AnnotationCertificatesExpire is every node's report of when the
	// first of its certificates runs out: a CertificatesExpiry, as JSON.
	AnnotationCertificatesExpire = "crucible.hyperspike.io/certificates-expire"
	// AnnotationRenewCertificates orders a control-plane node to renew
	// kubeadm's certificates: a CertificateRenewalOrder, as JSON.
	AnnotationRenewCertificates = "crucible.hyperspike.io/renew-certificates"
	// AnnotationRenewedCertificates is the node's answer: a
	// CertificateRenewalReport, as JSON.
	AnnotationRenewedCertificates = "crucible.hyperspike.io/renewed-certificates"
	// AnnotationRelease is what the node's agent says it runs: a
	// ReleaseReport, as JSON.
	AnnotationRelease = "crucible.hyperspike.io/release"
	// AnnotationUpgrade orders a node to take a release: an UpgradeOrder, as
	// JSON. A node that's reinstalled gets one too, for what kubeadm is to do
	// once it's back.
	AnnotationUpgrade = "crucible.hyperspike.io/upgrade"
	// AnnotationUpgraded is the node's answer: an UpgradeReport, as JSON.
	AnnotationUpgraded = "crucible.hyperspike.io/upgraded"
	// AnnotationPullImages orders a control-plane node to pull the images of
	// the Kubernetes version it's to take, before it's cordoned for the
	// upgrade: an ImagePullOrder, as JSON.
	AnnotationPullImages = "crucible.hyperspike.io/pull-images"
	// AnnotationPulledImages is the node's answer: an ImagePullReport, as
	// JSON.
	AnnotationPulledImages = "crucible.hyperspike.io/pulled-images"
)

// CertificatesExpiry is what AnnotationCertificatesExpire holds.
type CertificatesExpiry struct {
	// Time the earliest certificate on the node runs out, in RFC 3339.
	Time string `json:"time"`
	// File it's in: relative to /etc/kubernetes, such as pki/apiserver.crt or
	// admin.conf, or absolute for kubelet's, such as
	// /var/lib/kubelet/pki/kubelet-client-current.pem.
	File string `json:"file"`
}

// CertificateRenewalOrder is what AnnotationRenewCertificates holds.
type CertificateRenewalOrder struct {
	// ID names the renewal.
	ID string `json:"id"`
	// Before is when the order runs out, in Unix time.
	Before int64 `json:"before"`
}

// CertificateRenewalReport is what AnnotationRenewedCertificates holds.
type CertificateRenewalReport struct {
	// ID is the order's.
	ID string `json:"id"`
	// Expires is when the earliest certificate on the node runs out after
	// the renewal, in RFC 3339.
	Expires string `json:"expires,omitempty"`
	// Error says why they weren't renewed.
	Error string `json:"error,omitempty"`
}

// ReleaseReport is what AnnotationRelease holds.
type ReleaseReport struct {
	// Kernel is the Authenticode digest of the kernel the node booted.
	Kernel string `json:"kernel"`
	// Root is the dm-verity hash of the root it runs.
	Root string `json:"root"`
	// Slot is the slot it booted, "a" or "b".
	Slot string `json:"slot,omitempty"`
	// Committed is whether that slot is the one the firmware starts.
	Committed bool `json:"committed,omitempty"`
	// Slots is how many slots the disk has: nodes installed before slot B
	// have one.
	Slots int `json:"slots,omitempty"`
	// EFI is whether the agent can write BootNext and BootOrder.
	EFI bool `json:"efi,omitempty"`
}

// UpgradeOrder is what AnnotationUpgrade holds.
type UpgradeOrder struct {
	// ID names the order.
	ID string `json:"id"`
	// Before is when it runs out, in Unix time.
	Before int64 `json:"before"`
	// Method is Kexec, Reboot or Reinstall. With Reinstall the operator
	// reboots the node into the installer, and the agent only runs kubeadm,
	// from the new root, once the node is back on the release.
	Method UpgradeMethod `json:"method"`
	// Kubeadm is "apply" on the first control-plane node to take a new
	// Kubernetes version, "node" on every other, or "".
	Kubeadm string `json:"kubeadm"`
	// Kubernetes is the release's version, such as 1.37.4.
	Kubernetes string `json:"kubernetes"`
	// Release is what to write to the other slot.
	Release UpgradeRelease `json:"release"`
}

// UpgradeRelease is a release, as an order names it.
type UpgradeRelease struct {
	Blocks int64  `json:"blocks"`
	Root   string `json:"root"`
	Kernel string `json:"kernel"`
}

// UpgradeReport is what AnnotationUpgraded holds.
type UpgradeReport struct {
	// ID is the order's.
	ID string `json:"id"`
	// Error says why the node didn't take the release.
	Error string `json:"error,omitempty"`
}

// ImagePullOrder is what AnnotationPullImages holds.
type ImagePullOrder struct {
	// ID names the order.
	ID string `json:"id"`
	// Before is when it runs out, in Unix time.
	Before int64 `json:"before"`
	// Kubernetes is the version whose control-plane images to pull, such as
	// 1.37.4.
	Kubernetes string `json:"kubernetes"`
}

// ImagePullReport is what AnnotationPulledImages holds.
type ImagePullReport struct {
	// ID is the order's.
	ID string `json:"id"`
	// Error says why the node didn't pull them. kubeadm then pulls them
	// itself, once the node is drained.
	Error string `json:"error,omitempty"`
}

// BackupOrder is what AnnotationBackup holds.
type BackupOrder struct {
	// ID names the snapshot.
	ID string `json:"id"`
	// Cluster is the name of the Cluster object, for the snapshot's header.
	Cluster string `json:"cluster"`
	// Time it was ordered, in RFC 3339, for the snapshot's header.
	Time string `json:"time"`
	// Before is when the order runs out, in Unix time.
	Before int64 `json:"before"`
	// Targets are where the snapshot goes.
	Targets []BackupOrderTarget `json:"targets"`
}

// BackupOrderTarget is one place a snapshot goes.
type BackupOrderTarget struct {
	// Location names it, as in a Cluster's status.
	Location string `json:"location"`
	// URL takes one upload with PUT, until the order runs out. It's empty
	// for SiteServers.
	URL string `json:"url,omitempty"`
	// CABundle, PEM, is what the server's certificate is checked against,
	// instead of the usual ones.
	CABundle string `json:"caBundle,omitempty"`
	// SiteServers sends it to every server in the node's backupServers,
	// in place of a URL. The node reports each one as a target of its own.
	SiteServers bool `json:"siteServers,omitempty"`
}

// BackupReport is what AnnotationBackedUp holds.
type BackupReport struct {
	// ID is the order's.
	ID string `json:"id"`
	// Revision is etcd's just before the snapshot.
	Revision int64 `json:"revision,omitempty"`
	// Size is the sealed snapshot's, in bytes.
	Size int64 `json:"size,omitempty"`
	// Error says why no snapshot was taken.
	Error string `json:"error,omitempty"`
	// Targets are each target's Location, and why it doesn't have the
	// snapshot, or "" if it does.
	Targets map[string]string `json:"targets,omitempty"`
}

// ConditionHealthy says whether the machine's node is Ready, and if not, what
// is done about it.
const ConditionHealthy = "Healthy"

// ConditionPowerControl says whether the operator can use the machine's BMC.
const ConditionPowerControl = "PowerControl"

// ConditionWithdrawn says whether every key server the operator knows has
// stopped giving a retired machine its boot key.
const ConditionWithdrawn = "Withdrawn"

// RepairStep is something done to a broken node.
// +kubebuilder:validation:Enum=Reboot;Reinstall;Wipe;SetAside
type RepairStep string

const (
	// RepairReboot tells the node to reboot.
	RepairReboot RepairStep = "Reboot"
	// RepairReinstall has the node start the installer, which writes the OS
	// again. /var is reset: only what's on the keep list stays.
	RepairReinstall RepairStep = "Reinstall"
	// RepairWipe does so too, and the node makes a new /var. Only for a worker
	// whose signed machine config allows it.
	RepairWipe RepairStep = "Wipe"
	// RepairSetAside leaves the node to a person.
	RepairSetAside RepairStep = "SetAside"
)

// MachineRepair is the last step of a repair.
type MachineRepair struct {
	// step that was taken.
	Step RepairStep `json:"step"`

	// since is when it was taken. The boot server gives each reinstall and wipe
	// once, and tells them apart by this.
	Since metav1.Time `json:"since"`

	// power is when the BMC turned the machine on or restarted it for this
	// step, if it did. The step has its time from then on.
	// +optional
	Power *metav1.Time `json:"power,omitempty"`
}

// MachineStatus is what the machine said of itself, and how its node is. Of
// what it said, only certificate and certificateIssuer are proved: the rest is
// the word of the software that ran on it.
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

	// nodeName is the node that says it runs on this machine.
	// +optional
	NodeName string `json:"nodeName,omitempty"`

	// repair is the last thing the operator did to bring the node back. It's
	// forgotten once the node has been Ready for a day.
	// +optional
	Repair *MachineRepair `json:"repair,omitempty"`

	// bmc is what's remembered of the machine's BMC.
	// +optional
	BMC *BMCStatus `json:"bmc,omitempty"`

	// conditions has Healthy, which says what's done about a node that isn't
	// Ready, PowerControl, which says whether the BMC can be used, and
	// Withdrawn, which says whether the key servers refuse a retired machine.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:validation:XValidation:rule="self.metadata.name.matches('^[0-9a-f]{64}$')",message="a Machine's name is its ID, the SHA-256 of its TPM's endorsement key in lower-case hex"
// +kubebuilder:printcolumn:name="Accepted",type=boolean,JSONPath=`.spec.accepted`
// +kubebuilder:printcolumn:name="Node",type=string,JSONPath=`.status.nodeName`
// +kubebuilder:printcolumn:name="Health",type=string,JSONPath=`.status.conditions[?(@.type=="Healthy")].reason`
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
