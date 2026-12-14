package v1alpha1

import (
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// Managed is a kind backed by a cloud resource: Network, Cluster,
// NodePool and Identity. The generic reconciler and the seed work on it.
// +kubebuilder:object:generate=false
type Managed interface {
	client.Object
	// Managed returns the spec fields every managed kind shares.
	Managed() *ManagedSpec
	// ManagedStatus returns the status fields every managed kind shares.
	ManagedStatus() *ManagedStatus
}

func (n *Network) Managed() *ManagedSpec          { return &n.Spec.ManagedSpec }
func (n *Network) ManagedStatus() *ManagedStatus  { return &n.Status.ManagedStatus }
func (c *Cluster) Managed() *ManagedSpec          { return &c.Spec.ManagedSpec }
func (c *Cluster) ManagedStatus() *ManagedStatus  { return &c.Status.ManagedStatus }
func (p *NodePool) Managed() *ManagedSpec         { return &p.Spec.ManagedSpec }
func (p *NodePool) ManagedStatus() *ManagedStatus { return &p.Status.ManagedStatus }
func (i *Identity) Managed() *ManagedSpec         { return &i.Spec.ManagedSpec }
func (i *Identity) ManagedStatus() *ManagedStatus { return &i.Status.ManagedStatus }

var (
	_ Managed = &Network{}
	_ Managed = &Cluster{}
	_ Managed = &NodePool{}
	_ Managed = &Identity{}
)
