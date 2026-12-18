package controller

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"hyperspike.io/crucible/api/v1alpha1"
	"hyperspike.io/crucible/internal/routeros"
	sitenet "hyperspike.io/crucible/internal/site"
)

// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=networkdevices,verbs=get;list;watch;update;patch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=networkdevices/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=crucible.hyperspike.io,resources=networkdevices/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=configmaps,verbs=get;create;update;patch

const (
	// MACAnnotation is on each Node: the MAC of the NIC with the node's
	// address, which the node's agent writes (node/crates/agent/src/orders.rs).
	MACAnnotation = "crucible.hyperspike.io/mac"

	// ScriptKey is the key of the script in a NetworkDevice's ConfigMap,
	// which is named after it with scriptSuffix.
	ScriptKey    = "script.rsc"
	scriptSuffix = "-routeros"

	// A device has no watch, so in Apply mode it's looked at now and then,
	// to put back what someone changed.
	networkDevicePoll  = 10 * time.Minute
	networkDeviceRetry = time.Minute

	reasonApplied  = "Applied"
	reasonRendered = "Rendered"
	reasonFailed   = "Failed"
)

// NetworkDeviceReconciler keeps a site's network device's DHCP leases, boot
// options and DNS records for this cluster's nodes: on the device itself in
// Apply mode, or as a script in a ConfigMap in Render mode.
type NetworkDeviceReconciler struct {
	Client client.Client
	// Reader doesn't cache, as the operator can't list Secrets.
	Reader client.Reader
}

// Reconcile brings one NetworkDevice's entries up to date.
func (r *NetworkDeviceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	d := &v1alpha1.NetworkDevice{}
	if err := r.Client.Get(ctx, req.NamespacedName, d); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	// Go on after: the update doesn't change the generation, so it brings no
	// reconcile of its own.
	if d.DeletionTimestamp.IsZero() && controllerutil.AddFinalizer(d, v1alpha1.Finalizer) {
		if err := r.Client.Update(ctx, d); err != nil {
			return ctrl.Result{}, err
		}
	}
	before := d.DeepCopy()
	owner := routeros.Owner{Cluster: d.Spec.ClusterRef.Name, Resource: "NetworkDevice/" + d.Name}
	want, err := r.want(ctx, d)

	if !d.DeletionTimestamp.IsZero() {
		if d.Spec.DeletionPolicy == v1alpha1.DeletionDelete {
			if err == nil {
				// Nothing wanted: every entry of the cluster's goes.
				err = r.sync(ctx, d, owner, routeros.Want{Server: want.Server}, true)
			}
			if err != nil {
				r.setConditions(d, err, "")
				return r.writeStatus(ctx, before, d, networkDeviceRetry)
			}
		}
		if controllerutil.RemoveFinalizer(d, v1alpha1.Finalizer) {
			return ctrl.Result{}, client.IgnoreNotFound(r.Client.Update(ctx, d))
		}
		return ctrl.Result{}, nil
	}

	d.Status.Leases = 0
	if err == nil {
		err = r.sync(ctx, d, owner, want, false)
		if d.Spec.DHCP != nil {
			d.Status.Leases = int32(min(len(want.Leases), 1<<31-1)) //nolint:gosec // bounded just there
		}
	}
	reason := reasonRendered
	if d.Spec.Mode == v1alpha1.ModeApply {
		reason = reasonApplied
	}
	r.setConditions(d, err, reason)
	result := ctrl.Result{}
	if d.Spec.Mode == v1alpha1.ModeApply {
		result.RequeueAfter = networkDevicePoll
	}
	if err != nil {
		result.RequeueAfter = networkDeviceRetry
	}
	return r.writeStatus(ctx, before, d, result.RequeueAfter)
}

// want is what the cluster wants of the device, from its nodes and the spec.
func (r *NetworkDeviceReconciler) want(ctx context.Context, d *v1alpha1.NetworkDevice) (routeros.Want, error) {
	var w routeros.Want
	if d.Spec.Platform != v1alpha1.PlatformRouterOS {
		return w, fmt.Errorf("platform %q isn't supported", d.Spec.Platform)
	}
	nodes := &corev1.NodeList{}
	if err := r.Client.List(ctx, nodes); err != nil {
		return w, err
	}
	w.Leases = leasesOf(nodes.Items)
	if dhcp := d.Spec.DHCP; dhcp != nil {
		w.Server, w.Pool = dhcp.Server, dhcp.Pool
		if dhcp.BootServer != "" {
			boot, err := url.Parse(dhcp.BootServer)
			if err != nil {
				return w, fmt.Errorf("bootServer: %w", err)
			}
			w.BootServer = boot
		}
	}
	if dns := d.Spec.DNS; dns != nil {
		w.Domain, w.APIName, w.TTL = dns.Domain, dns.APIName, dns.TTL
		if w.TTL == "" {
			w.TTL = "5m"
		}
		if dns.APIAddress != "" {
			address, err := netip.ParseAddr(dns.APIAddress)
			if err != nil {
				return w, fmt.Errorf("apiAddress: %w", err)
			}
			w.APIAddress = address
		}
	}
	return w, nil
}

// leasesOf are the nodes' leases: each Node whose agent wrote its MAC, with
// its first IPv4 InternalIP. Its name is its hostname.
func leasesOf(nodes []corev1.Node) []sitenet.Lease {
	var leases []sitenet.Lease
	for _, n := range nodes {
		mac, err := net.ParseMAC(n.Annotations[MACAnnotation])
		if err != nil || len(mac) != 6 {
			continue
		}
		for _, a := range n.Status.Addresses {
			address, err := netip.ParseAddr(a.Address)
			if a.Type != corev1.NodeInternalIP || err != nil || !address.Is4() {
				continue
			}
			leases = append(leases, sitenet.Lease{
				Hostname: n.Name, MAC: mac, Address: netip.PrefixFrom(address, 32), Primary: true,
			})
			break
		}
	}
	return leases
}

// sync renders or applies what's wanted. deleting keeps the script of a
// NetworkDevice that's going, which removes its entries.
func (r *NetworkDeviceReconciler) sync(ctx context.Context, d *v1alpha1.NetworkDevice, owner routeros.Owner,
	w routeros.Want, deleting bool) error {
	if d.Spec.Mode == v1alpha1.ModeApply {
		c, err := r.client(ctx, d)
		if err != nil {
			return err
		}
		version, err := c.Version(ctx)
		if err != nil {
			return err
		}
		d.Status.Version, d.Status.RenderedRef = version, nil
		changes, err := routeros.Apply(ctx, c, owner, w)
		log := logf.FromContext(ctx)
		for _, ch := range changes {
			log.Info("changed the network device", "change", ch.String())
		}
		return err
	}
	entries, err := routeros.Entries(owner, w)
	if err != nil {
		return err
	}
	cm := &corev1.ConfigMap{Namespace: d.Namespace, Name: d.Name + scriptSuffix}
	_, err = controllerutil.CreateOrPatch(ctx, r.Client, cm, func() error {
		cm.Data = map[string]string{ScriptKey: routeros.Script(owner, w, entries)}
		if deleting {
			// It outlives the NetworkDevice, for someone to run.
			cm.OwnerReferences = nil
			return nil
		}
		return controllerutil.SetControllerReference(d, cm, r.Client.Scheme())
	})
	if err != nil {
		return err
	}
	d.Status.RenderedRef, d.Status.Version = &v1alpha1.LocalReference{Name: cm.Name}, ""
	return nil
}

// client is the device's REST API, with the cluster's own user.
func (r *NetworkDeviceReconciler) client(ctx context.Context, d *v1alpha1.NetworkDevice) (*routeros.Client, error) {
	if d.Spec.Address == "" || d.Spec.CredentialsSecretRef == nil {
		return nil, errors.New("the Apply mode needs address and credentialsSecretRef")
	}
	secret := &corev1.Secret{}
	key := client.ObjectKey{Namespace: d.Namespace, Name: d.Spec.CredentialsSecretRef.Name}
	if err := r.Reader.Get(ctx, key, secret); err != nil {
		return nil, err
	}
	// Whoever may write NetworkDevices says where the password is sent. So it
	// can't be any Secret that happens to be there.
	if secret.Type != corev1.SecretTypeBasicAuth {
		return nil, fmt.Errorf("the Secret %s isn't of the type %s", secret.Name, corev1.SecretTypeBasicAuth)
	}
	user, password := string(secret.Data[corev1.BasicAuthUsernameKey]), string(secret.Data[corev1.BasicAuthPasswordKey])
	if user == "" {
		return nil, fmt.Errorf("the Secret %s has no username", secret.Name)
	}
	return routeros.New(d.Spec.Address, user, password, d.Spec.CertificateSHA256)
}

func (r *NetworkDeviceReconciler) setConditions(d *v1alpha1.NetworkDevice, err error, reason string) {
	synced := metav1.Condition{
		Type: v1alpha1.ConditionSynced, Status: metav1.ConditionTrue, Reason: reason, ObservedGeneration: d.Generation,
	}
	ready := synced
	ready.Type = v1alpha1.ConditionReady
	if err != nil {
		synced.Status, synced.Reason, synced.Message = metav1.ConditionFalse, reasonFailed, err.Error()
		ready.Status, ready.Reason, ready.Message = metav1.ConditionFalse, reasonFailed, err.Error()
	} else if d.Spec.Mode != v1alpha1.ModeApply {
		ready.Message = "the script is in ConfigMap " + d.Name + scriptSuffix + ", for an administrator to run"
	}
	meta.SetStatusCondition(&d.Status.Conditions, synced)
	meta.SetStatusCondition(&d.Status.Conditions, ready)
	d.Status.ObservedGeneration = d.Generation
}

// writeStatus writes the status once, at the end, if it changed.
func (r *NetworkDeviceReconciler) writeStatus(ctx context.Context, before, d *v1alpha1.NetworkDevice,
	requeue time.Duration) (ctrl.Result, error) {
	if equality.Semantic.DeepEqual(before.Status, d.Status) {
		return ctrl.Result{RequeueAfter: requeue}, nil
	}
	err := r.Client.Status().Update(ctx, d)
	if apierrors.IsConflict(err) {
		return ctrl.Result{RequeueAfter: time.Second}, nil
	}
	return ctrl.Result{RequeueAfter: requeue}, client.IgnoreNotFound(err)
}

// SetupWithManager registers the reconciler. A node that comes, goes, or
// changes its MAC or address changes every NetworkDevice.
func (r *NetworkDeviceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	all := handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, _ client.Object) []reconcile.Request {
		devices := &v1alpha1.NetworkDeviceList{}
		if err := r.Client.List(ctx, devices); err != nil {
			logf.FromContext(ctx).Error(err, "list NetworkDevices")
			return nil
		}
		requests := make([]reconcile.Request, 0, len(devices.Items))
		for _, d := range devices.Items {
			requests = append(requests, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&d)})
		}
		return requests
	})
	nodeChanged := predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			old, updated := e.ObjectOld.(*corev1.Node), e.ObjectNew.(*corev1.Node)
			return old.Annotations[MACAnnotation] != updated.Annotations[MACAnnotation] ||
				!equality.Semantic.DeepEqual(old.Status.Addresses, updated.Status.Addresses)
		},
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("networkdevice").
		For(&v1alpha1.NetworkDevice{}, builder.WithPredicates(predicate.GenerationChangedPredicate{})).
		Owns(&corev1.ConfigMap{}).
		Watches(&corev1.Node{}, all, builder.WithPredicates(nodeChanged)).
		Complete(r)
}
