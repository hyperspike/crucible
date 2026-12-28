// Package nodeorders hands the orders crucible-operator writes on Nodes to
// the nodes' agents too, through their API (docs/node-trust.md, "How a node
// gets its orders").
//
// The annotation stays the record, and what a node that isn't reached finds
// within 30 seconds. The call is best effort: it makes an order take effect
// in about a second, and reaches a node that can't read its Node, such as one
// whose kubelet is broken, which repair can then reboot without its BMC.
//
// Its certificate, from the machine CA in the group crucible:node-operators,
// comes from a CertificateSigningRequest that the control-plane nodes'
// agents sign. A cluster without self-managed nodes (EKS, GKE, AKS, DOKS) has
// no Node with crucible.hyperspike.io/machine on it, so nothing here asks for
// one or calls anything.
package nodeorders

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/go-logr/logr"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"

	"hyperspike.io/crucible/api/v1alpha1"
	nodeapi "hyperspike.io/crucible/internal/nodeapi/v1"
)

// +kubebuilder:rbac:groups=certificates.k8s.io,resources=certificatesigningrequests,verbs=create;get;list;watch

// The kinds of order the agents' Order call takes.
const (
	Reboot            = "reboot"
	RemoveEtcdMember  = "remove-etcd-member"
	Backup            = "backup"
	RenewCertificates = "renew-certificates"
	Upgrade           = "upgrade"
	PullImages        = "pull-images"
)

const (
	// Signer is the one the control-plane nodes' agents sign for
	// (node/crates/agent/src/identity.rs).
	Signer = "crucible.hyperspike.io/agent"
	// commonName and group are the one name the agents sign for the
	// operator.
	commonName = "crucible-operator"
	group      = "crucible:node-operators"
	// life is the most the agents sign it for. It's renewed at half that.
	life = 7 * 24 * time.Hour

	// DefaultTimeout is how long a call to an agent may take.
	DefaultTimeout = 5 * time.Second
	// DefaultWait is how long to wait for a control-plane node to sign the
	// request. They look every ten seconds.
	DefaultWait = 2 * time.Minute
	// retryAfter is how soon a request that wasn't signed is made again.
	retryAfter = 5 * time.Minute
	// lookEvery is how often Start looks for nodes with agents, and whether
	// the certificate is due to be renewed.
	lookEvery = time.Minute
)

// RebootOrder is a reboot of the boot with that ID, as the agents' Order
// call takes it: the boot ID is the one in crucible.hyperspike.io/reboot.
func RebootOrder(boot string, installer bool) string {
	order := struct {
		Boot string `json:"boot"`
		To   string `json:"to,omitempty"`
	}{Boot: boot}
	if installer {
		order.To = v1alpha1.RebootToInstaller
	}
	raw, _ := json.Marshal(order)
	return string(raw)
}

// RemoveEtcdMemberOrder is a removal of the etcd member of the node named.
func RemoveEtcdMemberOrder(name string) string {
	raw, _ := json.Marshal(struct {
		Name string `json:"name"`
	}{name})
	return string(raw)
}

// Deliverer hands orders to agents. Its zero value isn't usable: Client and
// Reader are needed.
type Deliverer struct {
	// Client files the CertificateSigningRequest, and lists Nodes.
	Client client.Client
	// Reader reads the request back without a cache, so the operator
	// doesn't watch every request in the cluster.
	Reader client.Reader
	// Timeout is how long a call may take; 0 means DefaultTimeout.
	Timeout time.Duration
	// Wait is how long to wait for the request to be signed; 0 means
	// DefaultWait.
	Wait time.Duration
	// Port is the agents'; empty means nodeapi.Port.
	Port string
	Now  func() time.Time
	// poll is how often the request is read back; 0 means 2s.
	poll time.Duration

	mu    sync.Mutex
	creds *nodeapi.Credentials
	// renewAt and expires are of creds.
	renewAt, expires time.Time
	// key is the one asked for, kept until a certificate comes for it, so
	// asking again finds the same request.
	key *ecdsa.PrivateKey
	// asking is closed when the request under way is done.
	asking     chan struct{}
	retryAt    time.Time
	lastFailed string
}

func (d *Deliverer) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// Start keeps the certificate fresh while there are nodes with agents, so
// that the first order after the operator starts needn't wait for one. It
// implements manager.Runnable.
func (d *Deliverer) Start(ctx context.Context) error {
	ticker := time.NewTicker(lookEvery)
	defer ticker.Stop()
	for {
		if d.agents(ctx) {
			// A failure is logged, and tried again later.
			_, _ = d.credentials(ctx)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// NeedLeaderElection says only the leader keeps a certificate: the others
// give no orders.
func (d *Deliverer) NeedLeaderElection() bool { return true }

// agents says whether any Node is a self-managed node's, with an agent.
func (d *Deliverer) agents(ctx context.Context) bool {
	var nodes corev1.NodeList
	if err := d.Client.List(ctx, &nodes); err != nil {
		return false
	}
	for _, n := range nodes.Items {
		if n.Annotations[v1alpha1.AnnotationMachine] != "" {
			return true
		}
	}
	return false
}

// Deliver hands an order that's just been written on node to its agent, in
// the background, and returns at once. Whether it got there is only logged:
// the agent finds the annotation anyway.
func (d *Deliverer) Deliver(ctx context.Context, node *corev1.Node, kind, order string) {
	if node.Annotations[v1alpha1.AnnotationMachine] == "" {
		return // not a self-managed node: there's no agent
	}
	// What's needed, before the caller changes it.
	target := node.DeepCopy()
	log := logf.FromContext(ctx).WithValues("node", target.Name, "order", kind)
	ctx = logr.NewContext(context.WithoutCancel(ctx), log)
	go func() {
		if err := d.DeliverNow(ctx, target, kind, order); err != nil {
			log.V(1).Info("couldn't hand the order to the node's agent; it reads it from its Node", "error", err.Error())
			return
		}
		log.V(1).Info("handed the order to the node's agent")
	}()
}

// DeliverNow is Deliver, waiting for the answer.
func (d *Deliverer) DeliverNow(ctx context.Context, node *corev1.Node, kind, order string) error {
	address := internalIP(node)
	if address == "" {
		return errors.New("the node has no InternalIP")
	}
	wait, cancel := context.WithTimeout(ctx, d.wait())
	creds, err := d.credentials(wait)
	cancel()
	if err != nil {
		return err
	}
	port := d.Port
	if port == "" {
		port = nodeapi.Port
	}
	// Its certificate is for its name and its addresses; the name is what's
	// sure to be this node's.
	conn, err := nodeapi.DialNamed(net.JoinHostPort(address, port), node.Name, *creds)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	timeout := d.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	call, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err = nodeapi.NewAgentClient(conn).Order(call, &nodeapi.OrderRequest{Kind: kind, Order: order})
	return err
}

func (d *Deliverer) wait() time.Duration {
	if d.Wait == 0 {
		return DefaultWait
	}
	return d.Wait
}

func internalIP(node *corev1.Node) string {
	for _, a := range node.Status.Addresses {
		if a.Type == corev1.NodeInternalIP && net.ParseIP(a.Address) != nil {
			return a.Address
		}
	}
	return ""
}

const pemCertificate = "CERTIFICATE"

// errNoCertificate is what's returned while there's no certificate, and none
// is being asked for.
var errNoCertificate = errors.New("crucible-operator has no certificate for the agents' API")

// credentials returns the certificate, and asks for a new one if it has none
// or it's due to be renewed. It waits for the one being asked for until ctx
// is done.
func (d *Deliverer) credentials(ctx context.Context) (*nodeapi.Credentials, error) {
	for {
		d.mu.Lock()
		now := d.now()
		if d.creds != nil && now.Before(d.renewAt) {
			defer d.mu.Unlock()
			return d.creds, nil
		}
		if d.asking == nil && !now.Before(d.retryAt) {
			d.asking = make(chan struct{})
			go d.ask(logr.NewContext(context.WithoutCancel(ctx), logf.FromContext(ctx)), d.asking)
		}
		asking := d.asking
		// The one it has, while a new one is asked for.
		if d.creds != nil && now.Before(d.expires) {
			defer d.mu.Unlock()
			return d.creds, nil
		}
		d.mu.Unlock()
		if asking == nil {
			return nil, errNoCertificate
		}
		select {
		case <-asking:
		case <-ctx.Done():
			return nil, fmt.Errorf("waiting for a certificate for the agents' API: %w", ctx.Err())
		}
	}
}

// ask files a CertificateSigningRequest and waits for it to be signed.
func (d *Deliverer) ask(ctx context.Context, done chan struct{}) {
	creds, expires, err := d.request(ctx)
	d.mu.Lock()
	defer d.mu.Unlock()
	defer close(done)
	d.asking = nil
	now := d.now()
	if err != nil {
		d.retryAt = now.Add(retryAfter)
		if err.Error() != d.lastFailed {
			d.lastFailed = err.Error()
			logf.FromContext(ctx).Info("no certificate for the agents' API: orders go on Nodes only", "error", err.Error())
		}
		return
	}
	d.lastFailed = ""
	d.key = nil
	d.creds, d.expires = creds, expires
	d.renewAt = now.Add(expires.Sub(now) / 2)
	logf.FromContext(ctx).Info("got a certificate for the agents' API", "expires", expires)
}

func (d *Deliverer) request(ctx context.Context) (*nodeapi.Credentials, time.Time, error) {
	d.mu.Lock()
	if d.key == nil {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			d.mu.Unlock()
			return nil, time.Time{}, err
		}
		d.key = key
	}
	key := d.key
	d.mu.Unlock()
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, time.Time{}, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: commonName, Organization: []string{group}},
	}, key)
	if err != nil {
		return nil, time.Time{}, err
	}
	sum := sha256.Sum256(public)
	// The same for the same key, so that asking again finds the request.
	name := "crucible-operator-" + hex.EncodeToString(sum[:])[:10]
	seconds := int32(life / time.Second)
	csr := &certificatesv1.CertificateSigningRequest{
		Name: name,
		Spec: certificatesv1.CertificateSigningRequestSpec{
			Request:           pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
			SignerName:        Signer,
			Usages:            []certificatesv1.KeyUsage{certificatesv1.UsageDigitalSignature, certificatesv1.UsageClientAuth},
			ExpirationSeconds: &seconds,
		},
	}
	if err := d.Client.Create(ctx, csr); err != nil && !apierrors.IsAlreadyExists(err) {
		return nil, time.Time{}, fmt.Errorf("ask for a certificate: %w", err)
	}
	wait, cancel := context.WithTimeout(ctx, d.wait())
	defer cancel()
	for {
		var got certificatesv1.CertificateSigningRequest
		if err := d.Reader.Get(wait, client.ObjectKey{Name: name}, &got); err != nil {
			return nil, time.Time{}, fmt.Errorf("read certificate request %s: %w", name, err)
		}
		for _, c := range got.Status.Conditions {
			if (c.Type == certificatesv1.CertificateDenied || c.Type == certificatesv1.CertificateFailed) &&
				c.Status != corev1.ConditionFalse {
				// The next is for another key: this request stays refused.
				d.mu.Lock()
				d.key = nil
				d.mu.Unlock()
				return nil, time.Time{}, fmt.Errorf("certificate request %s was refused: %s", name, c.Message)
			}
		}
		if len(got.Status.Certificate) > 0 {
			return take(got.Status.Certificate, key)
		}
		select {
		case <-wait.Done():
			return nil, time.Time{}, fmt.Errorf("no control-plane node has signed certificate request %s", name)
		case <-time.After(cmp.Or(d.poll, 2*time.Second)):
		}
	}
}

// take reads the signer's answer, the certificate and then the machine CA,
// which has to be for key and from that CA.
func take(issued []byte, key *ecdsa.PrivateKey) (*nodeapi.Credentials, time.Time, error) {
	var blocks [][]byte
	for rest := issued; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == pemCertificate {
			blocks = append(blocks, block.Bytes)
		}
	}
	if len(blocks) != 2 {
		return nil, time.Time{}, errors.New("the answer isn't a certificate and its CA")
	}
	leaf, err := x509.ParseCertificate(blocks[0])
	if err != nil {
		return nil, time.Time{}, err
	}
	ca, err := x509.ParseCertificate(blocks[1])
	if err != nil {
		return nil, time.Time{}, err
	}
	own, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, time.Time{}, err
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, own) {
		return nil, time.Time{}, errors.New("the certificate is for another key")
	}
	if err := leaf.CheckSignatureFrom(ca); err != nil {
		return nil, time.Time{}, fmt.Errorf("the certificate isn't from the CA that came with it: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, time.Time{}, err
	}
	return &nodeapi.Credentials{
		CA:          pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: ca.Raw}),
		Certificate: pem.EncodeToMemory(&pem.Block{Type: pemCertificate, Bytes: leaf.Raw}),
		Key:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, leaf.NotAfter, nil
}
