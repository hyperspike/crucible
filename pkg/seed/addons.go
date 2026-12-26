package seed

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"hyperspike.io/crucible/api/v1alpha1"
)

// An Addon is a manifest stream a cluster needs before crucible-operator
// can run on it: a CNI, DNS, the agent that hands pods their cloud
// credentials. Managed Kubernetes usually installs these itself; crucible
// creates EKS without them, so that they're owned from git like
// everything else, and the seed applies them first.
//
// An add-on is written once for every cluster of a provider, with
// ${CRUCIBLE_*} placeholders the seed fills in from the cluster it just
// made (see AddonValues). A placeholder the seed doesn't know, or can't
// fill for this cluster, is an error rather than an empty string.
//
// An add-on whose first line is
//
//	# crucible.hyperspike.io/when: <condition>
//
// is applied only when the condition holds: "karpenter" when the Cluster
// has spec.aws.karpenter, and "rook" when it has spec.selfManaged.rook.
type Addon struct {
	// Name is the file the add-on came from, for messages.
	Name string
	When string
	Data []byte
}

const whenDirective = "# crucible.hyperspike.io/when:"

// The conditions an add-on can name.
const (
	WhenKarpenter = "karpenter"
	WhenRook      = "rook"
)

// The API server proxy on every bare metal node.
const (
	nodeAPIProxyHost = "127.0.0.1"
	nodeAPIProxyPort = "7443"
)

var placeholder = regexp.MustCompile(`\$\{CRUCIBLE_[A-Z0-9_]+\}`)

// LoadAddons reads root/<provider>/*.yaml for every provider directory
// under root, in name order. A missing root is no add-ons.
func LoadAddons(root string) (map[v1alpha1.ProviderName][]Addon, error) {
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[v1alpha1.ProviderName][]Addon{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name, ok := providerDir(e.Name())
		if !ok {
			return nil, fmt.Errorf("add-ons: %s is not a provider's directory", filepath.Join(root, e.Name()))
		}
		files, err := filepath.Glob(filepath.Join(root, e.Name(), "*.yaml"))
		if err != nil {
			return nil, err
		}
		slices.Sort(files)
		for _, f := range files {
			data, err := os.ReadFile(f)
			if err != nil {
				return nil, err
			}
			a, err := ParseAddon(filepath.Join(e.Name(), filepath.Base(f)), data)
			if err != nil {
				return nil, err
			}
			out[name] = append(out[name], a)
		}
	}
	return out, nil
}

// providerDir maps an add-on directory (the provider's name in lower
// case, such as "aws") to its provider.
func providerDir(dir string) (v1alpha1.ProviderName, bool) {
	for _, p := range []v1alpha1.ProviderName{
		v1alpha1.ProviderAWS, v1alpha1.ProviderGCP, v1alpha1.ProviderAzure,
		v1alpha1.ProviderDigitalOcean, v1alpha1.ProviderBareMetal, v1alpha1.ProviderFake,
	} {
		if strings.EqualFold(string(p), dir) {
			return p, true
		}
	}
	return "", false
}

// ParseAddon reads an add-on's condition.
func ParseAddon(name string, data []byte) (Addon, error) {
	a := Addon{Name: name, Data: data}
	first, _, _ := bytes.Cut(data, []byte("\n"))
	if when, ok := strings.CutPrefix(strings.TrimSpace(string(first)), whenDirective); ok {
		a.When = strings.TrimSpace(when)
		if a.When != WhenKarpenter && a.When != WhenRook {
			return a, fmt.Errorf("add-on %s: unknown condition %q", name, a.When)
		}
	}
	return a, nil
}

// applies reports whether the add-on is for plan's cluster.
func (a Addon) applies(plan *Plan) bool {
	switch a.When {
	case WhenKarpenter:
		return plan.Cluster.Spec.AWS != nil && plan.Cluster.Spec.AWS.Karpenter != nil
	case WhenRook:
		return plan.Cluster.Spec.SelfManaged != nil && plan.Cluster.Spec.SelfManaged.Rook != nil
	}
	return true
}

// Render fills in the add-on's placeholders. Every placeholder must have
// a value.
func (a Addon) Render(values map[string]string) ([]byte, error) {
	var missing []string
	out := placeholder.ReplaceAllFunc(a.Data, func(m []byte) []byte {
		name := string(m[2 : len(m)-1])
		v, ok := values[name]
		if !ok || v == "" {
			if !slices.Contains(missing, name) {
				missing = append(missing, name)
			}
			return m
		}
		return []byte(v)
	})
	if len(missing) > 0 {
		return nil, fmt.Errorf("add-on %s: no value for %s", a.Name, strings.Join(missing, ", "))
	}
	return out, nil
}

// AddonValues are the placeholders' values for plan's cluster, read from
// the objects the seed just reconciled. A value the cluster doesn't have
// (no Karpenter, say) is left out, so an add-on that needs it fails
// instead of rendering an empty string.
func AddonValues(plan *Plan) (map[string]string, error) {
	cl := plan.Cluster
	v := map[string]string{
		"CRUCIBLE_CLUSTER_NAME":       cl.Name,
		"CRUCIBLE_KUBERNETES_VERSION": cl.Spec.Version,
		"CRUCIBLE_REGION":             plan.ProviderConfig.Spec.Region,
	}
	if r := cl.Spec.Region; r != "" {
		v["CRUCIBLE_REGION"] = r
	}
	if a := plan.ProviderConfig.Spec.AWS; a != nil {
		v["CRUCIBLE_ACCOUNT_ID"] = a.AccountID
	}
	if ep := cl.Status.Endpoint; ep != "" {
		host, port, err := endpointHostPort(ep)
		if err != nil {
			return nil, fmt.Errorf("cluster %s: endpoint %q: %w", cl.Name, ep, err)
		}
		v["CRUCIBLE_API_HOST"], v["CRUCIBLE_API_PORT"] = host, port
	}
	if plan.ProviderConfig.Spec.Provider == v1alpha1.ProviderBareMetal {
		// Each bare metal node reaches the API server through a proxy of
		// its own (node/crates/agent/src/api_proxy.rs), which stays up
		// while any control-plane node is: Cilium must use it, not one
		// node's address.
		v["CRUCIBLE_API_HOST"], v["CRUCIBLE_API_PORT"] = nodeAPIProxyHost, nodeAPIProxyPort
	}
	if cidr := cl.Status.ServiceCIDR; cidr != "" {
		dns, err := dnsServiceIP(cidr)
		if err != nil {
			return nil, fmt.Errorf("cluster %s: serviceCIDR: %w", cl.Name, err)
		}
		v["CRUCIBLE_SERVICE_CIDR"], v["CRUCIBLE_DNS_SERVICE_IP"] = cidr, dns
	}
	if a := cl.Status.AWS; a != nil {
		v["CRUCIBLE_CLUSTER_SECURITY_GROUP"] = a.ClusterSecurityGroupID
		v["CRUCIBLE_KARPENTER_NODE_ROLE"] = a.KarpenterNodeRole
		v["CRUCIBLE_KARPENTER_INTERRUPTION_QUEUE"] = a.InterruptionQueue
	}
	for k, val := range v {
		if val == "" {
			delete(v, k)
		}
	}
	return v, nil
}

// endpointHostPort splits an API server URL into host and port, 443 when
// the URL has none.
func endpointHostPort(ep string) (string, string, error) {
	u, err := url.Parse(ep)
	if err != nil {
		return "", "", err
	}
	if u.Hostname() == "" {
		return "", "", fmt.Errorf("no host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return u.Hostname(), port, nil
}

// dnsServiceIP is the tenth address of a Service range, where kubelet
// (and EKS's node bootstrap) points pods for DNS.
func dnsServiceIP(cidr string) (string, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", err
	}
	a := p.Masked().Addr()
	for range 10 {
		a = a.Next()
	}
	if !p.Contains(a) {
		return "", fmt.Errorf("%s is too small for a DNS address", cidr)
	}
	return a.String(), nil
}

// hostPort splits a hub principal address, host:port, defaulting the
// port.
func hostPort(addr string) (string, string) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr, defaultAgentPort
	}
	return host, port
}
