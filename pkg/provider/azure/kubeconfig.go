package azure

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"hyperspike.io/crucible/api/v1alpha1"
)

// aksServerScope is the scope of an Entra token for any AKS API server:
// the AKS AAD server application, the same in every tenant.
const aksServerScope = "6dae42f8-4368-4678-94ff-3960e28e3630/.default"

// accessTimeout bounds the wait for a new role assignment to reach the
// cluster's authorizer, and accessPoll is how often it is checked. Tests
// shorten them.
var (
	accessTimeout = 10 * time.Minute
	accessPoll    = 10 * time.Second
)

// Kubeconfig returns a kubeconfig for a Ready cluster, holding the
// caller's own Entra access token for AKS. Local accounts are off and the
// cluster authorizes through Azure RBAC, so Kubeconfig first grants the
// caller "Azure Kubernetes Service RBAC Cluster Admin" on the cluster (the
// seed can create the cluster, so it could grant itself that anyway) and
// waits until the API server honours it. The token lasts about an hour,
// long enough to install crucible-operator, and nothing longer-lived is
// written down.
func (p *Provider) Kubeconfig(ctx context.Context, cl *v1alpha1.Cluster) ([]byte, error) {
	mc, err := p.clusterFor(ctx, cl.Name)
	if err != nil {
		return nil, err
	}
	if mc == nil {
		return nil, fmt.Errorf("AKS cluster %s does not exist", cl.Name)
	}
	if endpointFQDN(mc) == "" {
		return nil, fmt.Errorf("AKS cluster %s has no endpoint yet", cl.Name)
	}
	raw, err := p.aks.UserKubeconfig(ctx, p.resourceGroup, cl.Name)
	if err != nil {
		return nil, fmt.Errorf("AKS cluster %s credentials: %w", cl.Name, err)
	}
	user, err := clientcmd.Load(raw)
	if err != nil {
		return nil, fmt.Errorf("AKS cluster %s kubeconfig: %w", cl.Name, err)
	}
	cur := user.Contexts[user.CurrentContext]
	if cur == nil || user.Clusters[cur.Cluster] == nil {
		return nil, fmt.Errorf("AKS cluster %s kubeconfig has no current cluster", cl.Name)
	}
	server := user.Clusters[cur.Cluster]

	tok, err := p.tokens.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{aksServerScope}})
	if err != nil {
		return nil, fmt.Errorf("access token for AKS: %w", err)
	}
	oid, err := tokenObjectID(tok.Token)
	if err != nil {
		return nil, err
	}
	if err := p.assign(ctx, oid, grant{scope: deref(mc.ID), role: roleAKSClusterAdmin}, false); err != nil {
		return nil, err
	}

	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[cl.Name] = &clientcmdapi.Cluster{Server: server.Server, CertificateAuthorityData: server.CertificateAuthorityData}
	cfg.AuthInfos[cl.Name] = &clientcmdapi.AuthInfo{Token: tok.Token}
	cfg.Contexts[cl.Name] = &clientcmdapi.Context{Cluster: cl.Name, AuthInfo: cl.Name}
	cfg.CurrentContext = cl.Name
	out, err := clientcmd.Write(*cfg)
	if err != nil {
		return nil, err
	}
	if err := p.waitForAccess(ctx, cl.Name, out); err != nil {
		return nil, err
	}
	return out, nil
}

// waitForAccess waits until the API server stops refusing kubeconfig's
// token, which it does until the role assignment reaches it.
func (p *Provider) waitForAccess(ctx context.Context, cluster string, kubeconfig []byte) error {
	ctx, cancel := context.WithTimeout(ctx, accessTimeout)
	defer cancel()
	for {
		err := p.apiProbe(ctx, kubeconfig)
		if err == nil {
			return nil
		}
		if !apierrors.IsForbidden(err) && !apierrors.IsUnauthorized(err) {
			return fmt.Errorf("AKS cluster %s API server: %w", cluster, err)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("AKS cluster %s still refuses the caller after its role assignment: %w", cluster, err)
		case <-time.After(accessPoll):
		}
	}
}

// tokenObjectID reads the caller's object ID (the oid claim) from an Entra
// access token. The token came straight from Entra, so it isn't verified
// here; the API server does that.
func tokenObjectID(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", fmt.Errorf("access token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("access token payload: %w", err)
	}
	var claims struct {
		OID string `json:"oid"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("access token claims: %w", err)
	}
	if claims.OID == "" {
		return "", fmt.Errorf("access token has no oid claim")
	}
	return claims.OID, nil
}
