package gcp

import (
	"context"
	"encoding/base64"
	"fmt"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"hyperspike.io/crucible/api/v1alpha1"
)

// Kubeconfig returns a kubeconfig for a Ready cluster, holding the
// caller's own OAuth access token. GKE authorizes it through IAM, so it
// works for anyone with roles/container.admin on the project, which the
// seed needs anyway to create the cluster. The token lasts an hour at
// most, long enough to install crucible-operator, and nothing
// longer-lived is written down.
func (p *Provider) Kubeconfig(ctx context.Context, cl *v1alpha1.Cluster) ([]byte, error) {
	gke, err := p.clusterFor(ctx, p.regionOf(cl), cl.Name)
	if err != nil {
		return nil, err
	}
	if gke == nil {
		return nil, fmt.Errorf("GKE cluster %s does not exist", cl.Name)
	}
	if gke.Endpoint == "" || gke.MasterAuth == nil || gke.MasterAuth.ClusterCaCertificate == "" {
		return nil, fmt.Errorf("GKE cluster %s has no endpoint yet", cl.Name)
	}
	ca, err := base64.StdEncoding.DecodeString(gke.MasterAuth.ClusterCaCertificate)
	if err != nil {
		return nil, fmt.Errorf("GKE cluster %s certificate authority: %w", cl.Name, err)
	}
	tok, err := p.tokens.Token()
	if err != nil {
		return nil, fmt.Errorf("access token: %w", err)
	}
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[cl.Name] = &clientcmdapi.Cluster{Server: "https://" + gke.Endpoint, CertificateAuthorityData: ca}
	cfg.AuthInfos[cl.Name] = &clientcmdapi.AuthInfo{Token: tok.AccessToken}
	cfg.Contexts[cl.Name] = &clientcmdapi.Context{Cluster: cl.Name, AuthInfo: cl.Name}
	cfg.CurrentContext = cl.Name
	return clientcmd.Write(*cfg)
}
