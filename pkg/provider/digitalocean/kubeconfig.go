package digitalocean

import (
	"context"
	"fmt"

	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"hyperspike.io/crucible/api/v1alpha1"
)

// credentialsTTL is how long the credentials Kubeconfig returns last: long
// enough to install crucible-operator, and no longer.
const credentialsTTL = 3600

// Kubeconfig returns a kubeconfig for a Ready cluster, holding
// credentials DOKS issues to whoever owns the DigitalOcean token, that
// expire after an hour. Nothing longer-lived is written down.
func (p *Provider) Kubeconfig(ctx context.Context, cl *v1alpha1.Cluster) ([]byte, error) {
	kc, err := p.clusterOf(ctx, cl)
	if err != nil {
		return nil, err
	}
	if kc == nil {
		return nil, fmt.Errorf("DOKS cluster for Cluster %s does not exist", cl.Name)
	}
	creds, err := p.doks.Credentials(ctx, kc.ID, credentialsTTL)
	if err != nil {
		return nil, fmt.Errorf("DOKS cluster %s credentials: %w", cl.Name, err)
	}
	if creds.Server == "" {
		return nil, fmt.Errorf("DOKS cluster %s has no API server yet", cl.Name)
	}
	user := &clientcmdapi.AuthInfo{
		Token:                 creds.Token,
		ClientCertificateData: creds.ClientCertificateData,
		ClientKeyData:         creds.ClientKeyData,
	}
	if user.Token == "" && len(user.ClientCertificateData) == 0 {
		return nil, fmt.Errorf("DOKS cluster %s returned neither a token nor a client certificate", cl.Name)
	}
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[cl.Name] = &clientcmdapi.Cluster{Server: creds.Server, CertificateAuthorityData: creds.CertificateAuthorityData}
	cfg.AuthInfos[cl.Name] = user
	cfg.Contexts[cl.Name] = &clientcmdapi.Context{Cluster: cl.Name, AuthInfo: cl.Name}
	cfg.CurrentContext = cl.Name
	return clientcmd.Write(*cfg)
}
