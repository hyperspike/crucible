package aws

import (
	"context"
	"encoding/base64"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/sts"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/aws/aws-sdk-go-v2/aws"

	"hyperspike.io/crucible/api/v1alpha1"
)

// tokenPrefix starts every EKS bearer token.
const tokenPrefix = "k8s-aws-v1." //nolint:gosec // not a credential

// Kubeconfig returns a kubeconfig for a Ready cluster, holding an EKS
// bearer token: a presigned STS GetCallerIdentity URL that the API
// server's authenticator calls to learn who we are. It is good for
// fifteen minutes, which is long enough for the seed to install
// crucible-operator, and nothing longer-lived is written down.
//
// The token is the caller's own identity, so it only works if that
// identity has an access entry. The one that created the cluster does:
// clusters are created with bootstrapClusterCreatorAdminPermissions.
func (p *Provider) Kubeconfig(ctx context.Context, cl *v1alpha1.Cluster) ([]byte, error) {
	r, _ := p.in(cl)
	ekc, err := describeCluster(ctx, r, cl.Name)
	if err != nil {
		return nil, err
	}
	if ekc == nil {
		return nil, fmt.Errorf("EKS cluster %s does not exist", cl.Name)
	}
	if !owns(ekc.Tags, cl) {
		return nil, errNotOurs("EKS cluster", cl.Name, cl)
	}
	if ekc.CertificateAuthority == nil || aws.ToString(ekc.Endpoint) == "" {
		return nil, fmt.Errorf("EKS cluster %s has no endpoint yet", cl.Name)
	}
	ca, err := base64.StdEncoding.DecodeString(aws.ToString(ekc.CertificateAuthority.Data))
	if err != nil {
		return nil, fmt.Errorf("EKS cluster %s certificate authority: %w", cl.Name, err)
	}
	token, err := eksToken(ctx, r.presign, cl.Name)
	if err != nil {
		return nil, err
	}
	return kubeconfig(cl.Name, aws.ToString(ekc.Endpoint), ca, token)
}

// eksToken makes an EKS bearer token for cluster.
func eksToken(ctx context.Context, presign stsPresignAPI, cluster string) (string, error) {
	req, err := presign.PresignGetCallerIdentity(ctx, &sts.GetCallerIdentityInput{}, func(o *sts.PresignOptions) {
		o.ClientOptions = append(o.ClientOptions, sts.WithAPIOptions(
			// The header binds the token to this cluster.
			smithyhttp.SetHeaderValue("x-k8s-aws-id", cluster),
			smithyhttp.SetHeaderValue("X-Amz-Expires", "60"),
		))
	})
	if err != nil {
		return "", fmt.Errorf("presign EKS token: %w", err)
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString([]byte(req.URL)), nil
}

func kubeconfig(name, server string, ca []byte, token string) ([]byte, error) {
	cfg := clientcmdapi.NewConfig()
	cfg.Clusters[name] = &clientcmdapi.Cluster{Server: server, CertificateAuthorityData: ca}
	cfg.AuthInfos[name] = &clientcmdapi.AuthInfo{Token: token}
	cfg.Contexts[name] = &clientcmdapi.Context{Cluster: name, AuthInfo: name}
	cfg.CurrentContext = name
	return clientcmd.Write(*cfg)
}
