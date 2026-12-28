package nodeapi

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Port is where every node's agent serves its API.
const Port = "7445"

// Credentials are the machine CA, which the agents' certificates come from,
// and a client certificate from it, in one of the API's groups, with its key.
// All three are in PEM.
type Credentials struct {
	CA, Certificate, Key []byte
}

// Dial connects to the agent of the node at address, a host or host:port.
// The agent's certificate has to be for the host as it's given: the node's
// name, or one of its addresses.
func Dial(address string, creds Credentials) (*grpc.ClientConn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		host, port = address, Port
	}
	if host == "" {
		return nil, fmt.Errorf("%q names no node", address)
	}
	return DialNamed(net.JoinHostPort(host, port), host, creds)
}

// DialNamed connects to the agent at address, host:port, whose certificate
// has to be for name: the node's, when address is one of its addresses.
func DialNamed(address, name string, creds Credentials) (*grpc.ClientConn, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(creds.CA) {
		return nil, errors.New("the machine CA isn't a certificate in PEM")
	}
	pair, err := tls.X509KeyPair(creds.Certificate, creds.Key)
	if err != nil {
		return nil, fmt.Errorf("the client certificate and key: %w", err)
	}
	config := &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{pair}, ServerName: name, MinVersion: tls.VersionTLS13,
	}
	return grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(config)))
}
