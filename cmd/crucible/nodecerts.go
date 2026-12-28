package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	nodeapi "hyperspike.io/crucible/internal/nodeapi/v1"
)

// certificate has a control-plane node's agent issue a certificate from the
// machine CA, for a person or a tool, so that the first admin's, which lasts
// ten years, can stay offline.
func (f *nodeFlags) certificate(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("node certificate", flag.ContinueOnError)
	fs.SetOutput(out)
	name := fs.String("name", "", "who it's for, its CN: letters, digits and -_.@")
	role := fs.String("role", "viewer", "admin, for every call, or viewer, for those that only read")
	life := fs.Duration("life", 90*24*time.Hour, "how long it lasts, from an hour to a year")
	keyPath := fs.String("key", "", "the key it's for, in PEM; made if there's no such file")
	output := fs.String("o", "", "the file to write the certificate to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *keyPath == "" || *output == "" {
		return errors.New("usage: crucible node certificate --name <name> [--role viewer|admin] [--life 2160h] " +
			"--key <file> -o <file>")
	}
	key, made, err := loadOrMakeKey(*keyPath)
	if err != nil {
		return err
	}
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return err
	}
	agent, done, err := f.one("certificate")
	if err != nil {
		return err
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	answer, err := agent.IssueCertificate(ctx, &nodeapi.IssueCertificateRequest{
		PublicKey: public, Name: *name, Role: *role, LifeSeconds: uint64(life.Seconds()),
	})
	if err != nil {
		return err
	}
	cert, err := parseCertificate([]byte(answer.GetCertificate()))
	if err != nil {
		return fmt.Errorf("the agent's answer: %w", err)
	}
	if err := os.WriteFile(*output, []byte(answer.GetCertificate()), 0o644); err != nil { //nolint:gosec // a certificate
		return err
	}
	if made {
		_, _ = fmt.Fprintf(out, "made a key in %s\n", *keyPath)
	}
	_, _ = fmt.Fprintf(out, "wrote %s's certificate, %s, serial %s, until %s, to %s\n", *name, cert.Subject,
		hex.EncodeToString(cert.SerialNumber.Bytes()), cert.NotAfter.Format(time.RFC3339), *output)
	return nil
}

// loadOrMakeKey reads a P-256 key, or makes one where there's none, so that
// the key never leaves the machine that uses it.
func loadOrMakeKey(path string) (*ecdsa.PrivateKey, bool, error) {
	content, err := os.ReadFile(path) //nolint:gosec // the person's own file
	if errors.Is(err, os.ErrNotExist) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, false, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, false, err
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) //nolint:gosec // the person's own
		if err != nil {
			return nil, false, err
		}
		if err := pem.Encode(file, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
			_ = file.Close()
			return nil, false, err
		}
		return key, true, file.Close()
	}
	if err != nil {
		return nil, false, err
	}
	block, _ := pem.Decode(content)
	if block == nil {
		return nil, false, fmt.Errorf("%s isn't a key in PEM", path)
	}
	var parsed any
	switch block.Type {
	case "EC PRIVATE KEY":
		parsed, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		parsed, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", path, err)
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, false, fmt.Errorf("%s isn't a P-256 key", path)
	}
	return key, false, nil
}

const pemCertificate = "CERTIFICATE"

func parseCertificate(content []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(content)
	if block == nil || block.Type != pemCertificate {
		return nil, errors.New("not a certificate in PEM")
	}
	return x509.ParseCertificate(block.Bytes)
}

// serialNumbers reads what to revoke: certificates' files, or their serial
// numbers in hex, as `crucible node certificate` prints them.
func serialNumbers(args []string) ([][]byte, error) {
	var serials [][]byte
	for _, arg := range args {
		if content, err := os.ReadFile(arg); err == nil { //nolint:gosec // the person's own file
			cert, err := parseCertificate(content)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", arg, err)
			}
			serials = append(serials, cert.SerialNumber.Bytes())
			continue
		}
		n, ok := new(big.Int).SetString(strings.ReplaceAll(strings.TrimPrefix(arg, "0x"), ":", ""), 16)
		if !ok || n.Sign() <= 0 {
			return nil, fmt.Errorf("%q is neither a certificate's file nor a serial number in hex", arg)
		}
		serials = append(serials, n.Bytes())
	}
	return serials, nil
}

// revoke revokes certificates on the first of the nodes that's a
// control-plane node, then gives the list to the others. Nodes it doesn't
// reach get it through their Nodes, while the API server works.
func (f *nodeFlags) revoke(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: crucible node revoke <certificate file|serial in hex> [more]")
	}
	serials, err := serialNumbers(args)
	if err != nil {
		return err
	}
	var list *nodeapi.RevocationList
	var by string
	var failed []error
	for _, node := range f.nodes {
		answer, err := f.call(ctx, node, func(ctx context.Context, agent nodeapi.AgentClient) (any, error) {
			return agent.RevokeCertificates(ctx, &nodeapi.RevokeCertificatesRequest{SerialNumbers: serials})
		})
		if status.Code(err) == codes.FailedPrecondition {
			continue // Not a control-plane node, or one without the machine CA.
		}
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", node, err))
			if status.Code(err) == codes.InvalidArgument {
				return errors.Join(failed...)
			}
			continue
		}
		list, by = answer.(*nodeapi.RevocationList), node
		break
	}
	if list == nil {
		failed = append(failed, errors.New("none of the nodes is a control-plane node that could revoke them"))
		return errors.Join(failed...)
	}
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NODE\tLIST\tCHANGED")
	_, _ = fmt.Fprintf(w, "%s\t%d\ttrue\n", by, list.GetNumber())
	for _, node := range f.nodes {
		if node == by {
			continue
		}
		answer, err := f.call(ctx, node, func(ctx context.Context, agent nodeapi.AgentClient) (any, error) {
			return agent.PutRevocations(ctx, &nodeapi.PutRevocationsRequest{Crl: list.GetCrl()})
		})
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", node, err))
			continue
		}
		put := answer.(*nodeapi.PutRevocationsResponse)
		_, _ = fmt.Fprintf(w, "%s\t%d\t%t\n", node, put.GetNumber(), put.GetChanged())
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return errors.Join(failed...)
}

// revocations shows each node's list, to see that it got there.
func (f *nodeFlags) revocations(ctx context.Context, out io.Writer) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NODE\tLIST\tREVOKED")
	var failed []error
	var lists []*x509.RevocationList
	for _, node := range f.nodes {
		answer, err := f.call(ctx, node, func(ctx context.Context, agent nodeapi.AgentClient) (any, error) {
			return agent.Revocations(ctx, &nodeapi.RevocationsRequest{})
		})
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: %w", node, err))
			continue
		}
		got := answer.(*nodeapi.RevocationList)
		if len(got.GetCrl()) == 0 {
			_, _ = fmt.Fprintf(w, "%s\t-\t0\n", node)
			continue
		}
		list, err := x509.ParseRevocationList(got.GetCrl())
		if err != nil {
			failed = append(failed, fmt.Errorf("%s: its list: %w", node, err))
			continue
		}
		lists = append(lists, list)
		_, _ = fmt.Fprintf(w, "%s\t%d\t%d\n", node, got.GetNumber(), len(list.RevokedCertificateEntries))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	if len(f.nodes) == 1 && len(lists) == 1 {
		for _, entry := range lists[0].RevokedCertificateEntries {
			_, _ = fmt.Fprintf(out, "%s\t%s\n", hex.EncodeToString(entry.SerialNumber.Bytes()),
				entry.RevocationTime.Format(time.RFC3339))
		}
	}
	return errors.Join(failed...)
}

// call makes one call to one node, within the timeout.
func (f *nodeFlags) call(
	ctx context.Context, node string, do func(context.Context, nodeapi.AgentClient) (any, error),
) (any, error) {
	agent, done, err := f.openConnection(node, f.credentials)
	if err != nil {
		return nil, err
	}
	defer done()
	ctx, cancel := context.WithTimeout(ctx, f.timeout)
	defer cancel()
	return do(ctx, agent)
}
