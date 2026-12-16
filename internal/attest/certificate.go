package attest

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"slices"

	"github.com/google/go-tpm/tpm2"

	"hyperspike.io/crucible/api/v1alpha1"
)

var (
	// What makes a certificate one for an endorsement key (tcg-kp-EKCertificate).
	ekUsage = asn1.ObjectIdentifier{2, 23, 133, 8, 1}
	// TPM makers put the TPM's model in here, with no subject, which makes the
	// extension critical. crypto/x509 doesn't know that kind of name.
	subjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
)

// Makers are the TPM makers a site trusts.
type Makers struct{ roots, intermediates *x509.CertPool }

// ParseMakers reads the makers' certificates, in PEM. The ones that sign
// themselves are trusted, and the others only help to get to those.
func ParseMakers(bundle []byte) (*Makers, error) {
	m := &Makers{x509.NewCertPool(), x509.NewCertPool()}
	found := false
	for {
		var block *pem.Block
		if block, bundle = pem.Decode(bundle); block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		if c.CheckSignatureFrom(c) == nil {
			m.roots.AddCert(c)
			found = true
		} else {
			m.intermediates.AddCert(c)
		}
	}
	if !found {
		return nil, errors.New("there's no root certificate of a TPM maker in it")
	}
	return m, nil
}

// check says whether a maker vouches for an endorsement key, and which. The
// error says why it's Unverified.
func (m *Makers) check(endorsementKey, certificate []byte) (v1alpha1.TPMCertificate, string, error) {
	if len(certificate) == 0 {
		return v1alpha1.TPMMissing, "", nil
	}
	issuer, err := m.verify(endorsementKey, certificate)
	if err != nil {
		return v1alpha1.TPMUnverified, "", err
	}
	return v1alpha1.TPMVerified, issuer, nil
}

func (m *Makers) verify(endorsementKey, certificate []byte) (string, error) {
	if m == nil {
		return "", errors.New("no TPM maker is trusted")
	}
	// Some TPMs return all of the space it's stored in.
	var der asn1.RawValue
	if _, err := asn1.Unmarshal(certificate, &der); err != nil {
		return "", err
	}
	c, err := x509.ParseCertificate(der.FullBytes)
	if err != nil {
		return "", err
	}
	public, err := parse[tpm2.TPMTPublic](endorsementKey)
	if err != nil {
		return "", err
	}
	key, err := tpm2.Pub(*public)
	if err != nil {
		return "", err
	}
	ec, ok := key.(*ecdsa.PublicKey)
	if !ok || !ec.Equal(c.PublicKey) {
		return "", errors.New("the certificate is for another key")
	}
	// A maker's other certificates say nothing about where the key is.
	if !slices.ContainsFunc(c.UnknownExtKeyUsage, ekUsage.Equal) {
		return "", errors.New("the certificate isn't for an endorsement key")
	}
	c.UnhandledCriticalExtensions = slices.DeleteFunc(c.UnhandledCriticalExtensions, subjectAltName.Equal)
	_, err = c.Verify(x509.VerifyOptions{
		Roots: m.roots, Intermediates: m.intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		// The key is in the TPM for good. A certificate that has run out since
		// it was issued still says so.
		CurrentTime: c.NotBefore,
	})
	if err != nil {
		return "", err
	}
	return c.Issuer.String(), nil
}
