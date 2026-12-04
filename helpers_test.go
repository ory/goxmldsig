package dsig

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
)

// newCertificate returns a self-signed certificate for key.
func newCertificate(t *testing.T, key crypto.Signer, commonName string) *x509.Certificate {
	t.Helper()

	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// newSigningContext returns an exclusive canonicalization signing context
// for key, and the certificate it puts in KeyInfo.
func newSigningContext(t *testing.T, key crypto.Signer, commonName string) (*SigningContext, *x509.Certificate) {
	t.Helper()

	cert := newCertificate(t, key, commonName)
	ctx, err := NewSigningContext(key, [][]byte{cert.Raw})
	require.NoError(t, err)
	ctx.Canonicalizer = MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	return ctx, cert
}

func newValidationContext(certs ...*x509.Certificate) *ValidationContext {
	return NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: certs})
}

func newAuthnRequest(t *testing.T) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_a1b2c3" Version="2.0" IssueInstant="2026-12-03T10:00:00Z"><saml:Issuer>https://sp.example.com</saml:Issuer><samlp:Extensions/><samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>`))
	return doc.Root()
}

// roundTrip serializes and parses el, as the receiver of a message does.
func roundTrip(t *testing.T, el *etree.Element) *etree.Element {
	t.Helper()

	doc := etree.NewDocument()
	doc.SetRoot(el.Copy())
	s, err := doc.WriteToString()
	require.NoError(t, err)

	parsed := etree.NewDocument()
	require.NoError(t, parsed.ReadFromString(s))
	return parsed.Root()
}
