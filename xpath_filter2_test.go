package dsig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"testing"

	"github.com/beevik/etree"
	"github.com/russellhaering/goxmldsig/etreeutils"
	"github.com/stretchr/testify/require"
)

const (
	samlProtocolNamespace  = "urn:oasis:names:tc:SAML:2.0:protocol"
	samlAssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion"
)

// separateHybridFilter excludes the classical signature, the first
// ds:Signature child of the SAML protocol message, from the digest of the
// signature in Extensions (Müller and Oupický, PoPETs 2024, Section 7.2.2).
var separateHybridFilter = XPathFilter{
	Filter: XPathFilterSubtract,
	XPath:  "/samlp:*/ds:Signature[1]",
	Namespaces: map[string]string{
		"samlp": samlProtocolNamespace,
		"ds":    Namespace,
	},
}

// signSeparateHybrid signs el first with extensionsCtx, placing the signature
// in Extensions and excluding the signature at the root from its digest, and
// then with rootCtx, placing that signature after Issuer as SAML requires.
func signSeparateHybrid(t *testing.T, el *etree.Element, extensionsCtx, rootCtx *SigningContext) *etree.Element {
	t.Helper()

	el = el.Copy()

	extensionsCtx.XPathFilters = []XPathFilter{separateHybridFilter}
	extensionsSig, err := extensionsCtx.ConstructSignature(el, true)
	require.NoError(t, err)
	extensions := el.FindElement("./Extensions")
	require.NotNil(t, extensions)
	extensions.AddChild(extensionsSig)

	rootSig, err := rootCtx.ConstructSignature(el, true)
	require.NoError(t, err)
	issuer := el.FindElement("./Issuer")
	el.InsertChildAt(issuer.Index()+1, rootSig)

	return roundTrip(t, el)
}

func rootSignature(el *etree.Element) *etree.Element {
	return el.FindElement("./Signature")
}

func extensionsSignature(el *etree.Element) *etree.Element {
	return el.FindElement("./Extensions/Signature")
}

// resign recomputes the SignatureValue of sigEl after its SignedInfo has been
// edited, so that a test can reach the processing that follows the
// SignedInfo signature check.
func resign(t *testing.T, ctx *SigningContext, sigEl *etree.Element) {
	t.Helper()

	signedInfo := sigEl.FindElement("./SignedInfo")
	nsCtx, err := etreeutils.NSBuildParentContext(signedInfo)
	require.NoError(t, err)
	detached, err := etreeutils.NSDetatch(nsCtx, signedInfo)
	require.NoError(t, err)
	canonical, err := ctx.Canonicalizer.Canonicalize(detached)
	require.NoError(t, err)
	signature, err := ctx.sign(canonical)
	require.NoError(t, err)
	sigEl.FindElement("./SignatureValue").SetText(base64.StdEncoding.EncodeToString(signature))
}

func newECDSASigningContext(t *testing.T) (*SigningContext, *x509.Certificate) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	ctx, cert := newSigningContext(t, key, "ecdsa")
	ctx.Hash = crypto.SHA384
	return ctx, cert
}

func newRSASigningContext(t *testing.T) (*SigningContext, *x509.Certificate) {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return newSigningContext(t, key, "rsa")
}

func TestParseXPathFilter(t *testing.T) {
	lookup := func(prefix string) (string, error) {
		switch prefix {
		case "samlp":
			return samlProtocolNamespace, nil
		case "ds":
			return Namespace, nil
		case "none":
			return "", nil
		}
		return "", etreeutils.ErrUndeclaredNSPrefix{Prefix: prefix}
	}

	for _, tc := range []struct {
		expression string
		expected   []xpathStep
	}{
		{
			expression: "/samlp:*/ds:Signature[1]",
			expected: []xpathStep{
				{namespace: samlProtocolNamespace, local: "*"},
				{namespace: Namespace, local: "Signature", position: 1},
			},
		},
		{
			expression: "\n  / samlp:* / ds:Signature [ 1 ] \n",
			expected: []xpathStep{
				{namespace: samlProtocolNamespace, local: "*"},
				{namespace: Namespace, local: "Signature", position: 1},
			},
		},
		{
			expression: "/*/samlp:Extensions/ds:Signature[12]",
			expected: []xpathStep{
				{local: "*"},
				{namespace: samlProtocolNamespace, local: "Extensions"},
				{namespace: Namespace, local: "Signature", position: 12},
			},
		},
	} {
		t.Run(tc.expression, func(t *testing.T) {
			steps, err := parseXPathFilter(tc.expression, lookup)
			require.NoError(t, err)
			require.Equal(t, tc.expected, steps)
		})
	}

	for _, expression := range []string{
		"",
		"   ",
		"/",
		"//ds:Signature",
		"/samlp:*//ds:Signature",
		"samlp:*/ds:Signature",
		"./ds:Signature",
		"/samlp:*/Signature",
		"/samlp:*/ds:Signature[0]",
		"/samlp:*/ds:Signature[-1]",
		"/samlp:*/ds:Signature[last()]",
		"/samlp:*/ds:Signature[1][1]",
		"/samlp:*/ds:Signature[1",
		"/samlp:*/ds:Signature[@Id='x']",
		"/samlp:*/ds:Signature[99999999999999999999]",
		"/samlp:*/ds:Signature | /samlp:*/samlp:Extensions",
		"/samlp:*/@ID",
		"/samlp:*/..",
		"/samlp:*/.",
		"/samlp:*/text()",
		"/samlp:*/child::ds:Signature",
		"/samlp:*/ancestor::ds:Signature",
		"/samlp:*/ds:*:Signature",
		"/samlp:*/ds:Sig nature",
		"/samlp:*/ds:1Signature",
		"here()/ancestor::ds:Signature[1]",
		"id('_hybrid')",
		"/undeclared:*",
		"/xml:*",
		"/xmlns:*",
		"/none:*",
		"/$var",
	} {
		t.Run("reject "+expression, func(t *testing.T) {
			_, err := parseXPathFilter(expression, lookup)
			require.ErrorContains(t, err, "unsupported XPath filter expression")
		})
	}
}

func TestSelectXPath(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(`<p:Response xmlns:p="`+samlProtocolNamespace+`" xmlns:ds="`+Namespace+`">`+
		`<ds:Signature Id="a"/>`+
		`<p:Extensions><ds:Signature Id="b"/></p:Extensions>`+
		`<Signature xmlns="`+Namespace+`" Id="c"/>`+
		`<other:Signature xmlns:other="urn:other" Id="d"/>`+
		`<Unqualified Id="e"/>`+
		`</p:Response>`))
	root := doc.Root()

	namespaces := map[string]string{
		"samlp": samlProtocolNamespace,
		"dsig":  Namespace,
		"other": "urn:other",
		"saml":  samlAssertionNamespace,
	}
	lookup := func(prefix string) (string, error) {
		return namespaces[prefix], nil
	}
	ids := func(t *testing.T, expression string) []string {
		steps, err := parseXPathFilter(expression, lookup)
		require.NoError(t, err)
		selected, err := selectXPath(root, steps)
		require.NoError(t, err)
		ids := []string{}
		for _, el := range selected {
			ids = append(ids, el.SelectAttrValue("Id", ""))
		}
		return ids
	}

	require.Equal(t, []string{"a"}, ids(t, "/samlp:*/dsig:Signature[1]"), "prefixes are matched by namespace URI")
	require.Equal(t, []string{"c"}, ids(t, "/samlp:*/dsig:Signature[2]"), "default namespace declarations apply")
	require.Equal(t, []string{"a", "c"}, ids(t, "/samlp:*/dsig:Signature"))
	require.Equal(t, []string{}, ids(t, "/samlp:*/dsig:Signature[3]"))
	require.Equal(t, []string{"b"}, ids(t, "/samlp:Response/samlp:Extensions/dsig:Signature"))
	require.Equal(t, []string{"d"}, ids(t, "/*/other:*"))
	require.Equal(t, []string{"b"}, ids(t, "/*/*/*"))
	require.Equal(t, []string{"a", "", "c", "d", "e"}, ids(t, "/*/*"))
	require.Equal(t, []string{}, ids(t, "/saml:*/dsig:Signature"), "the first step matches the document element only")
	require.Equal(t, []string{}, ids(t, "/samlp:*[2]/dsig:Signature"), "the document element has no siblings")

	steps, err := parseXPathFilter("/samlp:*", lookup)
	require.NoError(t, err)
	_, err = selectXPath(root, steps)
	require.ErrorContains(t, err, "must not select the signed element")
}

func TestXPathFilterSeparateHybrid(t *testing.T) {
	extensionsCtx, extensionsCert := newECDSASigningContext(t)
	rootCtx, rootCert := newRSASigningContext(t)
	signed := signSeparateHybrid(t, newAuthnRequest(t), extensionsCtx, rootCtx)

	transform := extensionsSignature(signed).FindElement("./SignedInfo/Reference/Transforms/Transform")
	require.Equal(t, XPathFilter2AlgorithmId.String(), transform.SelectAttrValue(AlgorithmAttr, ""))
	xpath := transform.FindElement("./XPath")
	require.Equal(t, XPathFilter2AlgorithmId.String(), xpath.NamespaceURI())
	require.Equal(t, XPathFilterSubtract, xpath.SelectAttrValue(FilterAttr, ""))
	require.Equal(t, separateHybridFilter.XPath, xpath.Text())

	extensionsValidator := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{extensionsCert}})
	rootValidator := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{rootCert}})

	validated, err := extensionsValidator.ValidateSignatureElement(signed, extensionsSignature(signed))
	require.NoError(t, err)
	require.Nil(t, rootSignature(validated), "the root signature is not covered by the signature in Extensions")
	require.NotNil(t, validated.FindElement("./Extensions"))
	require.Nil(t, extensionsSignature(validated))

	validated, err = rootValidator.ValidateSignatureElement(signed, rootSignature(signed))
	require.NoError(t, err)
	require.NotNil(t, extensionsSignature(validated), "the root signature covers the signature in Extensions")

	validated, err = rootValidator.Validate(signed)
	require.NoError(t, err, "Validate uses the first signature, at the root")
	require.NotNil(t, extensionsSignature(validated))

	t.Run("signature with the wrong key", func(t *testing.T) {
		_, err := rootValidator.ValidateSignatureElement(signed, extensionsSignature(signed))
		require.Error(t, err)
	})

	t.Run("signature outside the element", func(t *testing.T) {
		_, err := rootValidator.ValidateSignatureElement(signed, newAuthnRequest(t))
		require.ErrorContains(t, err, "not a descendant")
	})

	t.Run("element that is not a signature", func(t *testing.T) {
		_, err := rootValidator.ValidateSignatureElement(signed, signed.FindElement("./Issuer"))
		require.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("signature that does not reference the element", func(t *testing.T) {
		other := signed.Copy()
		other.CreateAttr("ID", "_other")
		_, err := rootValidator.ValidateSignatureElement(other, rootSignature(other))
		require.ErrorIs(t, err, ErrMissingSignature)
	})

	t.Run("signing after the excluded signature exists", func(t *testing.T) {
		el := newAuthnRequest(t)
		rootSig, err := rootCtx.ConstructSignature(el, true)
		require.NoError(t, err)
		el.InsertChildAt(el.FindElement("./Issuer").Index()+1, rootSig)

		lateCtx, lateCert := newECDSASigningContext(t)
		lateCtx.XPathFilters = []XPathFilter{separateHybridFilter}
		lateSig, err := lateCtx.ConstructSignature(el, true)
		require.NoError(t, err)
		el.FindElement("./Extensions").AddChild(lateSig)
		el = roundTrip(t, el)

		validator := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{lateCert}})
		_, err = validator.ValidateSignatureElement(el, extensionsSignature(el))
		require.NoError(t, err)
	})
}

func readCertificate(t *testing.T, path string) *x509.Certificate {
	t.Helper()

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	block, _ := pem.Decode(data)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert
}

// TestXPathFilterSantuarioInterop validates a separate hybrid AuthnRequest
// signed by Apache Santuario 4.0.4: RSA-SHA512 in Extensions, with the XPath
// Filter 2.0 transform built as in the OpenSAML fork of Müller and Oupický, and
// RSA-SHA256 at the root. Santuario has no ML-DSA, so both signatures are
// classical.
func TestXPathFilterSantuarioInterop(t *testing.T) {
	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromFile("testdata/separate-hybrid-santuario.xml"))
	signed := doc.Root()

	extensionsValidator := NewDefaultValidationContext(&MemoryX509CertificateStore{
		Roots: []*x509.Certificate{readCertificate(t, "testdata/separate-hybrid-santuario-extensions.crt")},
	})
	rootValidator := NewDefaultValidationContext(&MemoryX509CertificateStore{
		Roots: []*x509.Certificate{readCertificate(t, "testdata/separate-hybrid-santuario-root.crt")},
	})

	validated, err := extensionsValidator.ValidateSignatureElement(signed, extensionsSignature(signed))
	require.NoError(t, err)
	require.Nil(t, rootSignature(validated))
	require.Equal(t, "subject@example.com", validated.FindElement("./Subject/NameID").Text())

	_, err = rootValidator.ValidateSignatureElement(signed, rootSignature(signed))
	require.NoError(t, err)

	_, err = rootValidator.Validate(signed)
	require.NoError(t, err)

	tampered := signed.Copy()
	tampered.FindElement("./Subject/NameID").SetText("attacker@example.com")
	_, err = extensionsValidator.ValidateSignatureElement(tampered, extensionsSignature(tampered))
	require.Error(t, err)
}

func TestXPathFilterNamespaceContext(t *testing.T) {
	// The prefixes p and d are declared only on the XPath element. Exclusive
	// canonicalization drops them from the signed SignedInfo, so the
	// validator must take them from the document.
	extensionsCtx, extensionsCert := newECDSASigningContext(t)
	extensionsCtx.XPathFilters = []XPathFilter{{
		Filter:     XPathFilterSubtract,
		XPath:      "/p:*/d:Signature[1]",
		Namespaces: map[string]string{"p": samlProtocolNamespace, "d": Namespace},
	}}

	el := newAuthnRequest(t)
	extensionsSig, err := extensionsCtx.ConstructSignature(el, true)
	require.NoError(t, err)
	el.FindElement("./Extensions").AddChild(extensionsSig)

	rootCtx, _ := newRSASigningContext(t)
	rootSig, err := rootCtx.ConstructSignature(el, true)
	require.NoError(t, err)
	el.InsertChildAt(el.FindElement("./Issuer").Index()+1, rootSig)
	signed := roundTrip(t, el)

	xpath := extensionsSignature(signed).FindElement("./SignedInfo/Reference/Transforms/Transform/XPath")
	require.Equal(t, samlProtocolNamespace, xpath.SelectAttrValue("xmlns:p", ""))

	validator := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{extensionsCert}})
	_, err = validator.ValidateSignatureElement(signed, extensionsSignature(signed))
	require.NoError(t, err)

	t.Run("rebound prefix", func(t *testing.T) {
		tampered := signed.Copy()
		xpath := extensionsSignature(tampered).FindElement("./SignedInfo/Reference/Transforms/Transform/XPath")
		xpath.CreateAttr("xmlns:d", "urn:other")
		_, err := validator.ValidateSignatureElement(tampered, extensionsSignature(tampered))
		require.Error(t, err, "the root signature is no longer excluded")
	})
}

func TestXPathFilterTampering(t *testing.T) {
	extensionsCtx, extensionsCert := newECDSASigningContext(t)
	rootCtx, rootCert := newRSASigningContext(t)
	signed := signSeparateHybrid(t, newAuthnRequest(t), extensionsCtx, rootCtx)

	extensionsValidator := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{extensionsCert}})
	rootValidator := NewDefaultValidationContext(&MemoryX509CertificateStore{Roots: []*x509.Certificate{rootCert}})
	validateBoth := func(el *etree.Element) (rootErr, extensionsErr error) {
		_, rootErr = rootValidator.ValidateSignatureElement(el, rootSignature(el))
		_, extensionsErr = extensionsValidator.ValidateSignatureElement(el, extensionsSignature(el))
		return rootErr, extensionsErr
	}

	t.Run("content", func(t *testing.T) {
		tampered := signed.Copy()
		tampered.FindElement("./Issuer").SetText("https://attacker.example.com")
		rootErr, extensionsErr := validateBoth(tampered)
		require.Error(t, rootErr)
		require.Error(t, extensionsErr)
	})

	t.Run("root signature value", func(t *testing.T) {
		tampered := signed.Copy()
		flipSignatureValueBit(t, rootSignature(tampered))
		rootErr, extensionsErr := validateBoth(tampered)
		require.Error(t, rootErr)
		require.NoError(t, extensionsErr, "the signature in Extensions does not cover the root signature")
	})

	t.Run("signature value in Extensions", func(t *testing.T) {
		tampered := signed.Copy()
		flipSignatureValueBit(t, extensionsSignature(tampered))
		rootErr, extensionsErr := validateBoth(tampered)
		require.Error(t, rootErr, "the root signature covers the signature in Extensions")
		require.Error(t, extensionsErr)
	})

	t.Run("decoy signature before the root signature", func(t *testing.T) {
		tampered := signed.Copy()
		decoy := tampered.CreateElement("Signature")
		decoy.Space = "ds"
		decoy.CreateAttr("xmlns:ds", Namespace)
		tampered.RemoveChild(decoy)
		tampered.InsertChildAt(tampered.FindElement("./Issuer").Index()+1, decoy)
		_, err := extensionsValidator.ValidateSignatureElement(tampered, extensionsSignature(tampered))
		require.Error(t, err, "the filter subtracts the decoy, so the root signature is digested")
	})

	t.Run("stripped signature in Extensions", func(t *testing.T) {
		stripped := signed.Copy()
		removeElement(extensionsSignature(stripped))

		_, err := rootValidator.ValidateSignatureElement(stripped, rootSignature(stripped))
		require.Error(t, err, "the root signature covers the signature in Extensions")

		_, err = extensionsValidator.ValidateSignatureElement(stripped, extensionsSignature(stripped))
		require.ErrorIs(t, err, ErrMissingSignature)
	})

	t.Run("stripped signature in Extensions and forged root signature", func(t *testing.T) {
		// An attacker who can forge the classical signature strips the other
		// one. Only a caller that requires both signatures detects it.
		forged := signed.Copy()
		removeElement(extensionsSignature(forged))
		removeElement(rootSignature(forged))
		rootSig, err := rootCtx.ConstructSignature(forged, true)
		require.NoError(t, err)
		forged.InsertChildAt(forged.FindElement("./Issuer").Index()+1, rootSig)
		forged = roundTrip(t, forged)

		_, err = rootValidator.Validate(forged)
		require.NoError(t, err)

		_, err = extensionsValidator.ValidateSignatureElement(forged, extensionsSignature(forged))
		require.ErrorIs(t, err, ErrMissingSignature)
	})

	t.Run("unsupported expression", func(t *testing.T) {
		tampered := signed.Copy()
		sig := extensionsSignature(tampered)
		sig.FindElement("./SignedInfo/Reference/Transforms/Transform/XPath").SetText("//ds:Signature")
		resign(t, extensionsCtx, sig)
		_, err := extensionsValidator.ValidateSignatureElement(tampered, sig)
		require.ErrorContains(t, err, "unsupported XPath filter expression")
	})

	t.Run("unsupported filter operation", func(t *testing.T) {
		tampered := signed.Copy()
		sig := extensionsSignature(tampered)
		sig.FindElement("./SignedInfo/Reference/Transforms/Transform/XPath").CreateAttr(FilterAttr, "intersect")
		resign(t, extensionsCtx, sig)
		_, err := extensionsValidator.ValidateSignatureElement(tampered, sig)
		require.ErrorContains(t, err, `unsupported XPath filter operation "intersect"`)
	})

	t.Run("transform without XPath", func(t *testing.T) {
		tampered := signed.Copy()
		sig := extensionsSignature(tampered)
		transform := sig.FindElement("./SignedInfo/Reference/Transforms/Transform")
		transform.RemoveChild(transform.FindElement("./XPath"))
		resign(t, extensionsCtx, sig)
		_, err := extensionsValidator.ValidateSignatureElement(tampered, sig)
		require.ErrorContains(t, err, "without XPath elements")
	})
}

func TestXPathFilterSigningErrors(t *testing.T) {
	el := newAuthnRequest(t)
	for name, filter := range map[string]XPathFilter{
		"union":                  {Filter: "union", XPath: "/samlp:*/ds:Signature[1]", Namespaces: separateHybridFilter.Namespaces},
		"unsupported expression": {Filter: XPathFilterSubtract, XPath: "//ds:Signature", Namespaces: separateHybridFilter.Namespaces},
		"undeclared prefix":      {Filter: XPathFilterSubtract, XPath: "/samlp:*/ds:Signature[1]"},
		"reserved prefix": {Filter: XPathFilterSubtract, XPath: "/samlp:*/ds:Signature[1]", Namespaces: map[string]string{
			"samlp": samlProtocolNamespace, "ds": Namespace, xpathFilter2Prefix: "urn:other",
		}},
		"selects the signed element": {Filter: XPathFilterSubtract, XPath: "/samlp:*", Namespaces: separateHybridFilter.Namespaces},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, _ := newRSASigningContext(t)
			ctx.XPathFilters = []XPathFilter{filter}
			_, err := ctx.ConstructSignature(el.Copy(), true)
			require.Error(t, err)
		})
	}
}

func flipSignatureValueBit(t *testing.T, sigEl *etree.Element) {
	t.Helper()

	signatureValue := sigEl.FindElement("./SignatureValue")
	raw, err := base64.StdEncoding.DecodeString(signatureValue.Text())
	require.NoError(t, err)
	raw[len(raw)/2] ^= 0x01
	signatureValue.SetText(base64.StdEncoding.EncodeToString(raw))
}
