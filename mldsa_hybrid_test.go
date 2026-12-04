//go:build go1.27

package dsig

import (
	"crypto/mldsa"
	"testing"

	"github.com/beevik/etree"
	"github.com/stretchr/testify/require"
)

// TestMLDSASeparateHybrid signs an AuthnRequest as in Müller and Oupický,
// PoPETs 2024, Section 7.2.2: ML-DSA in Extensions, excluding the classical
// signature with an XPath Filter 2.0 subtract transform, and RSA-SHA256 at the
// root, covering the ML-DSA signature.
func TestMLDSASeparateHybrid(t *testing.T) {
	const signatureContext = "saml-authn-request"

	for _, tc := range []struct {
		params mldsa.Parameters
		method string
	}{
		{params: mldsa.MLDSA44(), method: MLDSA44SignatureMethod},
		{params: mldsa.MLDSA65(), method: MLDSA65SignatureMethod},
		{params: mldsa.MLDSA87(), method: MLDSA87SignatureMethod},
	} {
		t.Run(tc.params.String(), func(t *testing.T) {
			key, pqCert := newMLDSAKeyAndCert(t, tc.params)
			pqCtx := newMLDSASigningContext(t, key, pqCert)
			pqCtx.SignatureContext = signatureContext
			rootCtx, rootCert := newRSASigningContext(t)
			require.Equal(t, RSASHA256SignatureMethod, rootCtx.GetSignatureMethodIdentifier())

			signed := signSeparateHybrid(t, newAuthnRequest(t), pqCtx, rootCtx)
			require.Equal(t, tc.method, extensionsSignature(signed).FindElement("./SignedInfo/SignatureMethod").SelectAttrValue(AlgorithmAttr, ""))
			require.Equal(t, RSASHA256SignatureMethod, rootSignature(signed).FindElement("./SignedInfo/SignatureMethod").SelectAttrValue(AlgorithmAttr, ""))

			expected := signatureContext
			pqValidator := newValidationContext(pqCert)
			pqValidator.SignatureContext = &expected
			rootValidator := newValidationContext(rootCert)
			validateBoth := func(el *etree.Element) (rootErr, pqErr error) {
				_, rootErr = rootValidator.ValidateSignatureElement(el, rootSignature(el))
				_, pqErr = pqValidator.ValidateSignatureElement(el, extensionsSignature(el))
				return rootErr, pqErr
			}

			rootErr, pqErr := validateBoth(signed)
			require.NoError(t, rootErr)
			require.NoError(t, pqErr)

			t.Run("tampered content", func(t *testing.T) {
				tampered := signed.Copy()
				tampered.FindElement("./Issuer").SetText("https://attacker.example.com")
				rootErr, pqErr := validateBoth(tampered)
				require.Error(t, rootErr)
				require.Error(t, pqErr)
			})

			t.Run("tampered RSA signature", func(t *testing.T) {
				tampered := signed.Copy()
				flipSignatureValueBit(t, rootSignature(tampered))
				rootErr, pqErr := validateBoth(tampered)
				require.Error(t, rootErr)
				require.NoError(t, pqErr)
			})

			t.Run("tampered ML-DSA signature", func(t *testing.T) {
				tampered := signed.Copy()
				flipSignatureValueBit(t, extensionsSignature(tampered))
				rootErr, pqErr := validateBoth(tampered)
				require.Error(t, rootErr)
				require.ErrorContains(t, pqErr, "mldsa: invalid signature")
			})

			t.Run("wrong signature context", func(t *testing.T) {
				wrong := "saml-response"
				validator := newValidationContext(pqCert)
				validator.SignatureContext = &wrong
				_, err := validator.ValidateSignatureElement(signed, extensionsSignature(signed))
				require.ErrorContains(t, err, "SignatureContext does not match")
			})

			t.Run("stripped ML-DSA signature", func(t *testing.T) {
				stripped := signed.Copy()
				removeElement(extensionsSignature(stripped))
				rootErr, pqErr := validateBoth(stripped)
				require.Error(t, rootErr)
				require.ErrorIs(t, pqErr, ErrMissingSignature)
			})
		})
	}
}

func TestMLDSASeparateHybridCertificateMismatch(t *testing.T) {
	key, pqCert := newMLDSAKeyAndCert(t, mldsa.MLDSA65())
	rootCtx, rootCert := newRSASigningContext(t)
	signed := signSeparateHybrid(t, newAuthnRequest(t), newMLDSASigningContext(t, key, pqCert), rootCtx)

	t.Run("RSA certificate for the ML-DSA signature", func(t *testing.T) {
		withoutKeyInfo := signed.Copy()
		sig := extensionsSignature(withoutKeyInfo)
		sig.RemoveChild(sig.FindElement("./KeyInfo"))
		_, err := newValidationContext(rootCert).ValidateSignatureElement(withoutKeyInfo, sig)
		require.ErrorContains(t, err, "requires an ML-DSA-65 public key")
	})

	t.Run("ML-DSA certificate for the RSA signature", func(t *testing.T) {
		_, err := newValidationContext(pqCert).ValidateSignatureElement(signed, rootSignature(signed))
		require.Error(t, err)
	})

	t.Run("both certificates trusted", func(t *testing.T) {
		validator := newValidationContext(pqCert, rootCert)
		_, err := validator.ValidateSignatureElement(signed, extensionsSignature(signed))
		require.NoError(t, err)
		_, err = validator.ValidateSignatureElement(signed, rootSignature(signed))
		require.NoError(t, err)
	})
}
