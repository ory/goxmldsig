//go:build go1.27

package dsig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"fmt"
)

func mldsaParameters(algorithmID string) (mldsa.Parameters, bool) {
	switch algorithmID {
	case MLDSA44SignatureMethod:
		return mldsa.MLDSA44(), true
	case MLDSA65SignatureMethod:
		return mldsa.MLDSA65(), true
	case MLDSA87SignatureMethod:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// mldsaSignatureMethodForKey returns the ML-DSA signature method for pub, or false
// if pub is not an ML-DSA public key.
func mldsaSignatureMethodForKey(pub crypto.PublicKey) (string, bool) {
	pk, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return "", false
	}
	switch pk.Parameters() {
	case mldsa.MLDSA44():
		return MLDSA44SignatureMethod, true
	case mldsa.MLDSA65():
		return MLDSA65SignatureMethod, true
	case mldsa.MLDSA87():
		return MLDSA87SignatureMethod, true
	}
	return "", false
}

func signMLDSA(signer crypto.Signer, message []byte, context string) ([]byte, error) {
	return signer.Sign(rand.Reader, message, &mldsa.Options{Context: context})
}

func verifyMLDSA(cert *x509.Certificate, algorithmID string, message, signature []byte, context string) error {
	params, ok := mldsaParameters(algorithmID)
	if !ok {
		return fmt.Errorf("unknown ML-DSA signature method: %s", algorithmID)
	}

	pk, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || pk.Parameters() != params {
		return fmt.Errorf("signature method %s requires an %s public key", algorithmID, params)
	}

	return mldsa.Verify(pk, message, signature, &mldsa.Options{Context: context})
}
