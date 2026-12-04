//go:build !go1.27

package dsig

import (
	"crypto"
	"crypto/x509"
	"errors"
)

var errMLDSAUnsupported = errors.New("ML-DSA signatures require Go 1.27 or later")

func mldsaSignatureMethodForKey(crypto.PublicKey) (string, bool) {
	return "", false
}

func signMLDSA(crypto.Signer, []byte, string) ([]byte, error) {
	return nil, errMLDSAUnsupported
}

func verifyMLDSA(*x509.Certificate, string, []byte, []byte, string) error {
	return errMLDSAUnsupported
}
