package acme

import (
	"sync/atomic"

	"github.com/go-acme/lego/v5/certcrypto"
)

var certKeyType atomic.Value

// SetCertKeyType sets the key type of certificates requested from now on.
func SetCertKeyType(k certcrypto.KeyType) {
	certKeyType.Store(k)
}

// CertKeyType is the key type of new certificates (ECDSA P-384 unless set).
func CertKeyType() certcrypto.KeyType {
	if k, ok := certKeyType.Load().(certcrypto.KeyType); ok {
		return k
	}
	return certcrypto.EC384
}
