package tlscert

// Key types of the certificates Waymark creates, and key checks of
// certificates in the store.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sync/atomic"
)

// KeyType is the key of new ACME and self-signed certificates.
type KeyType string

const (
	KeyECDSAP384 KeyType = "ecdsa-p384"
	KeyRSA2048   KeyType = "rsa-2048"
	KeyRSA3072   KeyType = "rsa-3072"
	KeyRSA4096   KeyType = "rsa-4096"

	DefaultKeyType = KeyECDSAP384
)

// KeyTypes lists the key types in the order the settings page shows them.
var KeyTypes = []KeyType{KeyECDSAP384, KeyRSA2048, KeyRSA3072, KeyRSA4096}

func (k KeyType) Valid() bool {
	for _, t := range KeyTypes {
		if k == t {
			return true
		}
	}
	return false
}

// Name is the key type as people read it, e.g. "ECDSA P-384".
func (k KeyType) Name() string {
	switch k {
	case KeyECDSAP384:
		return "ECDSA P-384"
	case KeyRSA2048:
		return "RSA 2048"
	case KeyRSA3072:
		return "RSA 3072"
	case KeyRSA4096:
		return "RSA 4096"
	}
	return string(k)
}

// Generate creates a private key of this type.
func (k KeyType) Generate() (crypto.Signer, error) {
	switch k {
	case KeyECDSAP384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case KeyRSA2048:
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA3072:
		return rsa.GenerateKey(rand.Reader, 3072)
	case KeyRSA4096:
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, fmt.Errorf("unknown key type %q", k)
}

var currentKeyType atomic.Value

// SetKeyType sets the key type of certificates created from now on.
func SetKeyType(k KeyType) error {
	if !k.Valid() {
		return fmt.Errorf("unknown key type %q", k)
	}
	currentKeyType.Store(k)
	return nil
}

// CurrentKeyType is the key type of new certificates.
func CurrentKeyType() KeyType {
	if k, ok := currentKeyType.Load().(KeyType); ok {
		return k
	}
	return DefaultKeyType
}

// KeyTypeOf returns the KeyType of a public key, or "" for other keys.
func KeyTypeOf(pub any) KeyType {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		if p.Curve == elliptic.P384() {
			return KeyECDSAP384
		}
	case *rsa.PublicKey:
		switch p.N.BitLen() {
		case 2048:
			return KeyRSA2048
		case 3072:
			return KeyRSA3072
		case 4096:
			return KeyRSA4096
		}
	}
	return ""
}

// DescribeKey names a public key, e.g. "ECDSA P-256" or "RSA 2048".
func DescribeKey(pub any) string {
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + p.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", p.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "Unknown"
}

func isP256(pub any) bool {
	p, ok := pub.(*ecdsa.PublicKey)
	return ok && p.Curve == elliptic.P256()
}

func encodePrivateKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// KeyCheck describes the keys of a certificate file and its chain.
type KeyCheck struct {
	Key        string `json:"key"`        // the certificate's key, e.g. "RSA 2048"
	KeyP256    bool   `json:"keyP256"`    // the certificate's key is ECDSA P-256
	CAKeyP256  bool   `json:"caKeyP256"`  // a CA in the file, or the certificate itself when self-signed, has an ECDSA P-256 key
	ChainKnown bool   `json:"chainKnown"` // the file has the issuer, or the certificate is self-signed
}

// CheckCertificateKeys reads the PEM certificates in file: the first is the
// certificate, the rest its chain.
func CheckCertificateKeys(file string) (KeyCheck, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return KeyCheck{}, err
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		return KeyCheck{}, errors.New("no certificate in " + file)
	}
	leaf := certs[0]
	out := KeyCheck{Key: DescribeKey(leaf.PublicKey), KeyP256: isP256(leaf.PublicKey)}
	selfSigned := bytes.Equal(leaf.RawIssuer, leaf.RawSubject) && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if selfSigned {
		out.ChainKnown = true
		out.CAKeyP256 = out.KeyP256
	}
	for _, c := range certs[1:] {
		if leaf.CheckSignatureFrom(c) == nil {
			out.ChainKnown = true
		}
		if isP256(c.PublicKey) {
			out.CAKeyP256 = true
		}
	}
	return out, nil
}
