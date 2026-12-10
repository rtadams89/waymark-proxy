// Package upstreamtls checks a destination's certificate against a CA the
// administrator trusts, or against a pinned certificate fingerprint.
package upstreamtls

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
)

// Trust is how a destination's certificate is checked when it is not
// checked against the system's CAs. Pin takes precedence over CA.
type Trust struct {
	CA  string // PEM CA certificates the certificate must chain to
	Pin string // SHA-256 fingerprint of the certificate, in hex
}

func (t Trust) IsZero() bool {
	return strings.TrimSpace(t.CA) == "" && strings.TrimSpace(t.Pin) == ""
}

// NormalizePin returns a SHA-256 fingerprint as 64 upper-case hex digits;
// colons and spaces are ignored.
func NormalizePin(s string) (string, error) {
	s = strings.NewReplacer(":", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(strings.TrimSpace(s))
	if s == "" {
		return "", nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != sha256.Size {
		return "", errors.New("the fingerprint must be a SHA-256 hash: 64 hex digits")
	}
	return strings.ToUpper(s), nil
}

// ParseCA reads PEM CA certificates.
func ParseCA(pemData string) (*x509.CertPool, int, error) {
	pool := x509.NewCertPool()
	n := 0
	rest := []byte(pemData)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, fmt.Errorf("cannot read a CA certificate: %w", err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 {
		return nil, 0, errors.New("no CA certificate found; paste PEM text starting with -----BEGIN CERTIFICATE-----")
	}
	return pool, n, nil
}

// Normalize checks t and returns it with the pin normalized.
func (t Trust) Normalize() (Trust, error) {
	pin, err := NormalizePin(t.Pin)
	if err != nil {
		return t, err
	}
	t.Pin = pin
	t.CA = strings.TrimSpace(t.CA)
	if t.CA != "" {
		if _, _, err := ParseCA(t.CA); err != nil {
			return t, err
		}
	}
	return t, nil
}

// Fingerprint is the SHA-256 fingerprint of a certificate.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// Apply makes cfg check the destination's certificate with t. Settings that
// cannot be read make every connection fail.
func (t Trust) Apply(cfg *tls.Config) {
	if t.IsZero() {
		return
	}
	t, err := t.Normalize()
	if err != nil {
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(tls.ConnectionState) error { return err }
		return
	}
	if t.Pin != "" {
		want := []byte(t.Pin)
		cfg.InsecureSkipVerify = true
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("the destination sent no certificate")
			}
			got := Fingerprint(cs.PeerCertificates[0])
			if subtle.ConstantTimeCompare([]byte(got), want) != 1 {
				return fmt.Errorf("the destination's certificate (SHA-256 %s) is not the pinned one", got)
			}
			return nil
		}
		return
	}
	pool, _, _ := ParseCA(t.CA)
	cfg.InsecureSkipVerify = false
	cfg.RootCAs = pool
}
