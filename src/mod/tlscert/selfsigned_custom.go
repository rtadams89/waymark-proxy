package tlscert

// Self-signed certificates for host names and IP addresses, and the
// certificate for a connection without SNI.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/utils"
)

// WriteSelfSignedCertificate writes a self-signed certificate with the
// current key type for names (host names and IP addresses; the first is the
// common name) to dir/name.pem and its key to dir/name.key.
func WriteSelfSignedCertificate(dir, name string, names []string, validFor time.Duration) error {
	if strings.ContainsAny(name, `/\`) || name == "" || name == "." || name == ".." {
		return errors.New("invalid certificate name")
	}
	if err := os.MkdirAll(dir, 0775); err != nil {
		return err
	}
	return writeSelfSigned(filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key"), names, validFor)
}

func writeSelfSigned(certPath, keyPath string, names []string, validFor time.Duration) error {
	if len(names) == 0 {
		return errors.New("no names for the certificate")
	}
	kt := CurrentKeyType()
	key, err := kt.Generate()
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return err
	}
	usage := x509.KeyUsageDigitalSignature
	if _, ok := key.(*rsa.PrivateKey); ok {
		usage |= x509.KeyUsageKeyEncipherment
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:         names[0],
			Organization:       []string{"Waymark Proxy"},
			OrganizationalUnit: []string{"Self-signed"},
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(validFor),
		KeyUsage:              usage,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	seen := map[string]bool{}
	for _, n := range names {
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		if ip := net.ParseIP(n); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, key.Public(), key)
	if err != nil {
		return err
	}
	keyPEM, err := encodePrivateKey(key)
	if err != nil {
		return err
	}
	// Write the key first
	if err := utils.WriteFileAtomic(keyPath, keyPEM, defaultPrivateKeyFileMode); err != nil {
		return err
	}
	return utils.WriteFileAtomic(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), defaultPublicCertFileMode)
}

// CertificateKeyType is the KeyType of the certificate in file, or "" when
// it cannot be read or has another key.
func CertificateKeyType(file string) KeyType {
	b, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return ""
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	return KeyTypeOf(c.PublicKey)
}

// CertificateNames returns the sorted host names and IP addresses the
// certificate in file covers, or nil if it cannot be read.
func CertificateNames(file string) []string {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}

// serverNameOrLocalIP is the name to look a certificate up by: the SNI
// name, or for a client that sent none (one connecting to an IP address)
// the address it connected to.
func serverNameOrLocalIP(hello interface {
	LocalIP() string
}, sni string) string {
	if sni != "" {
		return sni
	}
	return hello.LocalIP()
}

type helloLocal struct{ conn net.Conn }

func (h helloLocal) LocalIP() string {
	if h.conn == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(h.conn.LocalAddr().String())
	if err != nil {
		return ""
	}
	return host
}
