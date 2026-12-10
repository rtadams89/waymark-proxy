package tlscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
)

func withKeyType(t *testing.T, k KeyType) {
	t.Helper()
	old := CurrentKeyType()
	if err := SetKeyType(k); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetKeyType(old) })
}

func TestSelfSignedKeyTypes(t *testing.T) {
	if CurrentKeyType() != KeyECDSAP384 {
		t.Fatalf("default key type is %s", CurrentKeyType())
	}
	if SetKeyType("ecdsa-p256") == nil {
		t.Fatal("ECDSA P-256 was accepted")
	}
	dir := t.TempDir()
	for _, k := range KeyTypes {
		withKeyType(t, k)
		if err := WriteSelfSignedCertificate(dir, string(k), []string{"app.example.com", "10.0.0.5"}, time.Hour); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
		file := filepath.Join(dir, string(k)+".pem")
		if got := CertificateKeyType(file); got != k {
			t.Errorf("%s: certificate has key type %q", k, got)
		}
		if _, err := tls.LoadX509KeyPair(file, filepath.Join(dir, string(k)+".key")); err != nil {
			t.Errorf("%s: key pair does not load: %v", k, err)
		}
		check, err := CheckCertificateKeys(file)
		if err != nil || check.Key != DescribeKey(mustLeaf(t, file).PublicKey) || check.KeyP256 || check.CAKeyP256 || !check.ChainKnown {
			t.Errorf("%s: key check %+v, %v", k, check, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, string(KeyRSA2048)+".key")); fi.Mode().Perm() != 0600 {
		t.Errorf("key file mode %v", fi.Mode().Perm())
	}
}

func mustLeaf(t *testing.T, file string) *x509.Certificate {
	t.Helper()
	b, _ := os.ReadFile(file)
	block, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func p256Cert(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, curve elliptic.Curve, ca bool) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(curve, rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: ca, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func writePEM(t *testing.T, file string, certs ...*x509.Certificate) {
	t.Helper()
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.WriteFile(file, b, 0644); err != nil {
		t.Fatal(err)
	}
}

func TestCheckCertificateKeysP256(t *testing.T) {
	dir := t.TempDir()
	p256CA, p256CAKey := p256Cert(t, "P-256 CA", nil, nil, elliptic.P256(), true)
	p384CA, p384CAKey := p256Cert(t, "P-384 CA", nil, nil, elliptic.P384(), true)
	leafFromP256, _ := p256Cert(t, "a.example.com", p256CA, p256CAKey, elliptic.P384(), false)
	leafP256FromP384, _ := p256Cert(t, "b.example.com", p384CA, p384CAKey, elliptic.P256(), false)
	selfP256, _ := p256Cert(t, "self.example.com", nil, nil, elliptic.P256(), false)

	cases := []struct {
		name  string
		certs []*x509.Certificate
		want  KeyCheck
	}{
		{"P-384 leaf from a P-256 CA", []*x509.Certificate{leafFromP256, p256CA}, KeyCheck{Key: "ECDSA P-384", CAKeyP256: true, ChainKnown: true}},
		{"P-256 leaf from a P-384 CA", []*x509.Certificate{leafP256FromP384, p384CA}, KeyCheck{Key: "ECDSA P-256", KeyP256: true, ChainKnown: true}},
		{"leaf without its chain", []*x509.Certificate{leafFromP256}, KeyCheck{Key: "ECDSA P-384"}},
		{"self-signed P-256", []*x509.Certificate{selfP256}, KeyCheck{Key: "ECDSA P-256", KeyP256: true, CAKeyP256: true, ChainKnown: true}},
	}
	for i, c := range cases {
		file := filepath.Join(dir, string(rune('a'+i))+".pem")
		writePEM(t, file, c.certs...)
		got, err := CheckCertificateKeys(file)
		if err != nil || got != c.want {
			t.Errorf("%s: got %+v, %v; want %+v", c.name, got, err, c.want)
		}
	}
}

func TestEnsureLocalCert(t *testing.T) {
	dir := t.TempDir()
	wd, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	log, _ := logger.NewFmtLogger()
	m := &Manager{Logger: log}

	withKeyType(t, KeyECDSAP384)
	if err := m.EnsureLocalCert(); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(localCertFile)
	if CertificateKeyType(localCertFile) != KeyECDSAP384 {
		t.Fatal("the certificate does not have the current key type")
	}
	m.EnsureLocalCert()
	if again, _ := os.ReadFile(localCertFile); string(again) != string(first) {
		t.Fatal("a certificate with the current key type was replaced")
	}
	withKeyType(t, KeyRSA2048)
	m.EnsureLocalCert()
	if CertificateKeyType(localCertFile) != KeyRSA2048 {
		t.Fatal("the certificate was not replaced after the key type changed")
	}
	if _, err := tls.LoadX509KeyPair(localCertFile, localKeyFile); err != nil {
		t.Fatal(err)
	}
}
