package tlscert

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
	"software.sslmate.com/src/go-pkcs12"
)

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newTestCA(t *testing.T, cn string, parent *testCA) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	signer, signerCert := crypto.Signer(key), tmpl
	if parent != nil {
		signer, signerCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCA{cert: c, key: key}
}

func (ca *testCA) issue(t *testing.T, names []string, notAfter time.Time) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names, NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func pemCerts(certs ...*x509.Certificate) []byte {
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return b
}

func pemKey(t *testing.T, k crypto.Signer, pkcs1 bool) []byte {
	t.Helper()
	if pkcs1 {
		return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k.(*rsa.PrivateKey))})
	}
	b, err := encodePrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseImport(t *testing.T) {
	root := newTestCA(t, "Test Root", nil)
	inter := newTestCA(t, "Test Intermediate", root)
	leaf, key := inter.issue(t, []string{"*.example.com", "example.com"}, time.Now().Add(90*24*time.Hour))
	_, otherKey := inter.issue(t, []string{"other.example.com"}, time.Now().Add(time.Hour))
	expired, expiredKey := inter.issue(t, []string{"old.example.com"}, time.Now().Add(-time.Minute))

	check := func(name string, ic *ImportedCert, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if ic.Leaf.Subject.CommonName != "*.example.com" || len(ic.Chain) != 2 || ic.Chain[0].Subject.CommonName != "Test Intermediate" || ic.Chain[1].Subject.CommonName != "Test Root" {
			t.Fatalf("%s: wrong leaf or chain order", name)
		}
	}

	// Chain in the wrong order, the key in a separate PKCS#1 file
	ic, err := ParseImport(pemCerts(root.cert, leaf, inter.cert), pemKey(t, key, true), nil, "")
	check("separate key", ic, err)
	if ic.DefaultName() != "_.example.com" {
		t.Errorf("default name %q", ic.DefaultName())
	}
	// One bundle with the key first
	ic, err = ParseImport(append(pemKey(t, key, false), pemCerts(leaf, inter.cert, root.cert)...), nil, nil, "")
	check("bundle", ic, err)

	pfx, err := pkcs12.Modern.Encode(key, leaf, []*x509.Certificate{inter.cert, root.cert}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	ic, err = ParseImport(nil, nil, pfx, "secret")
	check("pfx", ic, err)

	failures := map[string]struct {
		cert, key, pfx []byte
		password, want string
	}{
		"wrong pfx password": {pfx: pfx, password: "nope", want: "password is wrong"},
		"key of another":     {cert: pemCerts(leaf), key: pemKey(t, otherKey, false), want: "does not belong"},
		"no key":             {cert: pemCerts(leaf), want: "no private key"},
		"no certificate":     {key: pemKey(t, key, false), want: "no certificate"},
		"expired":            {cert: pemCerts(expired), key: pemKey(t, expiredKey, false), want: "expired"},
		"encrypted key":      {cert: pemCerts(leaf), key: pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{1}}), want: "encrypted"},
		"garbage":            {cert: []byte("not a certificate"), key: pemKey(t, key, false), want: "no certificate"},
	}
	for name, f := range failures {
		if _, err := ParseImport(f.cert, f.key, f.pfx, f.password); err == nil || !strings.Contains(err.Error(), f.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, f.want)
		}
	}
}

func TestImportSummaryWarnings(t *testing.T) {
	root := newTestCA(t, "Private Root", nil)
	leaf, key := root.issue(t, []string{"app.internal"}, time.Now().Add(5*24*time.Hour))
	ic, err := ParseImport(pemCerts(leaf), pemKey(t, key, false), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	sum := ic.Summary("app.internal")
	joined := strings.Join(sum.Warnings, " | ")
	if !strings.Contains(joined, "expires in") || !strings.Contains(joined, "no CA certificates") {
		t.Errorf("warnings: %s", joined)
	}
	if sum.Key != "RSA 2048" || sum.Issuer != "Private Root" || len(sum.Names) != 1 {
		t.Errorf("summary %+v", sum)
	}
}

func TestSaveAndServe(t *testing.T) {
	dir := t.TempDir()
	log, _ := logger.NewFmtLogger()
	m := &Manager{CertStore: dir, Logger: log, hostSpecificTlsBehavior: defaultHostSpecificTlsBehavior}
	ca := newTestCA(t, "Issuing CA", nil)
	leaf, key := ca.issue(t, []string{"app.example.com"}, time.Now().Add(30*24*time.Hour))
	ic, err := ParseImport(pemCerts(leaf, ca.cert), pemKey(t, key, false), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../x", "a b", "", "fallback", "a/b"} {
		if m.Save(ic, bad, false) == nil {
			t.Errorf("name %q was accepted", bad)
		}
	}
	os.WriteFile(filepath.Join(dir, "app.json"), []byte(`{"acme_name":"Let's Encrypt"}`), 0644)
	if err := m.Save(ic, "app", false); err != nil {
		t.Fatal(err)
	}
	if m.Save(ic, "app", false) == nil {
		t.Fatal("an existing certificate was replaced without replace")
	}
	if err := m.Save(ic, "app", true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "app.json")); !os.IsNotExist(err) {
		t.Error("the replaced certificate's ACME settings were kept")
	}
	if fi, _ := os.Stat(filepath.Join(dir, "app.key")); fi.Mode().Perm() != 0600 {
		t.Errorf("key file mode %v", fi.Mode().Perm())
	}
	pub, _, _ := m.GetCertificateByHostname("app.example.com")
	if filepath.Base(pub) != "app.pem" {
		t.Fatalf("app.example.com is served with %s", pub)
	}
	d, err := m.Details("app", nil, nil)
	if err != nil || d.Source != SourceUploaded || len(d.Chain) != 1 || d.LoadError != "" || d.Names[0] != "app.example.com" {
		t.Fatalf("details %+v, %v", d, err)
	}
}

func TestPairCacheReloadsChangedFiles(t *testing.T) {
	dir := t.TempDir()
	log, _ := logger.NewFmtLogger()
	m := &Manager{CertStore: dir, Logger: log}
	pub, key := filepath.Join(dir, "a.pem"), filepath.Join(dir, "a.key")
	withKeyType(t, KeyECDSAP384)
	if err := writeSelfSigned(pub, key, []string{"a.example.com"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	first, err := m.pair(pub, key)
	if err != nil {
		t.Fatal(err)
	}
	again, _ := m.pair(pub, key)
	if again != first {
		t.Fatal("an unchanged pair was loaded again")
	}
	time.Sleep(10 * time.Millisecond)
	if err := writeSelfSigned(pub, key, []string{"b.example.com"}, time.Hour); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(time.Second)
	os.Chtimes(pub, now, now)
	second, err := m.pair(pub, key)
	if err != nil || second.Leaf.DNSNames[0] != "b.example.com" {
		t.Fatalf("the changed pair was not loaded: %v", err)
	}
	os.WriteFile(pub, []byte("broken"), 0644)
	if _, err := m.pair(pub, key); err == nil {
		t.Fatal("a broken pair was served")
	}
}

func TestCertCovers(t *testing.T) {
	ca := newTestCA(t, "app.example.com", nil)
	leaf, _ := ca.issue(t, []string{"www.example.com"}, time.Now().Add(time.Hour))
	if certCovers(leaf, "app.example.com") {
		t.Error("a certificate matched its issuer's common name")
	}
	if !certCovers(leaf, "www.example.com") {
		t.Error("a certificate did not match its own name")
	}
	noSAN := &x509.Certificate{Subject: pkix.Name{CommonName: "legacy.example.com"}}
	if !certCovers(noSAN, "legacy.example.com") {
		t.Error("a certificate without SANs did not match its common name")
	}
}

func TestManagerMarshals(t *testing.T) {
	m := &Manager{UsedBy: func() map[string][]string { return nil }}
	if _, err := json.Marshal(m); err != nil {
		t.Fatalf("the router options holding the manager cannot be sent as JSON: %v", err)
	}
}
