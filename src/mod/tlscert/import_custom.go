package tlscert

// Checking and saving uploaded certificates: PEM files (a bundle, or a
// certificate and a key) or a PKCS#12 (.pfx/.p12) file.

import (
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/utils"
	"software.sslmate.com/src/go-pkcs12"
)

const maxImportSize = 1 << 20

var certNamePattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,200}$`)

// ImportedCert is an uploaded certificate with its key and chain.
type ImportedCert struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate
	Key   crypto.Signer
}

// ImportSummary describes an uploaded certificate before or after saving.
type ImportSummary struct {
	Name      string   `json:"name"`      // file name it is saved under
	Names     []string `json:"names"`     // host names and IP addresses
	Subject   string   `json:"subject"`   // common name
	Issuer    string   `json:"issuer"`    // issuer's common name or organization
	NotBefore int64    `json:"notBefore"` // Unix seconds
	NotAfter  int64    `json:"notAfter"`
	Key       string   `json:"key"`
	Chain     int      `json:"chain"`    // CA certificates included
	Exists    bool     `json:"exists"`   // a certificate with this name is stored
	Warnings  []string `json:"warnings"` // problems that do not stop the upload
	Saved     bool     `json:"saved"`
}

// ParseImport reads a certificate and key from PEM data (cert and key may
// be one bundle) or from PKCS#12 data with its password.
func ParseImport(certPEM, keyPEM, pfx []byte, password string) (*ImportedCert, error) {
	if len(pfx) > 0 {
		key, leaf, chain, err := pkcs12.DecodeChain(pfx, password)
		if err != nil {
			if errors.Is(err, pkcs12.ErrIncorrectPassword) {
				return nil, errors.New("the PFX password is wrong")
			}
			return nil, fmt.Errorf("cannot read the PFX file: %w", err)
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("the PFX file's key type is not supported")
		}
		return checkImport(append([]*x509.Certificate{leaf}, chain...), signer)
	}

	var certs []*x509.Certificate
	var key crypto.Signer
	for _, data := range [][]byte{certPEM, keyPEM} {
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			switch block.Type {
			case "CERTIFICATE":
				c, err := x509.ParseCertificate(block.Bytes)
				if err != nil {
					return nil, fmt.Errorf("cannot read a certificate: %w", err)
				}
				certs = append(certs, c)
			case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
				if key != nil {
					return nil, errors.New("the files have more than one private key")
				}
				k, err := parsePrivateKey(block)
				if err != nil {
					return nil, err
				}
				key = k
			case "ENCRYPTED PRIVATE KEY":
				return nil, errors.New("the private key is encrypted; upload it without a password, or upload a PFX file with its password")
			}
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificate found; PEM files start with -----BEGIN CERTIFICATE-----")
	}
	if key == nil {
		return nil, errors.New("no private key found; add the .key file, or use a file that contains both")
	}
	return checkImport(certs, key)
}

func parsePrivateKey(block *pem.Block) (crypto.Signer, error) {
	var k any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		k, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		k, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		k, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read the private key: %w", err)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("the private key type is not supported")
	}
	return s, nil
}

type publicKeyEqual interface {
	Equal(crypto.PublicKey) bool
}

// checkImport finds the certificate that belongs to key and orders the
// others as its chain, issuer first.
func checkImport(certs []*x509.Certificate, key crypto.Signer) (*ImportedCert, error) {
	pub, ok := key.Public().(publicKeyEqual)
	if !ok {
		return nil, errors.New("the private key type is not supported")
	}
	var leaf *x509.Certificate
	var rest []*x509.Certificate
	for _, c := range certs {
		if leaf == nil && pub.Equal(c.PublicKey) {
			leaf = c
			continue
		}
		rest = append(rest, c)
	}
	if leaf == nil {
		return nil, errors.New("the private key does not belong to the certificate")
	}
	if leaf.IsCA && leaf.BasicConstraintsValid && len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, errors.New("the certificate is a CA certificate, not one for a server")
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 && leaf.Subject.CommonName == "" {
		return nil, errors.New("the certificate has no host names")
	}
	if time.Now().After(leaf.NotAfter) {
		return nil, fmt.Errorf("the certificate expired on %s", leaf.NotAfter.UTC().Format("2006-01-02"))
	}

	chain := []*x509.Certificate{}
	current := leaf
	for len(rest) > 0 {
		next := -1
		for i, c := range rest {
			if current.CheckSignatureFrom(c) == nil {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		current = rest[next]
		chain = append(chain, current)
		rest = append(rest[:next], rest[next+1:]...)
	}
	chain = append(chain, rest...)
	return &ImportedCert{Leaf: leaf, Chain: chain, Key: key}, nil
}

// certNames returns the host names and IP addresses of c, or its common
// name when it has none.
func certNames(c *x509.Certificate) []string {
	out := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out = append(out, ip.String())
	}
	if len(out) == 0 && c.Subject.CommonName != "" {
		out = append(out, c.Subject.CommonName)
	}
	return out
}

func issuerName(c *x509.Certificate) string {
	if c.Issuer.CommonName != "" {
		return c.Issuer.CommonName
	}
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return c.Issuer.String()
}

// DefaultName is the file name for a certificate: its first host name, with
// a wildcard written as "_".
func (ic *ImportedCert) DefaultName() string {
	names := certNames(ic.Leaf)
	if len(names) == 0 {
		return "certificate"
	}
	name := names[0]
	if strings.HasPrefix(name, "*") {
		name = "_" + strings.TrimPrefix(name, "*")
	}
	return name
}

// Summary describes the certificate and lists what may cause problems.
func (ic *ImportedCert) Summary(name string) ImportSummary {
	leaf := ic.Leaf
	s := ImportSummary{
		Name:      name,
		Names:     certNames(leaf),
		Subject:   leaf.Subject.CommonName,
		Issuer:    issuerName(leaf),
		NotBefore: leaf.NotBefore.Unix(),
		NotAfter:  leaf.NotAfter.Unix(),
		Key:       DescribeKey(leaf.PublicKey),
		Chain:     len(ic.Chain),
		Warnings:  []string{},
	}
	if time.Now().Before(leaf.NotBefore) {
		s.Warnings = append(s.Warnings, "The certificate is not valid until "+leaf.NotBefore.UTC().Format("2006-01-02 15:04")+" UTC.")
	}
	if days := int(time.Until(leaf.NotAfter).Hours() / 24); days < 14 {
		s.Warnings = append(s.Warnings, fmt.Sprintf("The certificate expires in %d days.", days))
	}
	selfSigned := len(ic.Chain) == 0 && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil && string(leaf.RawIssuer) == string(leaf.RawSubject)
	if selfSigned {
		s.Warnings = append(s.Warnings, "The certificate is self-signed; browsers trust it only if it is installed on them.")
	} else {
		inter := x509.NewCertPool()
		for _, c := range ic.Chain {
			inter.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{Intermediates: inter}); err != nil {
			if len(ic.Chain) == 0 {
				s.Warnings = append(s.Warnings, "The file has no CA certificates, and the system's CAs do not trust it ("+err.Error()+"). Add the intermediate certificates, or clients may not trust it.")
			} else {
				s.Warnings = append(s.Warnings, "The system's CAs do not trust the chain ("+err.Error()+"). This is expected for a private CA whose root is installed on the clients.")
			}
		}
	}
	if isP256(leaf.PublicKey) {
		s.Warnings = append(s.Warnings, "The key is ECDSA P-256; Google and Mozilla recommend moving off P-256.")
	}
	for _, c := range ic.Chain {
		if isP256(c.PublicKey) {
			s.Warnings = append(s.Warnings, "A CA in the chain ("+c.Subject.CommonName+") has an ECDSA P-256 key; Chrome stops trusting such CAs on March 15, 2027.")
			break
		}
	}
	return s
}

// Save writes the certificate and chain to name.pem and the key to
// name.key. A certificate of that name is replaced only when replace is
// set, and then its ACME renewal settings are removed.
func (m *Manager) Save(ic *ImportedCert, name string, replace bool) error {
	if !certNamePattern.MatchString(name) || name == "fallback" {
		return errors.New("invalid certificate name: use letters, digits, dots, dashes and underscores")
	}
	if m.certExists(name) && !replace {
		return fmt.Errorf("a certificate named %s exists; choose another name or replace it", name)
	}
	keyPEM, err := encodePrivateKey(ic.Key)
	if err != nil {
		return err
	}
	var certPEM []byte
	for _, c := range append([]*x509.Certificate{ic.Leaf}, ic.Chain...) {
		certPEM = append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := writeFileWithMode(m.CertStore, name+".key", keyPEM, defaultPrivateKeyFileMode); err != nil {
		return err
	}
	if err := writeFileWithMode(m.CertStore, name+".pem", certPEM, defaultPublicCertFileMode); err != nil {
		return err
	}
	os.Remove(filepath.Join(m.CertStore, name+".json"))
	return m.UpdateLoadedCertList()
}

func (m *Manager) certExists(name string) bool {
	return utils.FileExists(filepath.Join(m.CertStore, name+".pem")) || utils.FileExists(filepath.Join(m.CertStore, name+".key"))
}

func readUpload(r *http.Request, field string) ([]byte, error) {
	if f, _, err := r.FormFile(field); err == nil {
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, maxImportSize+1))
		if err != nil {
			return nil, err
		}
		if len(b) > maxImportSize {
			return nil, errors.New("the " + field + " file is too large")
		}
		return b, nil
	}
	return []byte(r.FormValue(field)), nil
}

// HandleCertImport checks (preview=true) or saves an uploaded certificate.
// Multipart fields: cert, key (files or text), pfx (file), password, name,
// replace.
func (m *Manager) HandleCertImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4*maxImportSize)
	if err := r.ParseMultipartForm(4 * maxImportSize); err != nil {
		utils.SendErrorResponse(w, "cannot read the upload")
		return
	}
	certPEM, err1 := readUpload(r, "cert")
	keyPEM, err2 := readUpload(r, "key")
	pfx, err3 := readUpload(r, "pfx")
	if err := errors.Join(err1, err2, err3); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	ic, err := ParseImport(certPEM, keyPEM, pfx, r.FormValue("password"))
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name == "" {
		name = ic.DefaultName()
	}
	sum := ic.Summary(name)
	sum.Exists = m.certExists(name)
	if r.FormValue("preview") != "true" {
		if err := m.Save(ic, name, r.FormValue("replace") == "true"); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		sum.Saved = true
		if m.Logger != nil {
			m.Logger.PrintAndLog("tls", "Certificate "+name+" uploaded for "+strings.Join(sum.Names, ", "), nil)
		}
	}
	js, _ := json.Marshal(sum)
	utils.SendJSONResponse(w, string(js))
}
