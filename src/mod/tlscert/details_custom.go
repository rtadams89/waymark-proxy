package tlscert

// Details of the certificates in the store.

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/acme"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

// Sources of a certificate.
const (
	SourceACME     = "acme"     // issued by Waymark's ACME client
	SourceUploaded = "uploaded" // uploaded or copied into the store
	SourceWaymark  = "waymark"  // self-signed by Waymark
)

// ChainCert is a CA certificate in a certificate file.
type ChainCert struct {
	Subject  string `json:"subject"`
	Issuer   string `json:"issuer"`
	Key      string `json:"key"`
	NotAfter int64  `json:"notAfter"`
}

// CertDetails describes a certificate in the store.
type CertDetails struct {
	Name          string            `json:"name"`
	Names         []string          `json:"names"`
	Subject       string            `json:"subject"`
	Issuer        string            `json:"issuer"`
	Serial        string            `json:"serial"`
	SHA256        string            `json:"sha256"`
	NotBefore     int64             `json:"notBefore"`
	NotAfter      int64             `json:"notAfter"`
	RemainingDays int               `json:"remainingDays"`
	Modified      int64             `json:"modified"`
	Keys          KeyCheck          `json:"keys"`
	Chain         []ChainCert       `json:"chain"`
	Source        string            `json:"source"`
	CA            string            `json:"ca,omitempty"` // ACME CA
	UseDNS        bool              `json:"useDNS"`
	IsFallback    bool              `json:"isFallback"`
	UsedBy        []string          `json:"usedBy"`
	Renewal       *acme.RenewalPlan `json:"renewal,omitempty"`
	LoadError     string            `json:"loadError,omitempty"` // why the key pair cannot be served
}

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func readCertChain(file string) ([]*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, b = pem.Decode(b)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, os.ErrNotExist
	}
	return out, nil
}

func isWaymarkSelfSigned(c *x509.Certificate) bool {
	return string(c.RawIssuer) == string(c.RawSubject) &&
		len(c.Subject.Organization) > 0 && c.Subject.Organization[0] == "Waymark Proxy" &&
		len(c.Subject.OrganizationalUnit) > 0 && c.Subject.OrganizationalUnit[0] == "Self-signed"
}

// Details describes the certificate name; usedBy maps certificate names to
// the host names served with them, and renewals holds the ACME renewal
// plans.
func (m *Manager) Details(name string, usedBy map[string][]string, renewals map[string]acme.RenewalPlan) (*CertDetails, error) {
	pub := filepath.Join(m.CertStore, name+".pem")
	certs, err := readCertChain(pub)
	if err != nil {
		return nil, err
	}
	leaf := certs[0]
	d := &CertDetails{
		Name:          name,
		Names:         certNames(leaf),
		Subject:       leaf.Subject.CommonName,
		Issuer:        issuerName(leaf),
		Serial:        strings.ToUpper(leaf.SerialNumber.Text(16)),
		SHA256:        fingerprint(leaf),
		NotBefore:     leaf.NotBefore.Unix(),
		NotAfter:      leaf.NotAfter.Unix(),
		RemainingDays: int(time.Until(leaf.NotAfter).Hours() / 24),
		Chain:         []ChainCert{},
		Source:        SourceUploaded,
		IsFallback:    name == m.FallbackCert,
		UsedBy:        usedBy[name],
	}
	if fi, err := os.Stat(pub); err == nil {
		d.Modified = fi.ModTime().Unix()
	}
	d.Keys, _ = CheckCertificateKeys(pub)
	for _, c := range certs[1:] {
		d.Chain = append(d.Chain, ChainCert{Subject: c.Subject.CommonName, Issuer: issuerName(c), Key: DescribeKey(c.PublicKey), NotAfter: c.NotAfter.Unix()})
	}
	if info, err := acme.LoadCertInfoJSON(filepath.Join(m.CertStore, name+".json")); err == nil {
		d.Source, d.CA, d.UseDNS = SourceACME, info.AcmeName, info.UseDNS
		if plan, ok := renewals[name]; ok {
			d.Renewal = &plan
		}
	} else if isWaymarkSelfSigned(leaf) {
		d.Source = SourceWaymark
	}
	if _, err := m.pair(pub, filepath.Join(m.CertStore, name+".key")); err != nil {
		d.LoadError = err.Error()
	}
	if d.UsedBy == nil {
		d.UsedBy = []string{}
	}
	return d, nil
}

// AllDetails describes every certificate in the store, sorted by name.
func (m *Manager) AllDetails() []*CertDetails {
	names, _ := m.ListCertDomains()
	sort.Strings(names)
	usedBy := map[string][]string{}
	if m.UsedBy != nil {
		usedBy = m.UsedBy()
	}
	renewals := acme.RenewalStatus(m.CertStore)
	out := []*CertDetails{}
	for _, n := range names {
		if d, err := m.Details(n, usedBy, renewals); err == nil {
			out = append(out, d)
		}
	}
	return out
}

// CertFileFor returns the certificate name served for host, or "" for
// Waymark's generated certificate.
func (m *Manager) CertFileFor(host string) string {
	pub, _, err := m.GetCertificateByHostname(host)
	if err != nil || pub == localCertFile {
		return ""
	}
	return strings.TrimSuffix(filepath.Base(pub), ".pem")
}

// HandleCertOverview returns AllDetails with the host names served with
// Waymark's generated certificate, or with name=<cert> one certificate.
func (m *Manager) HandleCertOverview(w http.ResponseWriter, r *http.Request) {
	var v any
	if name := r.URL.Query().Get("name"); name != "" {
		name, err := sanitizeCertDomain(name)
		if err != nil {
			utils.SendErrorResponse(w, "invalid certificate name")
			return
		}
		usedBy := map[string][]string{}
		if m.UsedBy != nil {
			usedBy = m.UsedBy()
		}
		d, err := m.Details(name, usedBy, acme.RenewalStatus(m.CertStore))
		if err != nil {
			utils.SendErrorResponse(w, "certificate not found")
			return
		}
		v = d
	} else {
		generated := []string{}
		if m.UsedBy != nil {
			if hosts := m.UsedBy()[""]; hosts != nil {
				generated = hosts
			}
		}
		v = map[string]any{"certs": m.AllDetails(), "generatedFor": generated, "fallback": m.FallbackCert}
	}
	js, _ := json.Marshal(v)
	utils.SendJSONResponse(w, string(js))
}
