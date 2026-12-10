package main

// Reading a destination's certificate, to trust its CA or pin it.

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/upstreamtls"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

type peekedCert struct {
	Subject  string   `json:"subject"`
	Issuer   string   `json:"issuer"`
	Names    []string `json:"names"`
	NotAfter int64    `json:"notAfter"`
	SHA256   string   `json:"sha256"`
	IsCA     bool     `json:"isCA"`
	PEM      string   `json:"pem"`
}

// HandleUpstreamPeekCert connects to addr (host:port) with TLS, sending sni
// if given, and returns the certificates it sends, without checking them.
func HandleUpstreamPeekCert(w http.ResponseWriter, r *http.Request) {
	addr := strings.TrimSpace(r.URL.Query().Get("addr"))
	addr = strings.TrimPrefix(strings.TrimPrefix(addr, "https://"), "http://")
	if i := strings.Index(addr, "/"); i >= 0 {
		addr = addr[:i]
	}
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	host, _, _ := net.SplitHostPort(addr)
	sni := strings.TrimSpace(r.URL.Query().Get("sni"))
	if sni == "" && net.ParseIP(host) == nil {
		sni = host
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{ServerName: sni, InsecureSkipVerify: true})
	if err != nil {
		utils.SendErrorResponse(w, "cannot connect to "+addr+" with TLS: "+err.Error())
		return
	}
	defer conn.Close()
	out := []peekedCert{}
	for _, c := range conn.ConnectionState().PeerCertificates {
		out = append(out, describePeeked(c))
	}
	js, _ := json.Marshal(out)
	utils.SendJSONResponse(w, string(js))
}

func describePeeked(c *x509.Certificate) peekedCert {
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return peekedCert{
		Subject:  c.Subject.CommonName,
		Issuer:   c.Issuer.CommonName,
		Names:    names,
		NotAfter: c.NotAfter.Unix(),
		SHA256:   upstreamtls.Fingerprint(c),
		IsCA:     c.IsCA,
		PEM:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})),
	}
}
