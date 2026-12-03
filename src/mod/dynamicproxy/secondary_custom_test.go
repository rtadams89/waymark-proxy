package dynamicproxy

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
	"github.com/rtadams89/waymark-proxy/mod/tlscert"
)

func endpointsMap(eps ...*ProxyEndpoint) *sync.Map {
	m := &sync.Map{}
	for _, ep := range eps {
		m.Store(ep.RootOrMatchingDomain, ep)
	}
	return m
}

func TestListenerProtocolConflict(t *testing.T) {
	r := &Router{ProxyEndpoints: endpointsMap(
		&ProxyEndpoint{RootOrMatchingDomain: "a.example", ListeningPorts: []string{":8080", ":8443"}, ListeningPortsTLS: []string{":8443"}},
		&ProxyEndpoint{RootOrMatchingDomain: "b.example", ListeningPorts: []string{":9000"}},
	)}

	cases := []struct {
		name     string
		rule     string
		ports    []string
		tlsPorts []string
		conflict bool
	}{
		{"same protocols", "b.example", []string{":8080", ":8443"}, []string{":8443"}, false},
		{"HTTPS on an HTTP address", "b.example", []string{":8080"}, []string{":8080"}, true},
		{"HTTP on an HTTPS address", "b.example", []string{":8443"}, nil, true},
		{"the rule's own addresses", "a.example", []string{":8080", ":8443"}, []string{":8080"}, false},
		{"unused address", "b.example", []string{":7443"}, []string{":7443"}, false},
	}
	for _, c := range cases {
		err := r.ListenerProtocolConflict(c.rule, c.ports, c.tlsPorts)
		if (err != nil) != c.conflict {
			t.Errorf("%s: conflict = %v, want %v", c.name, err, c.conflict)
		}
	}
}

func TestSecondaryListenerTLS(t *testing.T) {
	r := &Router{ProxyEndpoints: endpointsMap(
		&ProxyEndpoint{RootOrMatchingDomain: "a.example", ListeningPorts: []string{":8080", ":8443"}, ListeningPortsTLS: []string{":8443"}},
		&ProxyEndpoint{RootOrMatchingDomain: "b.example", ListeningPorts: []string{":7443"}, ListeningPortsTLS: []string{":7443"}, Disabled: true},
	)}
	got := r.SecondaryListenerTLS()
	if len(got) != 2 || got[":8080"] || !got[":8443"] {
		t.Fatalf("SecondaryListenerTLS() = %v", got)
	}
}

func freeAddr(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// get requests / from addr and returns the status code
func get(addr string, useTLS bool) (int, error) {
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"},
	}}
	scheme := "http://"
	if useTLS {
		scheme = "https://"
	}
	resp, err := client.Get(scheme + addr + "/")
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

func TestSecondaryListenerServesHTTPS(t *testing.T) {
	t.Chdir(t.TempDir())
	log, err := logger.NewFmtLogger()
	if err != nil {
		t.Fatal(err)
	}
	certs, err := tlscert.NewManager(filepath.Join(".", "certs"), log)
	if err != nil {
		t.Fatal(err)
	}
	if err := certs.GenerateSelfSignedCertificate("localhost", nil, "localhost.pem", "localhost.key"); err != nil {
		t.Fatal(err)
	}
	if err := certs.UpdateLoadedCertList(); err != nil {
		t.Fatal(err)
	}

	addr := freeAddr(t)
	ep := &ProxyEndpoint{RootOrMatchingDomain: "rule.example", ListeningPorts: []string{addr}}
	r := &Router{
		Option:             &RouterOption{TlsManager: certs, Logger: log, TLSProfile: TLSProfileIntermediate},
		Root:               &ProxyEndpoint{DefaultSiteOption: DefaultSite_NotFoundPage},
		ProxyEndpoints:     endpointsMap(ep),
		secondaryListeners: map[string]*secondaryListener{},
		Running:            true,
	}
	defer func() {
		for _, l := range r.secondaryListeners {
			l.shutdown()
		}
	}()

	r.UpdateSecondaryListeners()
	if code, err := get(addr, false); err != nil || code != http.StatusNotFound {
		t.Fatalf("plain HTTP listener: %d, %v", code, err)
	}

	ep.ListeningPortsTLS = []string{addr}
	r.UpdateSecondaryListeners()
	if code, err := get(addr, true); err != nil || code != http.StatusNotFound {
		t.Fatalf("HTTPS listener: %d, %v", code, err)
	}
	if code, err := get(addr, false); err == nil && code != http.StatusBadRequest {
		t.Fatalf("plain HTTP to the HTTPS listener: %d", code)
	}

	ep.ListeningPorts = nil
	ep.ListeningPortsTLS = nil
	r.UpdateSecondaryListeners()
	if _, err := get(addr, true); err == nil {
		t.Fatal("the listener is still open after its address was removed")
	}
}
