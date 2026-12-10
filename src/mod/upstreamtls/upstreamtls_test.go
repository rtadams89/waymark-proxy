package upstreamtls

import (
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func get(t *testing.T, url string, cfg *tls.Config) error {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
	resp, err := c.Get(url)
	if err == nil {
		resp.Body.Close()
	}
	return err
}

func TestTrust(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	cert := srv.Certificate()
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	pin := Fingerprint(cert)

	cfg := &tls.Config{}
	Trust{}.Apply(cfg)
	if get(t, srv.URL, cfg) == nil {
		t.Fatal("an unknown CA was trusted without settings")
	}
	cfg = &tls.Config{}
	Trust{CA: caPEM}.Apply(cfg)
	if err := get(t, srv.URL, cfg); err != nil {
		t.Fatalf("trusted CA: %v", err)
	}
	cfg = &tls.Config{}
	Trust{Pin: strings.ToLower(pin[:2]) + ":" + pin[2:]}.Apply(cfg)
	if err := get(t, srv.URL, cfg); err != nil {
		t.Fatalf("pinned certificate: %v", err)
	}
	cfg = &tls.Config{}
	Trust{Pin: strings.Repeat("AB", 32)}.Apply(cfg)
	if err := get(t, srv.URL, cfg); err == nil || !strings.Contains(err.Error(), "not the pinned one") {
		t.Fatalf("a certificate passed another pin: %v", err)
	}
	cfg = &tls.Config{}
	Trust{CA: "garbage"}.Apply(cfg)
	if get(t, srv.URL, cfg) == nil {
		t.Fatal("an unreadable CA allowed the connection")
	}
	if _, err := (Trust{Pin: "abc"}).Normalize(); err == nil {
		t.Fatal("a short pin was accepted")
	}
}
