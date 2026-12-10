package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
)

func testLeaf(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: notBefore, NotAfter: notAfter.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &key.PublicKey, key)
	caCert, _ := x509.ParseCertificate(caDER)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "a.example.com"}, DNSNames: []string{"a.example.com"}, NotBefore: notBefore, NotAfter: notAfter, AuthorityKeyId: []byte{1, 2, 3}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func withRenewalFile(t *testing.T) {
	t.Helper()
	SetRenewalStatusFile(filepath.Join(t.TempDir(), "renewals.json"))
	setEarlyRenewDays(30)
	t.Cleanup(func() { SetRenewalStatusFile("") })
}

func TestPlanRenewal(t *testing.T) {
	withRenewalFile(t)
	now := time.Now()
	cases := []struct {
		name       string
		lifetime   time.Duration
		wantBefore time.Duration
	}{
		{"90 days", 90 * 24 * time.Hour, 30 * 24 * time.Hour},
		{"45 days", 45 * 24 * time.Hour, 15 * 24 * time.Hour},
		{"6 days", 6 * 24 * time.Hour, 2 * 24 * time.Hour},
		{"1 year", 365 * 24 * time.Hour, 30 * 24 * time.Hour},
	}
	for _, c := range cases {
		leaf := testLeaf(t, now, now.Add(c.lifetime))
		plan := PlanRenewal(c.name, leaf)
		if got := leaf.NotAfter.Sub(time.Unix(plan.DueAt, 0)); got.Round(time.Second) != c.wantBefore {
			t.Errorf("%s: renews %v before expiry, want %v", c.name, got, c.wantBefore)
		}
	}

	leaf := testLeaf(t, now, now.Add(90*24*time.Hour))
	ariAt := now.Add(24 * time.Hour)
	updateRecord("ari", func(r *RenewalRecord) { r.ARISerial, r.ARIRenewAt = serialOf(leaf), ariAt.Unix() })
	if plan := PlanRenewal("ari", leaf); plan.DueAt != ariAt.Unix() || !strings.Contains(plan.Reason, "ARI") {
		t.Errorf("an earlier ARI time was not used: %+v", plan)
	}
	other := testLeaf(t, now, now.Add(90*24*time.Hour))
	if plan := PlanRenewal("ari", other); strings.Contains(plan.Reason, "ARI") {
		t.Error("the ARI time of another certificate was used")
	}
}

func TestRecordAttempts(t *testing.T) {
	withRenewalFile(t)
	recordAttempt("x", errors.New("dns timeout"))
	recordAttempt("x", errors.New("dns timeout"))
	if r := recordOf("x"); r.Failures != 2 || r.LastError != "dns timeout" || r.LastSuccess != 0 {
		t.Fatalf("after failures: %+v", r)
	}
	recordAttempt("x", nil)
	if r := recordOf("x"); r.Failures != 0 || r.LastError != "" || r.LastSuccess == 0 {
		t.Fatalf("after success: %+v", r)
	}
	renewals.mu.Lock()
	file := renewals.file
	renewals.mu.Unlock()
	SetRenewalStatusFile(file)
	if recordOf("x").LastSuccess == 0 {
		t.Fatal("records were not kept in the file")
	}
	RemoveRenewalRecord("x")
	if recordOf("x").LastAttempt != 0 {
		t.Fatal("the record was not removed")
	}
}

func TestRefreshARI(t *testing.T) {
	withRenewalFile(t)
	start := time.Now().Add(48 * time.Hour).UTC().Truncate(time.Second)
	end := start.Add(2 * time.Hour)
	var srv *httptest.Server
	asked := 0
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/directory":
			json.NewEncoder(w).Encode(map[string]string{"newNonce": srv.URL + "/nonce", "newAccount": srv.URL + "/acct", "newOrder": srv.URL + "/order", "renewalInfo": srv.URL + "/ri"})
		case r.URL.Path == "/nonce":
			w.Header().Set("Replay-Nonce", "n")
		case strings.HasPrefix(r.URL.Path, "/ri/"):
			asked++
			w.Header().Set("Retry-After", "3600")
			json.NewEncoder(w).Encode(map[string]any{"suggestedWindow": map[string]string{"start": start.Format(time.RFC3339), "end": end.Format(time.RFC3339)}})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	log, _ := logger.NewFmtLogger()
	a := &ACMEHandler{Logger: log}
	leaf := testLeaf(t, time.Now(), time.Now().Add(90*24*time.Hour))
	info := &CertificateInfoJSON{AcmeUrl: srv.URL + "/directory", SkipTLS: true}
	a.refreshARI("c", leaf, info, func(msg string, err error) { t.Log(msg, err) })
	r := recordOf("c")
	if r.ARIStart != start.Unix() || r.ARIEnd != end.Unix() || r.ARIRenewAt < start.Unix() || r.ARIRenewAt > end.Unix() {
		t.Fatalf("window not recorded: %+v", r)
	}
	a.refreshARI("c", leaf, info, func(string, error) {})
	if asked != 1 {
		t.Fatalf("the CA was asked %d times within the refresh interval", asked)
	}
	if plan := PlanRenewal("c", leaf); plan.DueAt != r.ARIRenewAt {
		t.Fatalf("plan does not use the ARI time: %+v", plan)
	}
}

func writeCertFile(t *testing.T, dir, name string, leaf *x509.Certificate, acmeInfo bool) {
	t.Helper()
	os.WriteFile(filepath.Join(dir, name+".pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}), 0644)
	os.WriteFile(filepath.Join(dir, name+".key"), []byte("key"), 0600)
	if acmeInfo {
		os.WriteFile(filepath.Join(dir, name+".json"), []byte(`{"acme_name":"Let's Encrypt"}`), 0644)
	}
}

func TestRenewAllSkipsCertificatesNotFromACME(t *testing.T) {
	withRenewalFile(t)
	dir := t.TempDir()
	soon := testLeaf(t, time.Now().Add(-80*24*time.Hour), time.Now().Add(24*time.Hour))
	fresh := testLeaf(t, time.Now(), time.Now().Add(90*24*time.Hour))
	writeCertFile(t, dir, "uploaded", soon, false)
	writeCertFile(t, dir, "acme-fresh", fresh, true)
	log, _ := logger.NewFmtLogger()
	r := &AutoRenewer{CertFolder: dir, RenewerConfig: &AutoRenewConfig{RenewAll: true}, AcmeHandler: &ACMEHandler{Logger: log}, Logger: log}
	renewed, err := r.CheckAndRenewCertificates()
	if err != nil || len(renewed) != 0 {
		t.Fatalf("renewed %v, %v", renewed, err)
	}
	if recordOf("uploaded").LastAttempt != 0 || recordOf("acme-fresh").LastAttempt != 0 {
		t.Fatal("a renewal was attempted")
	}
	status := RenewalStatus(dir)
	if _, ok := status["uploaded"]; ok {
		t.Error("an uploaded certificate has a renewal plan")
	}
	if _, ok := status["acme-fresh"]; !ok {
		t.Error("the ACME certificate has no renewal plan")
	}
}
