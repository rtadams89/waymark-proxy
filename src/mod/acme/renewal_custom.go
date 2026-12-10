package acme

// When ACME certificates are renewed, and the outcome of each renewal.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/lego"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

// ariRefresh is how often the CA's renewal window is fetched again.
const ariRefresh = 12 * time.Hour

// RenewalRecord is the renewal state of one certificate.
type RenewalRecord struct {
	LastAttempt int64  `json:"lastAttempt,omitempty"` // Unix seconds
	LastSuccess int64  `json:"lastSuccess,omitempty"`
	LastError   string `json:"lastError,omitempty"`
	Failures    int    `json:"failures,omitempty"` // failed attempts since the last success

	ARISerial  string `json:"ariSerial,omitempty"`  // certificate the ARI fields are for
	ARIChecked int64  `json:"ariChecked,omitempty"` // when the CA was last asked
	ARIStart   int64  `json:"ariStart,omitempty"`   // the CA's suggested window
	ARIEnd     int64  `json:"ariEnd,omitempty"`
	ARIRenewAt int64  `json:"ariRenewAt,omitempty"` // time picked in the window
	ARINone    bool   `json:"ariNone,omitempty"`    // the CA does not offer ARI
}

// RenewalPlan is when a certificate is renewed and why.
type RenewalPlan struct {
	DueAt  int64         `json:"dueAt"`  // Unix seconds
	Reason string        `json:"reason"` // what DueAt is based on
	Record RenewalRecord `json:"record"`
}

var renewals = struct {
	mu      sync.Mutex
	file    string
	records map[string]*RenewalRecord
}{records: map[string]*RenewalRecord{}}

// SetRenewalStatusFile loads and from now on keeps the renewal records in
// file.
func SetRenewalStatusFile(file string) {
	renewals.mu.Lock()
	defer renewals.mu.Unlock()
	renewals.file = file
	renewals.records = map[string]*RenewalRecord{}
	if b, err := os.ReadFile(file); err == nil {
		json.Unmarshal(b, &renewals.records)
	}
	if renewals.records == nil {
		renewals.records = map[string]*RenewalRecord{}
	}
}

// updateRecord changes the record of name and saves the records.
func updateRecord(name string, change func(r *RenewalRecord)) {
	renewals.mu.Lock()
	defer renewals.mu.Unlock()
	r := renewals.records[name]
	if r == nil {
		r = &RenewalRecord{}
		renewals.records[name] = r
	}
	change(r)
	saveRecordsLocked()
}

func saveRecordsLocked() {
	if renewals.file != "" {
		js, _ := json.MarshalIndent(renewals.records, "", " ")
		utils.WriteFileAtomic(renewals.file, js, 0600)
	}
}

func recordOf(name string) RenewalRecord {
	renewals.mu.Lock()
	defer renewals.mu.Unlock()
	if r := renewals.records[name]; r != nil {
		return *r
	}
	return RenewalRecord{}
}

// RemoveRenewalRecord forgets a deleted certificate.
func RemoveRenewalRecord(name string) {
	renewals.mu.Lock()
	defer renewals.mu.Unlock()
	if _, ok := renewals.records[name]; ok {
		delete(renewals.records, name)
		saveRecordsLocked()
	}
}

func recordAttempt(name string, err error) {
	if name == "" {
		return
	}
	now := time.Now().Unix()
	updateRecord(name, func(r *RenewalRecord) {
		r.LastAttempt = now
		if err != nil {
			r.LastError = err.Error()
			r.Failures++
			return
		}
		r.LastSuccess, r.LastError, r.Failures = now, "", 0
	})
}

// earlyRenewDays is the most days before expiry a certificate is renewed.
var earlyRenewDays = 30

func setEarlyRenewDays(days int) {
	renewals.mu.Lock()
	earlyRenewDays = days
	renewals.mu.Unlock()
}

// PlanRenewal returns when the ACME certificate name with leaf is renewed:
// once a third of its lifetime is left (at most earlyRenewDays before it
// expires), or earlier at the time picked in the CA's ARI window.
func PlanRenewal(name string, leaf *x509.Certificate) RenewalPlan {
	rec := recordOf(name)
	renewals.mu.Lock()
	days := earlyRenewDays
	renewals.mu.Unlock()
	lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
	before := lifetime / 3
	reason := "a third of its lifetime left"
	if d := time.Duration(days) * 24 * time.Hour; d < before {
		before = d
		reason = fmt.Sprintf("%d days before it expires", days)
	}
	due := leaf.NotAfter.Add(-before)
	if rec.ARISerial == serialOf(leaf) && rec.ARIRenewAt > 0 && time.Unix(rec.ARIRenewAt, 0).Before(due) {
		due = time.Unix(rec.ARIRenewAt, 0)
		reason = "the CA's suggested renewal window (ARI)"
	}
	return RenewalPlan{DueAt: due.Unix(), Reason: reason, Record: rec}
}

func serialOf(c *x509.Certificate) string {
	return c.SerialNumber.Text(16)
}

func readLeaf(file string) (*x509.Certificate, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("no certificate in " + file)
	}
	return x509.ParseCertificate(block.Bytes)
}

// refreshARI asks the CA when to renew leaf, at most every ariRefresh.
func (a *ACMEHandler) refreshARI(name string, leaf *x509.Certificate, info *CertificateInfoJSON, logf func(string, error)) {
	rec := recordOf(name)
	serial := serialOf(leaf)
	if rec.ARISerial == serial && time.Since(time.Unix(rec.ARIChecked, 0)) < ariRefresh {
		return
	}
	caURL := info.AcmeUrl
	if caURL == "" {
		if u, err := loadCAApiServerFromName(info.AcmeName, a.TestMode); err == nil {
			caURL = u
		}
	}
	if caURL == "" {
		return
	}
	start, end, err := a.renewalWindow(caURL, info.SkipTLS, leaf)
	updateRecord(name, func(r *RenewalRecord) {
		if r.ARISerial != serial {
			r.ARIRenewAt, r.ARIStart, r.ARIEnd = 0, 0, 0
		}
		r.ARISerial, r.ARIChecked = serial, time.Now().Unix()
		r.ARINone = errors.Is(err, api.ErrNoARI)
		if err != nil {
			return
		}
		// A new window gets a new time picked in it
		if start.Unix() != r.ARIStart || end.Unix() != r.ARIEnd || r.ARIRenewAt == 0 {
			r.ARIStart, r.ARIEnd = start.Unix(), end.Unix()
			r.ARIRenewAt = pickInWindow(start, end).Unix()
		}
	})
	if err != nil && !errors.Is(err, api.ErrNoARI) {
		logf("Cannot get the renewal window of "+name+" from the CA (ARI); renewing by its lifetime", err)
	}
}

func pickInWindow(start, end time.Time) time.Time {
	if !end.After(start) {
		return start
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(end.Sub(start))))
	if err != nil {
		return start
	}
	return start.Add(time.Duration(n.Int64()))
}

// renewalWindow fetches the CA's suggested renewal window for leaf with a
// throwaway account key.
func (a *ACMEHandler) renewalWindow(caURL string, skipTLS bool, leaf *x509.Certificate) (time.Time, time.Time, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	config := lego.NewConfig(&ACMEUser{key: key})
	config.CADirURL = caURL
	config.HTTPClient.Timeout = 30 * time.Second
	if skipTLS {
		config.HTTPClient.Transport = &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	}
	client, err := lego.NewClient(config)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	ri, err := client.Certificate.GetRenewalInfo(ctx, leaf)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	return ri.SuggestedWindow.Start, ri.SuggestedWindow.End, nil
}

// replacesID is the ARI identifier of the certificate in file, or "".
func replacesID(file string) string {
	leaf, err := readLeaf(file)
	if err != nil {
		return ""
	}
	id, err := api.MakeARICertID(leaf)
	if err != nil {
		return ""
	}
	return id
}

// IsACMECertificate reports whether the certificate name in folder was
// issued by Waymark's ACME client.
func IsACMECertificate(folder, name string) bool {
	_, err := LoadCertInfoJSON(filepath.Join(folder, name+".json"))
	return err == nil
}

// RenewalStatus returns the plan of every ACME certificate in folder.
func RenewalStatus(folder string) map[string]RenewalPlan {
	out := map[string]RenewalPlan{}
	entries, err := os.ReadDir(folder)
	if err != nil {
		return out
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(e.Name(), ".pem")
		if !ok || !IsACMECertificate(folder, name) {
			continue
		}
		leaf, err := readLeaf(filepath.Join(folder, e.Name()))
		if err != nil {
			continue
		}
		out[name] = PlanRenewal(name, leaf)
	}
	return out
}
