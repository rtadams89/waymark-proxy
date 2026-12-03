// Package waf inspects proxied requests with the OWASP Core Rule Set (CRS),
// run by the Coraza engine, and records the requests it detects or blocks.
package waf

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"
	"github.com/corazawaf/coraza/v3/types/variables"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

type Mode string

const (
	ModeOff    Mode = ""
	ModeDetect Mode = "detect"
	ModeBlock  Mode = "block"
)

const (
	DefaultParanoia  = 1
	DefaultThreshold = 5
	BodyLimit        = 128 * 1024
	MaxEvents        = 10000
	MaxEventAge      = 30 * 24 * time.Hour
)

// Exclusion turns off a CRS rule, for every request or only under a path,
// and for the whole request or only one target (e.g. ARGS:q).
type Exclusion struct {
	ID      string `json:"id"`
	RuleID  int    `json:"ruleId"`
	Path    string `json:"path,omitempty"`
	Target  string `json:"target,omitempty"`
	Note    string `json:"note,omitempty"`
	Created int64  `json:"created"`
}

// RuleSettings are a proxy rule's WAF settings.
type RuleSettings struct {
	Mode       Mode        `json:"mode"`
	Paranoia   int         `json:"paranoia,omitempty"`
	Threshold  int         `json:"threshold,omitempty"`
	Apps       []string    `json:"apps,omitempty"`
	Exclusions []Exclusion `json:"exclusions,omitempty"`
}

// Settings are the global WAF settings (conf/waf.json).
type Settings struct {
	Enabled     bool        `json:"enabled"`
	DefaultMode Mode        `json:"defaultMode"`
	Exclusions  []Exclusion `json:"exclusions"`
}

// Request describes the request being inspected.
type Request struct {
	Rule     string // the proxy rule; "" for the default site
	Settings *RuleSettings
	ClientIP string
}

// Result is a request that reached the anomaly score threshold.
type Result struct {
	Event   *Event
	Blocked bool
}

type Options struct {
	SettingsFile string
	EventsFile   string
	NodeName     string
	Logger       *logger.Logger
}

type Engine struct {
	opt      Options
	settings atomic.Pointer[Settings]
	saveMu   sync.Mutex

	wafMu sync.Mutex
	wafs  map[string]coraza.WAF

	store  *Store
	alerts *alerter
}

// New loads the settings and the stored events.
func New(opt Options) (*Engine, error) {
	e := &Engine{opt: opt, wafs: map[string]coraza.WAF{}}
	s := Settings{DefaultMode: ModeDetect, Exclusions: []Exclusion{}}
	if data, err := os.ReadFile(opt.SettingsFile); err == nil {
		if err := json.Unmarshal(data, &s); err != nil {
			return nil, fmt.Errorf("read %s: %w", opt.SettingsFile, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if s.Exclusions == nil {
		s.Exclusions = []Exclusion{}
	}
	e.settings.Store(&s)

	store, err := openStore(opt.EventsFile, MaxEvents, MaxEventAge)
	if err != nil {
		return nil, err
	}
	e.store = store
	e.alerts = newAlerter(opt.Logger)
	return e, nil
}

func (e *Engine) Close() {
	e.alerts.stop()
	e.store.close()
}

func (e *Engine) Events() *Store { return e.store }

// Settings returns a copy of the global settings.
func (e *Engine) Settings() Settings {
	s := *e.settings.Load()
	s.Exclusions = slices.Clone(s.Exclusions)
	return s
}

// SetSettings validates and saves the global settings.
func (e *Engine) SetSettings(s Settings) error {
	if s.DefaultMode != ModeOff && s.DefaultMode != ModeDetect && s.DefaultMode != ModeBlock {
		return fmt.Errorf("unknown mode %q", s.DefaultMode)
	}
	if s.Exclusions == nil {
		s.Exclusions = []Exclusion{}
	}
	for _, x := range s.Exclusions {
		if err := ValidateExclusion(x); err != nil {
			return err
		}
	}
	e.saveMu.Lock()
	defer e.saveMu.Unlock()
	data, _ := json.MarshalIndent(s, "", "  ")
	if err := utils.WriteFileAtomic(e.opt.SettingsFile, data, 0640); err != nil {
		return err
	}
	e.settings.Store(&s)
	return nil
}

// DefaultSiteSettings are used for requests no proxy rule matched.
func (e *Engine) DefaultSiteSettings() *RuleSettings {
	return &RuleSettings{Mode: e.settings.Load().DefaultMode}
}

// ValidateRuleSettings checks the values and fills in defaults.
func ValidateRuleSettings(rs *RuleSettings) error {
	if rs.Mode != ModeOff && rs.Mode != ModeDetect && rs.Mode != ModeBlock {
		return fmt.Errorf("unknown mode %q", rs.Mode)
	}
	if rs.Paranoia == 0 {
		rs.Paranoia = DefaultParanoia
	}
	if rs.Paranoia < 1 || rs.Paranoia > 4 {
		return errors.New("paranoia level must be 1 to 4")
	}
	if rs.Threshold == 0 {
		rs.Threshold = DefaultThreshold
	}
	if rs.Threshold < 1 || rs.Threshold > 1000 {
		return errors.New("anomaly score threshold must be 1 to 1000")
	}
	apps := []string{}
	for _, a := range rs.Apps {
		if !isApp(a) {
			return fmt.Errorf("unknown application %q", a)
		}
		if !slices.Contains(apps, a) {
			apps = append(apps, a)
		}
	}
	sort.Strings(apps)
	rs.Apps = apps
	for _, x := range rs.Exclusions {
		if err := ValidateExclusion(x); err != nil {
			return err
		}
	}
	return nil
}

// ValidateExclusion checks an exclusion's rule ID, path, target and note.
func ValidateExclusion(x Exclusion) error {
	if x.RuleID < 1 || x.RuleID > 99999999 {
		return errors.New("invalid CRS rule ID")
	}
	if x.Path != "" && !strings.HasPrefix(x.Path, "/") {
		return errors.New("the path must start with /")
	}
	if len(x.Path) > 1000 || len(x.Target) > 300 || len(x.Note) > 200 {
		return errors.New("the path, target or note is too long")
	}
	if x.Target != "" {
		if _, _, err := parseTarget(x.Target); err != nil {
			return err
		}
	}
	return nil
}

// NewExclusion returns x with a new ID and creation time.
func NewExclusion(x Exclusion) Exclusion {
	x.ID = newID()
	x.Created = time.Now().Unix()
	x.Path = strings.TrimSpace(x.Path)
	x.Target = strings.TrimSpace(x.Target)
	x.Note = strings.TrimSpace(x.Note)
	return x
}

// parseTarget splits "VARIABLE:key" (the key is optional).
func parseTarget(t string) (variables.RuleVariable, string, error) {
	name, key, _ := strings.Cut(t, ":")
	v, err := variables.Parse(strings.TrimSpace(name))
	if err != nil {
		return 0, "", fmt.Errorf("unknown target %q", t)
	}
	return v, key, nil
}

// pathMatches reports whether an exclusion path covers the request path.
func pathMatches(prefix, path string) bool {
	if prefix == "" || prefix == path {
		return true
	}
	if strings.HasSuffix(prefix, "/") {
		return strings.HasPrefix(path, prefix)
	}
	return strings.HasPrefix(path, prefix+"/")
}

// CRSVersion is the bundled Core Rule Set version.
func CRSVersion() string {
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, m := range info.Deps {
			if m.Path == "github.com/corazawaf/coraza-coreruleset/v4" {
				return strings.TrimPrefix(m.Version, "v")
			}
		}
	}
	return ""
}

func (e *Engine) waf(rs *RuleSettings) (coraza.WAF, error) {
	key := fmt.Sprintf("%d|%d|%s", rs.Paranoia, rs.Threshold, strings.Join(rs.Apps, ","))
	e.wafMu.Lock()
	defer e.wafMu.Unlock()
	if w, ok := e.wafs[key]; ok {
		return w, nil
	}
	var d strings.Builder
	fmt.Fprintf(&d, `SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit %d
SecRequestBodyInMemoryLimit %d
SecRequestBodyLimitAction ProcessPartial
SecResponseBodyAccess Off
SecAuditEngine Off
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
SecAction "id:900110,phase:1,pass,t:none,nolog,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=4"
`, BodyLimit, BodyLimit, rs.Paranoia, rs.Threshold)
	for _, part := range []string{"config", "before"} {
		for _, a := range rs.Apps {
			fmt.Fprintf(&d, "Include crsplugins/%s/*-%s.conf\n", a, part)
		}
	}
	d.WriteString("Include @owasp_crs/REQUEST-*.conf\n")
	for _, a := range rs.Apps {
		if files, _ := fs.Glob(pluginFS, "crsplugins/"+a+"/*-after.conf"); len(files) > 0 {
			fmt.Fprintf(&d, "Include crsplugins/%s/*-after.conf\n", a)
		}
	}
	w, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(rulesFS{}).WithDirectives(d.String()))
	if err != nil {
		return nil, err
	}
	e.wafs[key] = w
	return w, nil
}

// rulesFS serves the application plugins and the bundled CRS.
type rulesFS struct{}

func (rulesFS) Open(name string) (fs.File, error) {
	if strings.HasPrefix(name, "crsplugins/") {
		return pluginFS.Open(name)
	}
	return coreruleset.FS.Open(name)
}

func (rulesFS) Glob(pattern string) ([]string, error) {
	if strings.HasPrefix(pattern, "crsplugins/") {
		return fs.Glob(pluginFS, pattern)
	}
	return fs.Glob(coreruleset.FS, pattern)
}

// ruleRemover is implemented by Coraza's transactions.
type ruleRemover interface {
	RemoveRuleByID(id int)
	RemoveRuleTargetByID(id int, variable variables.RuleVariable, key string, keyRx *regexp.Regexp)
}

// Inspect runs the request through CRS. It returns nil unless the anomaly
// score reached the threshold. The request body stays readable.
func (e *Engine) Inspect(r *http.Request, req Request) *Result {
	global := e.settings.Load()
	if !global.Enabled || req.Settings == nil || req.Settings.Mode == ModeOff {
		return nil
	}
	rs := *req.Settings
	if ValidateRuleSettings(&rs) != nil {
		return nil
	}
	w, err := e.waf(&rs)
	if err != nil {
		e.alerts.logOnce("ruleset", "Could not load the WAF rules; requests are not inspected", err)
		return nil
	}

	id := newID()
	tx := w.NewTransactionWithID(id)
	defer func() {
		tx.ProcessLogging()
		tx.Close()
	}()

	if rm, ok := tx.(ruleRemover); ok {
		for _, x := range append(slices.Clone(global.Exclusions), rs.Exclusions...) {
			if !pathMatches(x.Path, r.URL.Path) {
				continue
			}
			if x.Target == "" {
				rm.RemoveRuleByID(x.RuleID)
			} else if v, key, err := parseTarget(x.Target); err == nil {
				rm.RemoveRuleTargetByID(x.RuleID, v, key, nil)
			}
		}
	}

	serverIP, serverPort := "", 0
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if host, port, err := net.SplitHostPort(addr.String()); err == nil {
			serverIP = host
			serverPort, _ = strconv.Atoi(port)
		}
	}
	tx.ProcessConnection(req.ClientIP, 0, serverIP, serverPort)
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	tx.ProcessURI(uri, r.Method, r.Proto)
	tx.AddRequestHeader("Host", r.Host)
	for name, values := range r.Header {
		for _, v := range values {
			tx.AddRequestHeader(name, v)
		}
	}
	if r.ContentLength > 0 && r.Header.Get("Content-Length") == "" {
		tx.AddRequestHeader("Content-Length", strconv.FormatInt(r.ContentLength, 10))
	}
	if len(r.TransferEncoding) > 0 {
		tx.AddRequestHeader("Transfer-Encoding", strings.Join(r.TransferEncoding, ","))
	}

	it := tx.ProcessRequestHeaders()
	if it == nil {
		if inspectBody(r) {
			buf, err := io.ReadAll(io.LimitReader(r.Body, BodyLimit))
			r.Body = readCloser{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
			if err == nil {
				tx.WriteRequestBody(buf)
			}
		}
		it, _ = tx.ProcessRequestBody()
	}
	if it == nil {
		return nil
	}

	ev := newEvent(id, r, req, &rs, uri, tx.MatchedRules())
	ev.Node = e.opt.NodeName
	blocked := rs.Mode == ModeBlock
	if blocked {
		ev.Action = ActionBlocked
	} else {
		ev.Action = ActionDetected
	}
	e.store.add(ev)
	e.alerts.event(ev)
	return &Result{Event: ev, Blocked: blocked}
}

type readCloser struct {
	io.Reader
	io.Closer
}

// inspectBody reports whether the request has a form, JSON or XML body.
func inspectBody(r *http.Request) bool {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return false
	}
	ct, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	switch {
	case ct == "application/x-www-form-urlencoded", ct == "application/json", ct == "application/xml", ct == "text/xml":
		return true
	case strings.HasSuffix(ct, "+json"), strings.HasSuffix(ct, "+xml"):
		return true
	}
	return false
}

func newID() string {
	b := make([]byte, 6)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// attackRule reports whether a matched rule is a detection rule rather
// than CRS setup or scoring.
func attackRule(mr types.MatchedRule) bool {
	id := mr.Rule().ID()
	return mr.Message() != "" && ((id >= 911000 && id < 949000) || id >= 9500000)
}
