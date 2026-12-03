package waf

import (
	"io"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	e, err := New(Options{SettingsFile: filepath.Join(dir, "waf.json"), EventsFile: filepath.Join(dir, "events.jsonl"), NodeName: "node1"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.Close)
	s := e.Settings()
	s.Enabled = true
	if err := e.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	return e
}

func inspect(e *Engine, method, target, body, contentType string, rs *RuleSettings) *Result {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0")
	r.Header.Set("Accept", "text/html")
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	return e.Inspect(r, Request{Rule: "app.example", Settings: rs, ClientIP: "203.0.113.7"})
}

func hasMatch(ev *Event, ruleID int, target string) bool {
	for _, m := range ev.Matches {
		if m.RuleID == ruleID && (target == "" || m.Target == target) {
			return true
		}
	}
	return false
}

const sqli = "/item?id=1%27%20OR%201%3D1--"

func TestBlockAndDetect(t *testing.T) {
	e := newTestEngine(t)
	res := inspect(e, "GET", sqli, "", "", &RuleSettings{Mode: ModeBlock})
	if res == nil || !res.Blocked || res.Event.Action != ActionBlocked {
		t.Fatalf("SQL injection was not blocked: %+v", res)
	}
	if !hasMatch(res.Event, 942100, "ARGS:id") || res.Event.Score < 5 || res.Event.Node != "node1" || res.Event.Rule != "app.example" {
		t.Fatalf("unexpected event: %+v", res.Event)
	}
	if e.Events().Get(res.Event.ID) == nil {
		t.Fatal("the event was not stored")
	}

	res = inspect(e, "GET", sqli, "", "", &RuleSettings{Mode: ModeDetect})
	if res == nil || res.Blocked || res.Event.Action != ActionDetected {
		t.Fatalf("detect mode: %+v", res)
	}
	if res := inspect(e, "GET", "/item?id=42", "", "", &RuleSettings{Mode: ModeBlock}); res != nil {
		t.Fatalf("a clean request was flagged: %+v", res.Event)
	}
}

func TestOffAndDisabled(t *testing.T) {
	e := newTestEngine(t)
	if inspect(e, "GET", sqli, "", "", &RuleSettings{Mode: ModeOff}) != nil || inspect(e, "GET", sqli, "", "", nil) != nil {
		t.Fatal("a rule with the WAF off was inspected")
	}
	s := e.Settings()
	s.Enabled = false
	e.SetSettings(s)
	if inspect(e, "GET", sqli, "", "", &RuleSettings{Mode: ModeBlock}) != nil {
		t.Fatal("inspected with the WAF turned off")
	}
}

func TestExclusions(t *testing.T) {
	e := newTestEngine(t)
	block := func(x ...Exclusion) *RuleSettings { return &RuleSettings{Mode: ModeBlock, Exclusions: x} }
	cases := []struct {
		name   string
		rs     *RuleSettings
		target string
		passes bool
	}{
		{"whole rule", block(Exclusion{RuleID: 942100}), sqli, true},
		{"path covers", block(Exclusion{RuleID: 942100, Path: "/item"}), sqli, true},
		{"other path", block(Exclusion{RuleID: 942100, Path: "/other"}), sqli, false},
		{"path is a prefix of a longer name", block(Exclusion{RuleID: 942100, Path: "/ite"}), sqli, false},
		{"target", block(Exclusion{RuleID: 942100, Target: "ARGS:id"}), sqli, true},
		{"other target", block(Exclusion{RuleID: 942100, Target: "ARGS:q"}), sqli, false},
		{"other parameter still checked", block(Exclusion{RuleID: 942100, Target: "ARGS:id"}), "/item?q=1%27%20OR%201%3D1--", false},
	}
	for _, c := range cases {
		res := inspect(e, "GET", c.target, "", "", c.rs)
		if (res == nil) != c.passes {
			t.Errorf("%s: passes = %v, want %v", c.name, res == nil, c.passes)
		}
	}

	s := e.Settings()
	s.Exclusions = []Exclusion{NewExclusion(Exclusion{RuleID: 942100, Target: "ARGS:id"})}
	if err := e.SetSettings(s); err != nil {
		t.Fatal(err)
	}
	if inspect(e, "GET", sqli, "", "", block()) != nil {
		t.Error("the global exclusion was not applied")
	}
}

func TestBodyInspectedAndKept(t *testing.T) {
	e := newTestEngine(t)
	body := `{"name":"x' UNION SELECT password FROM users--"}`
	r := httptest.NewRequest("POST", "/api/save", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "*/*")
	res := e.Inspect(r, Request{Settings: &RuleSettings{Mode: ModeBlock}, ClientIP: "203.0.113.7"})
	if res == nil {
		t.Fatal("SQL injection in a JSON body was not detected")
	}
	if got, _ := io.ReadAll(r.Body); string(got) != body {
		t.Fatalf("the body was changed: %q", got)
	}

	big := strings.Repeat("a", BodyLimit) + "' UNION SELECT password FROM users--"
	r = httptest.NewRequest("POST", "/upload", strings.NewReader(big))
	r.Header.Set("Content-Type", "application/octet-stream")
	e.Inspect(r, Request{Settings: &RuleSettings{Mode: ModeDetect}, ClientIP: "203.0.113.7"})
	if got, _ := io.ReadAll(r.Body); string(got) != big {
		t.Fatal("an uninspected body was changed")
	}
}

func TestSecretsMasked(t *testing.T) {
	e := newTestEngine(t)
	res := inspect(e, "POST", "/login?token=abc123", "user=bob&password=1%27%20OR%201%3D1--", "application/x-www-form-urlencoded", &RuleSettings{Mode: ModeDetect})
	if res == nil {
		t.Fatal("not detected")
	}
	if strings.Contains(res.Event.URI, "abc123") {
		t.Errorf("token in the URI: %q", res.Event.URI)
	}
	for _, m := range res.Event.Matches {
		if strings.Contains(m.Value, "OR 1=1") && strings.Contains(m.Target, "password") {
			t.Errorf("password value stored: %+v", m)
		}
	}
	if got := maskValue("REQUEST_BODY", "", "user=bob&password=hunter2&x=1"); strings.Contains(got, "hunter2") {
		t.Errorf("body masking: %q", got)
	}
	if got := maskValue("REQUEST_HEADERS", "x-custom", "Bearer eyJhbGciOi.abc"); strings.Contains(got, "eyJ") {
		t.Errorf("bearer masking: %q", got)
	}
	if got := maskValue("REQUEST_COOKIES", "theme", "dark"); got != "[masked]" {
		t.Errorf("cookie masking: %q", got)
	}
	if got := maskValue("ARGS", "q", strings.Repeat("x", 300)); len([]rune(got)) != 101 {
		t.Errorf("value not shortened: %d", len(got))
	}
}

func TestApps(t *testing.T) {
	e := newTestEngine(t)
	for _, a := range Apps() {
		rs := &RuleSettings{Mode: ModeDetect, Apps: []string{a.ID}}
		if err := ValidateRuleSettings(rs); err != nil {
			t.Fatal(err)
		}
		if _, err := e.waf(rs); err != nil {
			t.Errorf("%s rules: %v", a.ID, err)
		}
	}
	if err := ValidateRuleSettings(&RuleSettings{Mode: ModeDetect, Apps: []string{"nope"}}); err == nil {
		t.Error("an unknown application was accepted")
	}
}

func TestValidation(t *testing.T) {
	bad := []RuleSettings{{Mode: "maybe"}, {Mode: ModeBlock, Paranoia: 5}, {Mode: ModeBlock, Threshold: -1},
		{Mode: ModeBlock, Exclusions: []Exclusion{{RuleID: 0}}}, {Mode: ModeBlock, Exclusions: []Exclusion{{RuleID: 942100, Path: "x"}}},
		{Mode: ModeBlock, Exclusions: []Exclusion{{RuleID: 942100, Target: "NOPE:x"}}}}
	for _, rs := range bad {
		if ValidateRuleSettings(&rs) == nil {
			t.Errorf("accepted %+v", rs)
		}
	}
	rs := RuleSettings{Mode: ModeBlock}
	if err := ValidateRuleSettings(&rs); err != nil || rs.Paranoia != DefaultParanoia || rs.Threshold != DefaultThreshold {
		t.Errorf("defaults: %+v %v", rs, err)
	}
}

func TestSettingsSaved(t *testing.T) {
	dir := t.TempDir()
	opt := Options{SettingsFile: filepath.Join(dir, "waf.json"), EventsFile: filepath.Join(dir, "e.jsonl")}
	e, _ := New(opt)
	if s := e.Settings(); s.Enabled || s.DefaultMode != ModeDetect {
		t.Fatalf("defaults: %+v", s)
	}
	e.SetSettings(Settings{Enabled: true, DefaultMode: ModeBlock})
	if err := e.SetSettings(Settings{DefaultMode: "x"}); err == nil {
		t.Error("an unknown default mode was accepted")
	}
	e.Close()
	e, _ = New(opt)
	defer e.Close()
	if s := e.Settings(); !s.Enabled || s.DefaultMode != ModeBlock {
		t.Fatalf("not reloaded: %+v", s)
	}
}

func TestPathMatches(t *testing.T) {
	for _, c := range []struct {
		prefix, path string
		want         bool
	}{{"", "/a", true}, {"/a", "/a", true}, {"/a", "/a/b", true}, {"/a", "/ab", false}, {"/a/", "/a/b", true}, {"/a/", "/a", false}} {
		if got := pathMatches(c.prefix, c.path); got != c.want {
			t.Errorf("pathMatches(%q, %q) = %v", c.prefix, c.path, got)
		}
	}
}

func TestStoreLimitsAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.jsonl")
	s, err := openStore(path, 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	s.add(&Event{ID: "old", Time: now - 2*time.Hour.Milliseconds()})
	for i, id := range []string{"a", "b", "c", "d"} {
		s.add(&Event{ID: id, Time: now + int64(i), Host: "h", Action: ActionBlocked, Client: "1.1.1.1", Matches: []Match{{RuleID: 942100, Message: "SQLi"}}})
	}
	if s.Get("old") != nil || s.Get("a") != nil || s.Get("d") == nil {
		t.Fatal("age or count limit not applied")
	}
	list, total := s.Query(Filter{RuleID: 942100})
	if total != 3 || list[0].ID != "d" {
		t.Fatalf("query: %d %v", total, list)
	}
	if _, total := s.Query(Filter{Text: "sqli"}); total != 3 {
		t.Fatalf("text filter: %d", total)
	}
	if _, total := s.Query(Filter{Action: ActionDetected}); total != 0 {
		t.Fatalf("action filter: %d", total)
	}
	sum := s.Summary(time.Now())
	if sum.Blocked != 3 || len(sum.Hourly) != 24 || sum.TopRules[0].Key != "942100" || sum.TopClients[0].Count != 3 {
		t.Fatalf("summary: %+v", sum)
	}
	s.close()

	s, _ = openStore(path, 3, time.Hour)
	if _, total := s.Query(Filter{}); total != 3 {
		t.Fatalf("reloaded %d events", total)
	}
	s.Clear()
	s.close()
	s, _ = openStore(path, 3, time.Hour)
	defer s.close()
	if _, total := s.Query(Filter{}); total != 0 {
		t.Fatal("Clear did not delete the events")
	}
}

func TestAlertsThrottled(t *testing.T) {
	a := &alerter{seen: map[string]*alertState{}, once: map[string]bool{}, done: make(chan struct{})}
	clock := time.Unix(1000, 0)
	a.now = func() time.Time { return clock }
	var lines []string
	a.print = func(l string) { lines = append(lines, l) }
	ev := func(client string) *Event {
		return &Event{ID: "e", Client: client, Action: ActionBlocked, Matches: []Match{{RuleID: 942100, Message: "SQLi"}}}
	}
	a.event(ev("1.1.1.1"))
	a.event(ev("1.1.1.1"))
	a.event(ev("1.1.1.1"))
	a.event(ev("2.2.2.2"))
	if len(lines) != 2 {
		t.Fatalf("lines: %v", lines)
	}
	clock = clock.Add(alertWindow)
	a.flush(false)
	if len(lines) != 3 || !strings.HasPrefix(lines[2], "2 more requests from 1.1.1.1") {
		t.Fatalf("lines: %v", lines)
	}
	a.event(ev("1.1.1.1"))
	if len(lines) != 4 {
		t.Fatalf("a new window was not logged: %v", lines)
	}
}
