package waf

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/corazawaf/coraza/v3/types"

	"github.com/rtadams89/waymark-proxy/mod/utils"
)

const (
	ActionDetected = "detected"
	ActionBlocked  = "blocked"
)

// Event is a request whose anomaly score reached the threshold.
type Event struct {
	ID        string  `json:"id"`
	Time      int64   `json:"time"` // Unix milliseconds
	Node      string  `json:"node"`
	Rule      string  `json:"rule"`
	Host      string  `json:"host"`
	Method    string  `json:"method"`
	URI       string  `json:"uri"`
	Path      string  `json:"path"`
	Client    string  `json:"client"`
	UserAgent string  `json:"userAgent"`
	Action    string  `json:"action"`
	Score     int     `json:"score"`
	Threshold int     `json:"threshold"`
	Paranoia  int     `json:"paranoia"`
	Matches   []Match `json:"matches"`
}

// Match is one CRS rule that matched, and what it matched.
type Match struct {
	RuleID   int    `json:"ruleId"`
	Message  string `json:"message"`
	Severity string `json:"severity"`
	Target   string `json:"target,omitempty"`
	Value    string `json:"value,omitempty"`
}

var totalScoreRx = regexp.MustCompile(`Total Score: (\d+)`)

func newEvent(id string, r *http.Request, req Request, rs *RuleSettings, uri string, matched []types.MatchedRule) *Event {
	ev := &Event{
		ID:        id,
		Time:      time.Now().UnixMilli(),
		Rule:      req.Rule,
		Host:      r.Host,
		Method:    r.Method,
		URI:       truncate(maskInline(uri), 500),
		Path:      truncate(r.URL.Path, 500),
		Client:    req.ClientIP,
		UserAgent: truncate(r.UserAgent(), 200),
		Score:     rs.Threshold,
		Threshold: rs.Threshold,
		Paranoia:  rs.Paranoia,
		Matches:   []Match{},
	}
	seen := map[string]bool{}
	for _, mr := range matched {
		if mr.Rule().ID() == 949110 {
			if m := totalScoreRx.FindStringSubmatch(mr.Message()); m != nil {
				ev.Score, _ = strconv.Atoi(m[1])
			}
			continue
		}
		if !attackRule(mr) {
			continue
		}
		base := Match{RuleID: mr.Rule().ID(), Message: mr.Message(), Severity: mr.Rule().Severity().String()}
		// The first link of a chained rule names what it matched
		datas := []types.MatchData{}
		for _, md := range mr.MatchedDatas() {
			if md.ChainLevel() == 0 {
				datas = append(datas, md)
			}
		}
		if len(datas) == 0 {
			ev.Matches = append(ev.Matches, base)
			continue
		}
		for _, md := range datas {
			m := base
			m.Target = md.Variable().Name()
			if md.Key() != "" {
				m.Target += ":" + md.Key()
			}
			k := strconv.Itoa(m.RuleID) + "|" + m.Target
			if seen[k] {
				continue
			}
			seen[k] = true
			m.Value = maskValue(md.Variable().Name(), md.Key(), md.Value())
			ev.Matches = append(ev.Matches, m)
		}
	}
	return ev
}

var (
	sensitiveNameRx = regexp.MustCompile(`(?i)pass|pwd|secret|token|api[-_]?key|auth|session|sess_?id|cookie|csrf|xsrf|jwt|bearer|otp|signature|credential|private`)
	inlineSecretRx  = regexp.MustCompile(`(?i)([\w.-]*(?:pass|pwd|secret|token|api[-_]?key|auth|session|sess_?id|csrf|xsrf|jwt|otp|signature|credential)[\w.-]*["']?\s*[=:]\s*["']?)([^&"',;\s}]+)`)
	bearerRx        = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
)

// maskValue hides secrets in a matched value and shortens it.
func maskValue(variable, key, value string) string {
	if variable == "REQUEST_COOKIES" || (key != "" && sensitiveNameRx.MatchString(key)) {
		return "[masked]"
	}
	return truncate(maskInline(value), 100)
}

// maskInline hides the values of secret-looking fields in a query string,
// form body, JSON or header value.
func maskInline(s string) string {
	s = inlineSecretRx.ReplaceAllString(s, "${1}[masked]")
	return bearerRx.ReplaceAllString(s, "$1 [masked]")
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// Store keeps recent events in memory and in a JSON lines file.
type Store struct {
	mu     sync.RWMutex
	path   string
	max    int
	maxAge time.Duration
	events []*Event // oldest first
	lines  int
	file   *os.File
}

func openStore(path string, max int, maxAge time.Duration) (*Store, error) {
	s := &Store{path: path, max: max, maxAge: maxAge}
	if path == "" {
		return s, nil
	}
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
		for sc.Scan() {
			s.lines++
			ev := &Event{}
			if json.Unmarshal(sc.Bytes(), ev) == nil && ev.ID != "" {
				s.events = append(s.events, ev)
			}
		}
		f.Close()
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	sort.SliceStable(s.events, func(i, j int) bool { return s.events[i].Time < s.events[j].Time })
	s.prune(time.Now())
	if err := s.compact(); err != nil {
		return nil, err
	}
	return s, nil
}

// prune drops events past the age and count limits.
func (s *Store) prune(now time.Time) {
	cutoff := now.Add(-s.maxAge).UnixMilli()
	i := 0
	for i < len(s.events) && s.events[i].Time < cutoff {
		i++
	}
	if over := len(s.events) - i - s.max; over > 0 {
		i += over
	}
	if i > 0 {
		s.events = append([]*Event(nil), s.events[i:]...)
	}
}

// compact rewrites the file with the kept events and reopens it for appending.
func (s *Store) compact() error {
	if s.path == "" {
		return nil
	}
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	var b strings.Builder
	for _, ev := range s.events {
		line, _ := json.Marshal(ev)
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := utils.WriteFileAtomic(s.path, []byte(b.String()), 0600); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	s.file = f
	s.lines = len(s.events)
	return nil
}

func (s *Store) add(ev *Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = append(s.events, ev)
	s.prune(time.Now())
	if s.file == nil {
		return
	}
	line, _ := json.Marshal(ev)
	s.file.Write(append(line, '\n'))
	s.lines++
	if s.lines > 2*s.max {
		s.compact()
	}
}

func (s *Store) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
}

// Clear deletes every stored event.
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events = nil
	return s.compact()
}

func (s *Store) Get(id string) *Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].ID == id {
			return s.events[i]
		}
	}
	return nil
}

// Filter selects events; empty fields match everything.
type Filter struct {
	Rule   string
	Host   string
	Client string
	Action string
	RuleID int
	Text   string // found in the URI, user agent or a rule message
	Since  int64  // Unix milliseconds
	Offset int
	Limit  int
}

func (f Filter) match(ev *Event) bool {
	if f.Since > 0 && ev.Time < f.Since {
		return false
	}
	if (f.Rule != "" && ev.Rule != f.Rule) || (f.Host != "" && !strings.EqualFold(ev.Host, f.Host)) ||
		(f.Client != "" && ev.Client != f.Client) || (f.Action != "" && ev.Action != f.Action) {
		return false
	}
	if f.RuleID != 0 {
		found := false
		for _, m := range ev.Matches {
			if m.RuleID == f.RuleID {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.Text != "" {
		t := strings.ToLower(f.Text)
		if strings.Contains(strings.ToLower(ev.URI), t) || strings.Contains(strings.ToLower(ev.UserAgent), t) {
			return true
		}
		for _, m := range ev.Matches {
			if strings.Contains(strings.ToLower(m.Message), t) {
				return true
			}
		}
		return false
	}
	return true
}

// Query returns the matching events, newest first, and how many matched.
func (s *Store) Query(f Filter) ([]*Event, int) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*Event{}
	total := 0
	for i := len(s.events) - 1; i >= 0; i-- {
		if !f.match(s.events[i]) {
			continue
		}
		if total >= f.Offset && len(out) < f.Limit {
			out = append(out, s.events[i])
		}
		total++
	}
	return out, total
}

// Count is a value and how many events had it.
type Count struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	Count int    `json:"count"`
}

// Summary counts the events of the last 24 hours.
type Summary struct {
	Detected   int        `json:"detected"`
	Blocked    int        `json:"blocked"`
	Hourly     []HourStat `json:"hourly"` // oldest first
	TopRules   []Count    `json:"topRules"`
	TopHosts   []Count    `json:"topHosts"`
	TopClients []Count    `json:"topClients"`
}

type HourStat struct {
	Start    int64 `json:"start"` // Unix milliseconds
	Detected int   `json:"detected"`
	Blocked  int   `json:"blocked"`
}

func (s *Store) Summary(now time.Time) Summary {
	sum := Summary{}
	hourStart := now.Truncate(time.Hour)
	first := hourStart.Add(-23 * time.Hour)
	for i := 0; i < 24; i++ {
		sum.Hourly = append(sum.Hourly, HourStat{Start: first.Add(time.Duration(i) * time.Hour).UnixMilli()})
	}
	since := now.Add(-24 * time.Hour).UnixMilli()
	rules, ruleLabels, hosts, clients := map[string]int{}, map[string]string{}, map[string]int{}, map[string]int{}

	s.mu.RLock()
	for i := len(s.events) - 1; i >= 0 && s.events[i].Time >= since; i-- {
		ev := s.events[i]
		blocked := ev.Action == ActionBlocked
		if blocked {
			sum.Blocked++
		} else {
			sum.Detected++
		}
		if h := int((ev.Time - first.UnixMilli()) / int64(time.Hour/time.Millisecond)); h >= 0 && h < 24 {
			if blocked {
				sum.Hourly[h].Blocked++
			} else {
				sum.Hourly[h].Detected++
			}
		}
		counted := map[int]bool{}
		for _, m := range ev.Matches {
			if !counted[m.RuleID] {
				counted[m.RuleID] = true
				k := strconv.Itoa(m.RuleID)
				rules[k]++
				ruleLabels[k] = m.Message
			}
		}
		hosts[ev.Host]++
		clients[ev.Client]++
	}
	s.mu.RUnlock()

	sum.TopRules = top(rules, ruleLabels, 5)
	sum.TopHosts = top(hosts, nil, 5)
	sum.TopClients = top(clients, nil, 5)
	return sum
}

func top(counts map[string]int, labels map[string]string, n int) []Count {
	out := []Count{}
	for k, c := range counts {
		out = append(out, Count{Key: k, Label: labels[k], Count: c})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}
