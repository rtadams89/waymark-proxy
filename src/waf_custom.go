package main

// Web application firewall (mod/waf): settings, exclusions and events.

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/auth"
	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy"
	"github.com/rtadams89/waymark-proxy/mod/utils"
	"github.com/rtadams89/waymark-proxy/mod/waf"
)

var wafEngine *waf.Engine

func initWAF() {
	e, err := waf.New(waf.Options{
		SettingsFile: filepath.Join(CONF_FOLDER, "waf.json"),
		EventsFile:   filepath.Join(*path_logFile, "waf_events.jsonl"),
		NodeName:     haNodeName(haConfig()),
		Logger:       SystemWideLogger,
	})
	if err != nil {
		SystemWideLogger.PrintAndLog("waf", "Could not start the web application firewall; requests are not inspected", err)
		return
	}
	wafEngine = e
}

// newRuleWAFSettings are the settings of a new proxy rule: the default mode.
func newRuleWAFSettings() *waf.RuleSettings {
	if wafEngine == nil {
		return nil
	}
	mode := wafEngine.Settings().DefaultMode
	if mode == waf.ModeOff {
		return nil
	}
	return &waf.RuleSettings{Mode: mode, Paranoia: waf.DefaultParanoia, Threshold: waf.DefaultThreshold}
}

func RegisterWAFAPIs(authRouter *auth.RouterDef) {
	authRouter.HandleFunc("/api/waf/settings", HandleWAFSettings)
	authRouter.HandleFunc("/api/waf/rule", HandleWAFRule)
	authRouter.HandleFunc("/api/waf/rules", HandleWAFRules)
	authRouter.HandleFunc("/api/waf/exclusions/add", HandleWAFExclusionAdd)
	authRouter.HandleFunc("/api/waf/exclusions/remove", HandleWAFExclusionRemove)
	authRouter.HandleFunc("/api/waf/events", HandleWAFEvents)
	authRouter.HandleFunc("/api/waf/event", HandleWAFEvent)
	authRouter.HandleFunc("/api/waf/events/clear", HandleWAFEventsClear)
	authRouter.HandleFunc("/api/waf/summary", HandleWAFSummary)
}

func wafAvailable(w http.ResponseWriter) bool {
	if wafEngine == nil {
		utils.SendErrorResponse(w, "the web application firewall could not start; see the system log")
		return false
	}
	return true
}

// HandleWAFSettings returns (GET) or saves (POST: enabled, defaultMode) the
// global settings.
func HandleWAFSettings(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) {
		return
	}
	s := wafEngine.Settings()
	if r.Method == http.MethodPost {
		enabled, err := utils.PostBool(r, "enabled")
		if err != nil {
			utils.SendErrorResponse(w, "enabled not given")
			return
		}
		mode, _ := utils.PostPara(r, "defaultMode")
		s.Enabled = enabled
		s.DefaultMode = waf.Mode(mode)
		if err := wafEngine.SetSettings(s); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		SystemWideLogger.PrintAndLog("waf", "Web application firewall settings saved (on: "+strconv.FormatBool(s.Enabled)+", new rules: "+modeName(s.DefaultMode)+")", nil)
		utils.SendOK(w)
		return
	}
	sendJSON(w, map[string]any{
		"enabled":     s.Enabled,
		"defaultMode": s.DefaultMode,
		"exclusions":  s.Exclusions,
		"crsVersion":  waf.CRSVersion(),
		"apps":        waf.Apps(),
		"node":        haNodeName(haConfig()),
	})
}

func modeName(m waf.Mode) string {
	if m == waf.ModeOff {
		return "off"
	}
	return string(m)
}

// ruleWAFSettings returns a copy of the rule's settings with defaults.
func ruleWAFSettings(rs *waf.RuleSettings) waf.RuleSettings {
	out := waf.RuleSettings{}
	if rs != nil {
		out = *rs
		out.Apps = append([]string{}, rs.Apps...)
		out.Exclusions = append([]waf.Exclusion{}, rs.Exclusions...)
	}
	if out.Exclusions == nil {
		out.Exclusions = []waf.Exclusion{}
	}
	waf.ValidateRuleSettings(&out)
	return out
}

var wafRuleMu sync.Mutex

// saveRuleWAF stores new WAF settings on a proxy rule and replaces the
// running rule.
func saveRuleWAF(ep string, update func(rs *waf.RuleSettings) error) error {
	wafRuleMu.Lock()
	defer wafRuleMu.Unlock()
	current, err := dynamicProxyRouter.LoadProxy(ep)
	if err != nil {
		return err
	}
	if current.System == adminRuleSystem {
		return wafError("the admin console rule is not inspected by the web application firewall")
	}
	rs := ruleWAFSettings(current.WAF)
	if err := update(&rs); err != nil {
		return err
	}
	if err := waf.ValidateRuleSettings(&rs); err != nil {
		return err
	}
	rule := current.Clone()
	rule.WAF = &rs
	if err := SaveReverseProxyConfig(rule); err != nil {
		return err
	}
	prepared, err := dynamicProxyRouter.PrepareProxyRoute(rule)
	if err != nil {
		return err
	}
	if err := current.Remove(); err != nil {
		return err
	}
	return dynamicProxyRouter.AddProxyRouteToRuntime(prepared)
}

// HandleWAFRule returns (GET ep) or saves (POST ep, mode, paranoia,
// threshold, apps) a proxy rule's WAF settings.
func HandleWAFRule(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) {
		return
	}
	if r.Method != http.MethodPost {
		ep, err := utils.GetPara(r, "ep")
		if err != nil {
			utils.SendErrorResponse(w, "ep not given")
			return
		}
		rule, err := dynamicProxyRouter.LoadProxy(ep)
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		sendJSON(w, ruleWAFSettings(rule.WAF))
		return
	}
	ep, err := utils.PostPara(r, "ep")
	if err != nil {
		utils.SendErrorResponse(w, "ep not given")
		return
	}
	mode, _ := utils.PostPara(r, "mode")
	paranoia, _ := utils.PostInt(r, "paranoia")
	threshold, _ := utils.PostInt(r, "threshold")
	apps := []string{}
	if js, err := utils.PostPara(r, "apps"); err == nil && json.Unmarshal([]byte(js), &apps) != nil {
		utils.SendErrorResponse(w, "invalid apps")
		return
	}
	err = saveRuleWAF(ep, func(rs *waf.RuleSettings) error {
		rs.Mode, rs.Paranoia, rs.Threshold, rs.Apps = waf.Mode(mode), paranoia, threshold, apps
		return nil
	})
	if err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	SystemWideLogger.PrintAndLog("waf", "Web application firewall settings of "+ep+" saved (mode: "+modeName(waf.Mode(mode))+")", nil)
	utils.SendOK(w)
}

// HandleWAFRules lists the proxy rules with their WAF settings.
func HandleWAFRules(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) {
		return
	}
	type ruleWAF struct {
		Rule     string           `json:"rule"`
		Disabled bool             `json:"disabled"`
		Admin    bool             `json:"admin"`
		Settings waf.RuleSettings `json:"settings"`
	}
	out := []ruleWAF{}
	dynamicProxyRouter.ProxyEndpoints.Range(func(_, v any) bool {
		ep := v.(*dynamicproxy.ProxyEndpoint)
		out = append(out, ruleWAF{Rule: ep.RootOrMatchingDomain, Disabled: ep.Disabled, Admin: ep.System == adminRuleSystem, Settings: ruleWAFSettings(ep.WAF)})
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Rule < out[j].Rule })
	sendJSON(w, out)
}

func sameExclusion(a, b waf.Exclusion) bool {
	return a.RuleID == b.RuleID && a.Path == b.Path && strings.EqualFold(a.Target, b.Target)
}

// HandleWAFExclusionAdd adds an exclusion (POST scope=rule with ep, or
// scope=global; ruleId, path, target, note).
func HandleWAFExclusionAdd(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) || r.Method != http.MethodPost {
		return
	}
	ruleID, err := utils.PostInt(r, "ruleId")
	if err != nil {
		utils.SendErrorResponse(w, "ruleId not given")
		return
	}
	path, _ := utils.PostPara(r, "path")
	target, _ := utils.PostPara(r, "target")
	note, _ := utils.PostPara(r, "note")
	x := waf.NewExclusion(waf.Exclusion{RuleID: ruleID, Path: path, Target: target, Note: note})
	if err := waf.ValidateExclusion(x); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	scope, _ := utils.PostPara(r, "scope")
	var where string
	switch scope {
	case "global":
		s := wafEngine.Settings()
		for _, e := range s.Exclusions {
			if sameExclusion(e, x) {
				utils.SendErrorResponse(w, "this exclusion already exists")
				return
			}
		}
		s.Exclusions = append(s.Exclusions, x)
		if err := wafEngine.SetSettings(s); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		where = "all rules"
	case "rule":
		ep, err := utils.PostPara(r, "ep")
		if err != nil {
			utils.SendErrorResponse(w, "ep not given")
			return
		}
		err = saveRuleWAF(ep, func(rs *waf.RuleSettings) error {
			for _, e := range rs.Exclusions {
				if sameExclusion(e, x) {
					return errExclusionExists
				}
			}
			rs.Exclusions = append(rs.Exclusions, x)
			return nil
		})
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
		where = ep
	default:
		utils.SendErrorResponse(w, "scope must be rule or global")
		return
	}
	SystemWideLogger.PrintAndLog("waf", "Exclusion added for "+where+": "+describeExclusion(x), nil)
	sendJSON(w, x)
}

type wafError string

func (e wafError) Error() string { return string(e) }

const errExclusionExists = wafError("this exclusion already exists")

func describeExclusion(x waf.Exclusion) string {
	s := "CRS rule " + strconv.Itoa(x.RuleID)
	if x.Target != "" {
		s += " for " + x.Target
	}
	if x.Path != "" {
		s += " under " + x.Path
	}
	return s
}

// HandleWAFExclusionRemove removes an exclusion (POST scope, ep, id).
func HandleWAFExclusionRemove(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) || r.Method != http.MethodPost {
		return
	}
	id, err := utils.PostPara(r, "id")
	if err != nil {
		utils.SendErrorResponse(w, "id not given")
		return
	}
	remove := func(list []waf.Exclusion) ([]waf.Exclusion, bool) {
		out := []waf.Exclusion{}
		found := false
		for _, x := range list {
			if x.ID == id {
				found = true
				continue
			}
			out = append(out, x)
		}
		return out, found
	}
	scope, _ := utils.PostPara(r, "scope")
	switch scope {
	case "global":
		s := wafEngine.Settings()
		var found bool
		if s.Exclusions, found = remove(s.Exclusions); !found {
			utils.SendErrorResponse(w, "exclusion not found")
			return
		}
		if err := wafEngine.SetSettings(s); err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	case "rule":
		ep, err := utils.PostPara(r, "ep")
		if err != nil {
			utils.SendErrorResponse(w, "ep not given")
			return
		}
		err = saveRuleWAF(ep, func(rs *waf.RuleSettings) error {
			var found bool
			if rs.Exclusions, found = remove(rs.Exclusions); !found {
				return wafError("exclusion not found")
			}
			return nil
		})
		if err != nil {
			utils.SendErrorResponse(w, err.Error())
			return
		}
	default:
		utils.SendErrorResponse(w, "scope must be rule or global")
		return
	}
	SystemWideLogger.PrintAndLog("waf", "Exclusion "+id+" removed", nil)
	utils.SendOK(w)
}

// HandleWAFEvents lists events, newest first. Filters: rule, host, client,
// action, ruleId, text, hours, offset, limit.
func HandleWAFEvents(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) {
		return
	}
	q := r.URL.Query()
	f := waf.Filter{Rule: q.Get("rule"), Host: q.Get("host"), Client: q.Get("client"), Action: q.Get("action"), Text: q.Get("text")}
	f.RuleID, _ = strconv.Atoi(q.Get("ruleId"))
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	if hours, _ := strconv.Atoi(q.Get("hours")); hours > 0 {
		f.Since = time.Now().Add(-time.Duration(hours) * time.Hour).UnixMilli()
	}
	events, total := wafEngine.Events().Query(f)
	sendJSON(w, map[string]any{"events": events, "total": total, "node": haNodeName(haConfig())})
}

// HandleWAFEvent returns one event (id).
func HandleWAFEvent(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) {
		return
	}
	ev := wafEngine.Events().Get(strings.TrimSpace(r.URL.Query().Get("id")))
	if ev == nil {
		utils.SendErrorResponse(w, "event not found on this node")
		return
	}
	sendJSON(w, ev)
}

// HandleWAFEventsClear deletes this node's events.
func HandleWAFEventsClear(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) || r.Method != http.MethodPost {
		return
	}
	if err := wafEngine.Events().Clear(); err != nil {
		utils.SendErrorResponse(w, err.Error())
		return
	}
	SystemWideLogger.PrintAndLog("waf", "Web application firewall events cleared", nil)
	utils.SendOK(w)
}

// HandleWAFSummary returns the counts of the last 24 hours.
func HandleWAFSummary(w http.ResponseWriter, r *http.Request) {
	if !wafAvailable(w) {
		return
	}
	sum := wafEngine.Events().Summary(time.Now())
	sendJSON(w, map[string]any{"enabled": wafEngine.Settings().Enabled, "summary": sum})
}
