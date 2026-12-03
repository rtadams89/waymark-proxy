package dynamicproxy

// Web application firewall: requests are inspected after the ACL. Blocked
// requests get a 403 page with the event ID; <webroot>/templates/blocked.html
// replaces the page.

import (
	_ "embed"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/waf"
)

//go:embed templates/blocked.html
var page_blocked []byte

// wafBlocked inspects the request with the rule's WAF settings (sep is nil
// for the default site); true when it was blocked and answered. The admin
// console rule is not inspected.
func (router *Router) wafBlocked(w http.ResponseWriter, r *http.Request, sep *ProxyEndpoint) bool {
	if router.Option == nil || router.Option.WAF == nil || (sep != nil && sep.System == "admin-console") {
		return false
	}
	req := waf.Request{ClientIP: router.GetClientIPForEndpoint(r, sep)}
	if sep != nil {
		req.Rule = sep.RootOrMatchingDomain
		req.Settings = sep.WAF
	} else {
		req.Settings = router.Option.WAF.DefaultSiteSettings()
	}
	res := router.Option.WAF.Inspect(r, req)
	if res == nil || !res.Blocked {
		return false
	}
	router.logRequest(r, false, http.StatusForbidden, "waf-block", r.Host, "", sep)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Waymark-Event", res.Event.ID)
	w.WriteHeader(http.StatusForbidden)
	w.Write(router.renderBlockedPage(r.Host, res.Event))
	return true
}

func (router *Router) renderBlockedPage(host string, ev *waf.Event) []byte {
	tpl := page_blocked
	if router.Option.WebDirectory != "" {
		if custom, err := os.ReadFile(filepath.Join(router.Option.WebDirectory, "templates", "blocked.html")); err == nil {
			tpl = custom
		}
	}
	return []byte(strings.NewReplacer(
		"{{host}}", html.EscapeString(host),
		"{{event}}", html.EscapeString(ev.ID),
		"{{time}}", html.EscapeString(time.UnixMilli(ev.Time).UTC().Format("2006-01-02 15:04:05 UTC")),
	).Replace(string(tpl)))
}
