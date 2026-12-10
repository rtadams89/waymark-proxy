package loadbalance

import (
	"encoding/json"
	"errors"
	"github.com/rtadams89/waymark-proxy/mod/upstreamtls"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy/dpcore"
)

// StartProxy creates the proxy for this upstream (e.g. https://example.com:443
// or http://192.168.1.100:8080). A non-empty tlsServerName sets the TLS SNI and
// certificate verification name.
func (u *Upstream) StartProxy(tlsServerName string) error {
	//Filter the tailing slash if any
	domain := u.OriginIpOrDomain
	if len(domain) == 0 {
		return errors.New("invalid endpoint config")
	}
	if domain[len(domain)-1:] == "/" {
		domain = domain[:len(domain)-1]
	}

	if !strings.HasPrefix(domain, "http://") && !strings.HasPrefix(domain, "https://") {
		if u.RequireTLS {
			domain = "https://" + domain
		} else {
			domain = "http://" + domain
		}
	}

	path, err := url.Parse(domain)
	if err != nil {
		return err
	}

	proxy := dpcore.NewDynamicProxyCore(path, "", &dpcore.DpcoreOptions{
		IgnoreTLSVerification:   u.SkipCertValidations,
		Trust:                   u.Trust(),
		FlushInterval:           100 * time.Millisecond,
		ResponseHeaderTimeout:   u.RespTimeout,
		MaxConcurrentConnection: u.MaxConn,
		UpstreamTLSServerName:   tlsServerName,
		TLSNameMode:             u.TLSVerifyName,
	})

	u.proxy = proxy
	return nil
}

// IsReady return the proxy ready state of the upstream server
// Return false if StartProxy() is not called on this upstream before
func (u *Upstream) IsReady() bool {
	return u.proxy != nil
}

// Clone return a new deep copy object of the identical upstream
func (u *Upstream) Clone() *Upstream {
	newUpstream := Upstream{}
	js, _ := json.Marshal(u)
	json.Unmarshal(js, &newUpstream)
	return &newUpstream
}

// ServeHTTP uses this upstream proxy router to route the current request, return the status code and error if any
func (u *Upstream) ServeHTTP(w http.ResponseWriter, r *http.Request, rrr *dpcore.ResponseRewriteRuleSet) (int, error) {
	//Auto rewrite to upstream origin if not set
	if rrr.ProxyDomain == "" {
		rrr.ProxyDomain = u.OriginIpOrDomain
	}

	return u.proxy.ServeHTTP(w, r, rrr)
}

// String return the string representations of endpoints in this upstream
func (u *Upstream) String() string {
	return u.OriginIpOrDomain
}

// ValidTLSVerifyName reports whether v is a known TLS certificate name mode.
func ValidTLSVerifyName(v string) bool {
	switch v {
	case dpcore.TLSNameAuto, dpcore.TLSNameUpstream, dpcore.TLSNameProxyHost:
		return true
	}
	return false
}

// Trust is the upstream's CA or pinned certificate.
func (u *Upstream) Trust() upstreamtls.Trust {
	return upstreamtls.Trust{CA: u.TLSTrustedCA, Pin: u.TLSPinnedSHA256}
}
