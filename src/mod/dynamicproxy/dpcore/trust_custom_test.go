package dpcore_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy/dpcore"
	"github.com/rtadams89/waymark-proxy/mod/upstreamtls"
)

func TestUpstreamPinnedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	pin := upstreamtls.Fingerprint(srv.Certificate())

	for name, c := range map[string]struct {
		trust upstreamtls.Trust
		ok    bool
	}{
		"system CAs":   {upstreamtls.Trust{}, false},
		"pinned":       {upstreamtls.Trust{Pin: pin}, true},
		"other pin":    {upstreamtls.Trust{Pin: strings.Repeat("0", 64)}, false},
		"wrong CA pem": {upstreamtls.Trust{CA: "x"}, false},
	} {
		p := dpcore.NewDynamicProxyCore(u, "", &dpcore.DpcoreOptions{Trust: c.trust, TLSNameMode: dpcore.TLSNameUpstream})
		req := httptest.NewRequest(http.MethodGet, "http://front.example.com/", nil)
		status, _ := p.ProxyHTTP(httptest.NewRecorder(), req, &dpcore.ResponseRewriteRuleSet{UseTLS: true, ProxyDomain: u.Host, OriginalHost: "front.example.com"})
		if (status == http.StatusOK) != c.ok {
			t.Errorf("%s: status %d", name, status)
		}
	}
}
