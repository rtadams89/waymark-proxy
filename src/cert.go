package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/rtadams89/waymark-proxy/mod/dynamicproxy"
	"github.com/rtadams89/waymark-proxy/mod/utils"
)

// Gets (GET) or sets (POST set) whether the proxy uses TLS.
func handleToggleTLSProxy(w http.ResponseWriter, r *http.Request) {
	currentTlsSetting := true
	if dynamicProxyRouter.Option != nil {
		currentTlsSetting = dynamicProxyRouter.Option.UseTls
	}
	if sysdb.KeyExists("settings", "usetls") {
		sysdb.Read("settings", "usetls", &currentTlsSetting)
	}

	switch r.Method {
	case http.MethodGet:
		js, _ := json.Marshal(currentTlsSetting)
		utils.SendJSONResponse(w, string(js))
	case http.MethodPost:
		newState, err := utils.PostBool(r, "set")
		if err != nil {
			utils.SendErrorResponse(w, "new state not set or invalid")
			return
		}
		if newState {
			sysdb.Write("settings", "usetls", true)
			SystemWideLogger.Println("Enabling TLS mode on reverse proxy")
			dynamicProxyRouter.UpdateTLSSetting(true)
		} else {
			sysdb.Write("settings", "usetls", false)
			SystemWideLogger.Println("Disabling TLS mode on reverse proxy")
			dynamicProxyRouter.UpdateTLSSetting(false)
		}
		utils.SendOK(w)
	default:
		http.Error(w, "405 - Method not allowed", http.StatusMethodNotAllowed)
	}
}

func handleCertTryResolve(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.GetPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "invalid domain given")
		return
	}

	proxyRule, err := dynamicProxyRouter.GetProxyEndpointById(domain, false)
	if err != nil {
		proxyRule, err = dynamicProxyRouter.GetProxyEndpointByAlias(domain)
		if err != nil {
			utils.SendErrorResponse(w, "proxy rule not found for domain: "+domain)
			return
		}
	}

	allDomains := []string{proxyRule.RootOrMatchingDomain}
	aliasDomains := []string{}
	for _, alias := range proxyRule.MatchingDomainAlias {
		if alias != "" {
			aliasDomains = append(aliasDomains, alias)
			allDomains = append(allDomains, alias)
		}
	}

	domainKeyPairs := map[string]string{}
	domainInfo := map[string]certForHost{}
	for _, thisDomain := range allDomains {
		domainInfo[thisDomain] = describeCertForHost(thisDomain)
		domainKeyPairs[thisDomain] = domainInfo[thisDomain].Cert
	}

	// Wildcard root or alias requires DNS validation
	useDNSValidation := strings.HasPrefix(proxyRule.RootOrMatchingDomain, "*")
	for _, alias := range aliasDomains {
		if strings.HasPrefix(alias, "*") || strings.HasPrefix(domain, "*") {
			useDNSValidation = true
		}
	}

	type CertInfo struct {
		Domain           string                 `json:"domain"`
		AliasDomains     []string               `json:"alias_domains"`
		DomainKeyPair    map[string]string      `json:"domain_key_pair"`
		DomainInfo       map[string]certForHost `json:"domain_info"`
		UseDNSValidation bool                   `json:"use_dns_validation"`
	}

	result := &CertInfo{
		Domain:           proxyRule.RootOrMatchingDomain,
		AliasDomains:     aliasDomains,
		DomainKeyPair:    domainKeyPairs,
		DomainInfo:       domainInfo,
		UseDNSValidation: useDNSValidation,
	}

	js, _ := json.Marshal(result)
	utils.SendJSONResponse(w, string(js))
}

func handleSetDomainPreferredCertificate(w http.ResponseWriter, r *http.Request) {
	domain, err := utils.PostPara(r, "domain")
	if err != nil {
		utils.SendErrorResponse(w, "invalid domain given")
		return
	}

	certName, err := utils.PostPara(r, "certname")
	if err != nil {
		utils.SendErrorResponse(w, "invalid certificate name given")
		return
	}

	ept, err := dynamicProxyRouter.GetProxyEndpointById(domain, true)
	if err != nil {
		utils.SendErrorResponse(w, "proxy rule not found for domain: "+domain)
		return
	}

	err = dynamicProxyRouter.SetPreferredCertificateForDomain(ept, domain, certName)
	if err != nil {
		utils.SendErrorResponse(w, "failed to set preferred certificate: "+err.Error())
		return
	}

	err = SaveReverseProxyConfig(ept)
	if err != nil {
		utils.SendErrorResponse(w, "failed to save reverse proxy config: "+err.Error())
		return
	}

	utils.SendOK(w)
}

// certForHost is the certificate served for a host name.
type certForHost struct {
	Cert          string `json:"cert"`      // certificate name; "" for Waymark's generated certificate
	Covers        bool   `json:"covers"`    // the certificate is valid for the host name
	Generated     bool   `json:"generated"` // Waymark's generated localhost certificate
	NotAfter      int64  `json:"notAfter"`
	RemainingDays int    `json:"remainingDays"`
	Error         string `json:"error,omitempty"`
}

func describeCertForHost(host string) certForHost {
	out := certForHost{}
	pub, key, err := tlsCertManager.GetCertificateByHostname(host)
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.Cert = tlsCertManager.CertFileFor(host)
	out.Generated = out.Cert == ""
	pair, err := tlsCertManager.Pair(pub, key)
	if err != nil {
		out.Error = "the certificate cannot be loaded: " + err.Error()
		return out
	}
	leaf := pair.Leaf
	out.NotAfter = leaf.NotAfter.Unix()
	out.RemainingDays = int(time.Until(leaf.NotAfter).Hours() / 24)
	name := strings.TrimPrefix(host, "*.")
	if strings.HasPrefix(host, "*.") {
		name = "waymark-wildcard-check." + name
	}
	out.Covers = leaf.VerifyHostname(name) == nil
	return out
}

// certUsage maps certificate names to the host names of proxy rules served
// with them; "" is Waymark's generated certificate.
func certUsage() map[string][]string {
	out := map[string][]string{}
	if dynamicProxyRouter == nil || tlsCertManager == nil {
		return out
	}
	seen := map[string]bool{}
	dynamicProxyRouter.ProxyEndpoints.Range(func(_, v any) bool {
		ep, ok := v.(*dynamicproxy.ProxyEndpoint)
		if !ok {
			return true
		}
		for _, h := range append([]string{ep.RootOrMatchingDomain}, ep.MatchingDomainAlias...) {
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			name := tlsCertManager.CertFileFor(h)
			out[name] = append(out[name], h)
		}
		return true
	})
	for k := range out {
		sort.Strings(out[k])
	}
	return out
}
