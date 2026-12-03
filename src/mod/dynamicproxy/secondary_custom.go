package dynamicproxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
)

// secondaryListener is a rule's additional listening address
type secondaryListener struct {
	srv  *http.Server
	tls  bool
	done chan struct{} // closed when Serve returns
}

func (l *secondaryListener) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := l.srv.Shutdown(ctx); err != nil {
		l.srv.Close()
	}
	<-l.done
}

// ListensTLS reports whether the rule serves HTTPS on the additional
// listening address addr
func (ep *ProxyEndpoint) ListensTLS(addr string) bool {
	return slices.Contains(ep.ListeningPortsTLS, strings.TrimSpace(addr))
}

func (router *Router) isDomainListeningOnPort(endpoint *ProxyEndpoint, addr string) bool {
	if endpoint == nil {
		return false
	}
	for _, port := range endpoint.ListeningPorts {
		if strings.TrimSpace(port) == addr {
			return true
		}
	}
	return false
}

// SecondaryListenerTLS returns the additional listening addresses of enabled
// rules, true for those serving HTTPS
func (r *Router) SecondaryListenerTLS() map[string]bool {
	out := map[string]bool{}
	r.ProxyEndpoints.Range(func(_, value interface{}) bool {
		ep, ok := value.(*ProxyEndpoint)
		if !ok || ep.Disabled {
			return true
		}
		for _, port := range ep.ListeningPorts {
			port = strings.TrimSpace(port)
			if port != "" {
				out[port] = out[port] || ep.ListensTLS(port)
			}
		}
		return true
	})
	return out
}

// ListenerProtocolConflict returns an error when another rule uses one of the
// addresses with the other protocol
func (r *Router) ListenerProtocolConflict(rootname string, ports []string, tlsPorts []string) error {
	var conflict error
	r.ProxyEndpoints.Range(func(key, value interface{}) bool {
		ep, ok := value.(*ProxyEndpoint)
		if !ok || key == rootname || ep.RootOrMatchingDomain == rootname {
			return true
		}
		for _, port := range ports {
			port = strings.TrimSpace(port)
			if !r.isDomainListeningOnPort(ep, port) {
				continue
			}
			if want := slices.Contains(tlsPorts, port); want != ep.ListensTLS(port) {
				proto := "HTTP"
				if ep.ListensTLS(port) {
					proto = "HTTPS"
				}
				conflict = fmt.Errorf("%s is used by the rule %s with %s; rules sharing an address use the same protocol", port, ep.RootOrMatchingDomain, proto)
				return false
			}
		}
		return true
	})
	return conflict
}

// secondaryHandler serves the rules listening on addr
func (router *Router) secondaryHandler(addr string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sep := router.GetProxyEndpointFromHostname(requestHostname(r.Host))
		if sep != nil && !sep.Disabled && router.isDomainListeningOnPort(sep, addr) {
			router.handleNonTLSRequest(w, r, sep)
			return
		}

		// No rule for this host and address: no response or 404
		if router.Root.DefaultSiteOption == DefaultSite_NoResponse {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				w.Header().Set("Connection", "close")
				return
			}
			conn, _, err := hijacker.Hijack()
			if err != nil {
				w.Header().Set("Connection", "close")
				return
			}
			conn.Close()
			return
		}
		http.NotFound(w, r)
	})
}

func (router *Router) newSecondaryListener(addr string, useTLS bool) (*secondaryListener, error) {
	srv := &http.Server{
		Addr:              addr,
		Handler:           router.secondaryHandler(addr),
		ReadHeaderTimeout: time.Duration(router.Option.ReadHeaderTimeout) * time.Second,
		WriteTimeout:      time.Duration(router.Option.WriteTimeout) * time.Second,
		IdleTimeout:       time.Duration(router.Option.IdleTimeout) * time.Second,
	}
	if useTLS {
		config := &tls.Config{GetCertificate: router.Option.TlsManager.GetCert}
		router.Option.TLSProfile.Apply(config)
		srv.TLSConfig = config
		if err := router.configureHTTP2(srv); err != nil {
			return nil, err
		}
		router.installTLSHooks(srv, config)
	}
	return &secondaryListener{srv: srv, tls: useTLS, done: make(chan struct{})}, nil
}

func (router *Router) startSecondaryListeners() {
	commonPorts := router.GetCommonListeningPorts()
	useTLS := router.SecondaryListenerTLS()

	for addr, domains := range commonPorts {
		router.secondaryServerMutex.RLock()
		_, exists := router.secondaryListeners[addr]
		router.secondaryServerMutex.RUnlock()
		if exists {
			continue
		}

		proto := "HTTP"
		if useTLS[addr] {
			proto = "HTTPS"
		}
		l, err := router.newSecondaryListener(addr, useTLS[addr])
		if err != nil {
			router.Option.Logger.PrintAndLog("http-proxy", "Could not start secondary listener on "+addr, err)
			continue
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			router.Option.Logger.PrintAndLog("http-proxy", "Secondary listener on "+addr+" failed", err)
			continue
		}
		router.Option.Logger.PrintAndLog("http-proxy", "Starting secondary "+proto+" listener on "+addr+" for domains: "+strings.Join(domains, ", "), nil)

		router.secondaryServerMutex.Lock()
		router.secondaryListeners[addr] = l
		router.secondaryServerMutex.Unlock()

		go func(addr string) {
			defer close(l.done)
			var err error
			if l.tls {
				err = l.srv.ServeTLS(ln, "", "")
			} else {
				err = l.srv.Serve(ln)
			}
			if err != nil && err != http.ErrServerClosed {
				router.Option.Logger.PrintAndLog("http-proxy", "Secondary listener on "+addr+" failed", err)
			}
		}(addr)
	}
}

// UpdateSecondaryListeners starts and stops secondary listeners to match
// the rules' listening addresses and protocols.
func (router *Router) UpdateSecondaryListeners() {
	if !router.Running {
		return
	}

	commonPorts := router.GetCommonListeningPorts()
	useTLS := router.SecondaryListenerTLS()

	stopped := map[string]*secondaryListener{}
	router.secondaryServerMutex.Lock()
	for addr, l := range router.secondaryListeners {
		if _, exists := commonPorts[addr]; !exists || l.tls != useTLS[addr] {
			stopped[addr] = l
			delete(router.secondaryListeners, addr)
		}
	}
	router.secondaryServerMutex.Unlock()

	for addr, l := range stopped {
		l.shutdown()
		router.Option.Logger.PrintAndLog("http-proxy", "Stopped secondary listener on "+addr, nil)
	}

	router.startSecondaryListeners()
}
