package dynamicproxy

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/rtadams89/waymark-proxy/mod/info/logger"
)

// negotiated serves TLS with the router's HTTP/2 settings and returns the
// protocol a client offering h2 gets.
func negotiated(t *testing.T, opt RouterOption) string {
	t.Helper()
	log, _ := logger.NewFmtLogger()
	opt.Logger = log
	router := &Router{Option: &opt}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ts.TLS.Certificates[0]
	ts.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}}
	router.configureHTTP2(srv)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	defer srv.Close()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().NegotiatedProtocol
}

func TestHTTP2Settings(t *testing.T) {
	if p := negotiated(t, RouterOption{}); p != "h2" {
		t.Errorf("default: negotiated %q", p)
	}
	if p := negotiated(t, RouterOption{H2MaxConcurrentStreams: 50, H2MaxUploadBufferPerConnection: 1 << 20, H2MaxUploadBufferPerStream: 1 << 18}); p != "h2" {
		t.Errorf("with limits: negotiated %q", p)
	}
	if p := negotiated(t, RouterOption{DisableHttp2: true}); p == "h2" {
		t.Errorf("HTTP/2 off: negotiated %q", p)
	}
}
