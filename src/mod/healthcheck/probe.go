package healthcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/rtadams89/waymark-proxy/mod/upstreamtls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const userAgent = "waymark-healthcheck/1"

// ProbeResult is the outcome of one active check.
type ProbeResult struct {
	OK         bool
	Detail     string // e.g. "status 200", "timed out after 3s waiting for the response (DNS 2ms, connect 1ms)"
	Latency    time.Duration
	StatusCode int // HTTP checks only; 0 if there was no HTTP response
}

// Upstream identifies what to probe.
type Upstream struct {
	Addr          string // OriginIpOrDomain, e.g. "10.0.0.5:8080"
	RequireTLS    bool
	SkipTLSVerify bool
	Trust         upstreamtls.Trust // a CA or pinned certificate to check with instead
	TLSServerName string            // name the certificate is checked against (and SNI); empty = from the address or HostHeader
}

// Prober runs one active check. Replaceable in tests.
type Prober func(ctx context.Context, up Upstream, cfg *Config) ProbeResult

// DefaultProber dispatches on the configured check type.
func DefaultProber(ctx context.Context, up Upstream, cfg *Config) ProbeResult {
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	var res ProbeResult
	switch cfg.Type {
	case CheckHTTPGet, CheckHTTPHead:
		res = probeHTTP(ctx, up, cfg, timeout)
	case CheckTCP:
		if cfg.Send != "" || cfg.Expect != "" {
			res = probeTCPExchange(ctx, up, cfg, timeout)
		} else {
			res = probeTCP(ctx, up, timeout)
		}
	case CheckUDP:
		res = probeUDP(ctx, up, cfg, timeout)
	case CheckICMP:
		res = probeICMP(ctx, up, timeout)
	default:
		res = ProbeResult{Detail: "unknown check type " + string(cfg.Type)}
	}
	if res.Latency == 0 {
		res.Latency = time.Since(start)
	}
	return res
}

func probeHTTP(ctx context.Context, up Upstream, cfg *Config, timeout time.Duration) ProbeResult {
	scheme := "http"
	if up.RequireTLS {
		scheme = "https"
	}
	target, err := url.Parse(scheme + "://" + up.Addr + cfg.Path)
	if err != nil || target.Host == "" {
		return ProbeResult{Detail: "invalid destination address or path"}
	}
	method := http.MethodGet
	if cfg.Type == CheckHTTPHead {
		method = http.MethodHead
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), nil)
	if err != nil {
		return ProbeResult{Detail: "could not build request: " + err.Error()}
	}
	req.Header.Set("User-Agent", userAgent)
	tlsConfig := &tls.Config{InsecureSkipVerify: up.SkipTLSVerify}
	up.Trust.Apply(tlsConfig)
	if cfg.HostHeader != "" {
		req.Host = cfg.HostHeader
		if h, _, err := net.SplitHostPort(cfg.HostHeader); err == nil {
			tlsConfig.ServerName = h
		} else {
			tlsConfig.ServerName = cfg.HostHeader
		}
	}
	if up.TLSServerName != "" {
		tlsConfig.ServerName = up.TLSServerName
	}

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			// One-shot connections
			DisableKeepAlives:     true,
			TLSClientConfig:       tlsConfig,
			ResponseHeaderTimeout: timeout,
			Proxy:                 nil,
		},
		// Redirects are judged against ExpectedStatus, not followed
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	st := &stages{}
	req = req.WithContext(st.trace(req.Context()))
	start := time.Now()
	resp, err := client.Do(req)
	latency := time.Since(start)
	if err != nil {
		return ProbeResult{Detail: st.describe(err, timeout), Latency: latency}
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, bodyReadLimit))
	resp.Body.Close()

	ranges, _ := ParseStatusRanges(cfg.ExpectedStatus) // validated on save
	ok := statusMatches(resp.StatusCode, ranges)
	detail := fmt.Sprintf("status %d", resp.StatusCode)
	if !ok {
		detail += " (expected " + cfg.ExpectedStatus + ")"
	} else if cfg.BodyContains != "" && cfg.Type == CheckHTTPGet {
		switch {
		case readErr != nil:
			ok = false
			detail += ", but the response body could not be read: " + describeError(readErr, timeout)
		case !strings.Contains(string(body), cfg.BodyContains):
			ok = false
			detail += fmt.Sprintf(", but the response does not contain %q", cfg.BodyContains)
		default:
			detail += fmt.Sprintf(", contains %q", cfg.BodyContains)
		}
	}
	return ProbeResult{OK: ok, Detail: detail, Latency: latency, StatusCode: resp.StatusCode}
}

func probeTCP(ctx context.Context, up Upstream, timeout time.Duration) ProbeResult {
	addr := withDefaultPort(up.Addr, up.RequireTLS)
	st := &stages{}
	start := time.Now()
	conn, err := st.dial(ctx, "tcp", addr, timeout)
	latency := time.Since(start)
	if err != nil {
		return ProbeResult{Detail: st.describe(err, timeout), Latency: latency}
	}
	conn.Close()
	return ProbeResult{OK: true, Detail: "connected", Latency: latency}
}

// probeTCPExchange connects, sends cfg.Send (if any) and waits until the
// reply contains cfg.Expect (if any).
func probeTCPExchange(ctx context.Context, up Upstream, cfg *Config, timeout time.Duration) ProbeResult {
	send, _ := DecodePayload(cfg.Send, cfg.PayloadFormat) // validated on save
	expect, _ := DecodePayload(cfg.Expect, cfg.PayloadFormat)
	st := &stages{}
	start := time.Now()
	conn, err := st.dial(ctx, "tcp", up.Addr, timeout)
	if err != nil {
		return ProbeResult{Detail: st.describe(err, timeout), Latency: time.Since(start)}
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if len(send) > 0 {
		if _, err := conn.Write(send); err != nil {
			return ProbeResult{Detail: "sending failed: " + describeError(err, timeout), Latency: time.Since(start)}
		}
	}
	if len(expect) == 0 {
		return ProbeResult{OK: true, Detail: "connected, data sent", Latency: time.Since(start)}
	}
	return readUntil(conn, expect, timeout, start)
}

// probeUDP sends cfg.Send and waits for a reply containing cfg.Expect (any
// reply when Expect is empty).
func probeUDP(ctx context.Context, up Upstream, cfg *Config, timeout time.Duration) ProbeResult {
	send, _ := DecodePayload(cfg.Send, cfg.PayloadFormat)
	expect, _ := DecodePayload(cfg.Expect, cfg.PayloadFormat)
	st := &stages{}
	start := time.Now()
	conn, err := st.dial(ctx, "udp", up.Addr, timeout)
	if err != nil {
		return ProbeResult{Detail: st.describe(err, timeout), Latency: time.Since(start)}
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(send); err != nil {
		return ProbeResult{Detail: "sending failed: " + describeError(err, timeout), Latency: time.Since(start)}
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				return ProbeResult{Detail: "port unreachable (nothing listening)", Latency: time.Since(start)}
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				return ProbeResult{Detail: fmt.Sprintf("no reply within %s", timeout), Latency: time.Since(start)}
			}
			return ProbeResult{Detail: describeError(err, timeout), Latency: time.Since(start)}
		}
		if len(expect) == 0 {
			return ProbeResult{OK: true, Detail: fmt.Sprintf("reply of %d bytes", n), Latency: time.Since(start)}
		}
		if bytes.Contains(buf[:n], expect) {
			return ProbeResult{OK: true, Detail: "reply contains the expected data", Latency: time.Since(start)}
		}
		// Another datagram may still bring the expected reply
	}
}

// readUntil reads from conn until the data read contains expect, the
// deadline passes, the peer closes, or replyReadLimit bytes arrive.
func readUntil(conn net.Conn, expect []byte, timeout time.Duration, start time.Time) ProbeResult {
	got := make([]byte, 0, 512)
	buf := make([]byte, 1024)
	for len(got) < replyReadLimit {
		n, err := conn.Read(buf)
		got = append(got, buf[:n]...)
		if bytes.Contains(got, expect) {
			return ProbeResult{OK: true, Detail: "reply contains the expected data", Latency: time.Since(start)}
		}
		if err != nil {
			var netErr net.Error
			switch {
			case errors.As(err, &netErr) && netErr.Timeout():
				return ProbeResult{Detail: fmt.Sprintf("expected reply not received within %s (got %d bytes)", timeout, len(got)), Latency: time.Since(start)}
			case errors.Is(err, io.EOF):
				return ProbeResult{Detail: fmt.Sprintf("connection closed before the expected reply (got %d bytes)", len(got)), Latency: time.Since(start)}
			}
			return ProbeResult{Detail: describeError(err, timeout), Latency: time.Since(start)}
		}
	}
	return ProbeResult{Detail: fmt.Sprintf("expected reply not found in the first %d bytes", replyReadLimit), Latency: time.Since(start)}
}

// withDefaultPort adds :80 or :443 when the upstream address has no port.
func withDefaultPort(addr string, tlsOn bool) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	port := "80"
	if tlsOn {
		port = "443"
	}
	return net.JoinHostPort(strings.Trim(addr, "[]"), port)
}

func hostOnly(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return strings.Trim(addr, "[]")
}

func probeICMP(ctx context.Context, up Upstream, timeout time.Duration) ProbeResult {
	host := hostOnly(up.Addr)
	st := &stages{}
	st.begin("looking up " + host + " in DNS")
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return ProbeResult{Detail: st.describe(err, timeout)}
	}
	if len(ips) == 0 {
		return ProbeResult{Detail: "could not resolve " + host}
	}
	st.done("DNS")
	ip := ips[0].IP
	for _, a := range ips {
		if a.IP.To4() != nil { // prefer IPv4
			ip = a.IP
			break
		}
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(timeout)
	}
	st.begin("waiting for an echo reply from " + ip.String())
	rtt, err := pingOnce(ip, deadline)
	if err != nil {
		return ProbeResult{Detail: st.describe(err, timeout)}
	}
	return ProbeResult{OK: true, Detail: "reply from " + ip.String(), Latency: rtt}
}

// pingOnce sends one ICMP echo request and waits for the matching reply,
// using an unprivileged ICMP socket, then a raw socket.
func pingOnce(ip net.IP, deadline time.Time) (time.Duration, error) {
	v4 := ip.To4() != nil
	type mode struct {
		network, laddr string
		udp            bool
	}
	var modes []mode
	if v4 {
		modes = []mode{{"udp4", "0.0.0.0", true}, {"ip4:icmp", "0.0.0.0", false}}
	} else {
		modes = []mode{{"udp6", "::", true}, {"ip6:ipv6-icmp", "::", false}}
	}

	var conn *icmp.PacketConn
	var udp bool
	var lastErr error
	for _, m := range modes {
		c, err := icmp.ListenPacket(m.network, m.laddr)
		if err == nil {
			conn, udp = c, m.udp
			break
		}
		lastErr = err
	}
	if conn == nil {
		return 0, fmt.Errorf("ICMP not permitted (allow it with sysctl net.ipv4.ping_group_range, or grant CAP_NET_RAW): %w", lastErr)
	}
	defer conn.Close()

	var idb [4]byte
	rand.Read(idb[:])
	id := int(binary.BigEndian.Uint16(idb[:2]))
	seq := int(binary.BigEndian.Uint16(idb[2:]))
	payload := []byte("waymark-healthcheck")

	var echoType, replyType icmp.Type
	proto := 1
	if v4 {
		echoType, replyType = ipv4.ICMPTypeEcho, ipv4.ICMPTypeEchoReply
	} else {
		echoType, replyType = ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
		proto = 58
	}
	msg := icmp.Message{Type: echoType, Body: &icmp.Echo{ID: id, Seq: seq, Data: payload}}
	wb, err := msg.Marshal(nil)
	if err != nil {
		return 0, err
	}
	var dst net.Addr = &net.IPAddr{IP: ip}
	if udp {
		dst = &net.UDPAddr{IP: ip}
	}

	if err := conn.SetDeadline(deadline); err != nil {
		return 0, err
	}
	start := time.Now()
	if _, err := conn.WriteTo(wb, dst); err != nil {
		return 0, err
	}
	rb := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(rb)
		if err != nil {
			return 0, err
		}
		if !sameIP(peer, ip) {
			continue
		}
		reply, err := icmp.ParseMessage(proto, rb[:n])
		if err != nil || reply.Type != replyType {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || echo.Seq != seq {
			continue
		}
		// Raw sockets: match our own ID
		if !udp && echo.ID != id {
			continue
		}
		return time.Since(start), nil
	}
}

func sameIP(a net.Addr, ip net.IP) bool {
	switch v := a.(type) {
	case *net.IPAddr:
		return v.IP.Equal(ip)
	case *net.UDPAddr:
		return v.IP.Equal(ip)
	}
	return false
}

// describeError turns network errors into short, log-friendly reasons.
func describeError(err error, timeout time.Duration) string {
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("timed out after %s", timeout)
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, syscall.EHOSTUNREACH):
		return "host unreachable"
	case errors.Is(err, syscall.ENETUNREACH):
		return "network unreachable"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "DNS lookup failed for " + dnsErr.Name
	}
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) {
		return "TLS certificate not trusted (enable Skip TLS Validation on the destination if it is self-signed)"
	}
	msg := err.Error()
	if len(msg) > 160 {
		msg = msg[:160] + "…"
	}
	return msg
}
