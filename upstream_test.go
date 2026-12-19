package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/elazarl/goproxy"
)

// testProxy is the real proxy (newProxy) on a random loopback port, with a CA in
// a temp folder.
type testProxy struct {
	up     *upstream
	proxy  *goproxy.ProxyHttpServer
	store  *trafficStore
	client *http.Client // goes through the proxy and trusts its CA
}

func newTestProxy(t *testing.T) *testProxy {
	t.Helper()
	appData := t.TempDir()
	t.Setenv("APPDATA", appData)
	t.Setenv("XDG_CONFIG_HOME", appData)
	ca, _, err := loadOrCreateCA()
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join(appData, "ProxyForge", "ca-cert.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)

	store := testStore(t)
	up := newUpstream(goproxyTransport())
	proxy := newProxy(ca, store, up, func(*exchange) {}, nil)
	srv := httptest.NewServer(proxy)
	t.Cleanup(srv.Close)
	proxyURL, _ := url.Parse(srv.URL)
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: pool}}
	t.Cleanup(tr.CloseIdleConnections)
	return &testProxy{up: up, proxy: proxy, store: store, client: &http.Client{Timeout: 10 * time.Second, Transport: tr}}
}

// get sends a GET through the proxy and returns the response with its body read.
func (p *testProxy) get(t *testing.T, target string, header http.Header) (*http.Response, string, error) {
	t.Helper()
	req, _ := http.NewRequest("GET", target, nil)
	for k, v := range header {
		req.Header[k] = v
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body), nil
}

// row waits for the history row whose URL ends with suffix.
func (p *testProxy) row(t *testing.T, suffix string) *exchange {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		rows, err := p.store.list(100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range rows {
			if strings.HasSuffix(e.url, suffix) {
				full, err := p.store.get(e.id)
				if err != nil {
					t.Fatal(err)
				}
				return full
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no history row for %s", suffix)
	return nil
}

// connLog records a test server's connection states.
type connLog struct {
	mu     sync.Mutex
	states []http.ConnState
	served int
}

func (l *connLog) track(_ net.Conn, s http.ConnState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.states = append(l.states, s)
}

func (l *connLog) count(s http.ConnState) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, x := range l.states {
		if x == s {
			n++
		}
	}
	return n
}

func (l *connLog) waitFor(t *testing.T, s http.ConnState, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for l.count(s) < n {
		if time.Now().After(deadline) {
			t.Fatalf("server saw %d %v connections, want %d", l.count(s), s, n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// newSelfSigned starts an HTTPS server whose certificate is untrusted (httptest's
// own self-signed certificate, valid for 127.0.0.1).
func newSelfSigned(t *testing.T, log *connLog) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if log != nil {
			log.mu.Lock()
			log.served++
			log.mu.Unlock()
		}
		io.WriteString(w, "upstream ok")
	}))
	if log != nil {
		srv.Config.ConnState = log.track
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func checkCertificateFailure(t *testing.T, resp *http.Response, body, host string) {
	t.Helper()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502; body %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get(generatedHeader); got != "upstream-certificate-failed" {
		t.Errorf("%s = %q", generatedHeader, got)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	for _, want := range []string{host, "the website's certificate failed verification", "doesn't trust", `"Ignore upstream certificate errors"`} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
}

func TestUpstreamCertChecksOnByDefault(t *testing.T) {
	up := newUpstream(goproxyTransport())
	svc := &ProxyService{upstream: up}
	if svc.IgnoringUpstreamCertErrors() {
		t.Fatal("certificate checks are off at start")
	}
	if up.transport() != up.verifying {
		t.Fatal("not using the verifying transport")
	}
	if up.verifying.TLSClientConfig.InsecureSkipVerify || !up.insecure.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("transports have the wrong TLS settings")
	}
}

func TestSelfSignedUpstreamGetsClear502(t *testing.T) {
	p := newTestProxy(t)
	upstream := newSelfSigned(t, nil)
	host := strings.TrimPrefix(upstream.URL, "https://")

	resp, body, err := p.get(t, upstream.URL+"/checked", nil)
	if err != nil {
		t.Fatalf("client got no response: %v", err)
	}
	checkCertificateFailure(t, resp, body, host)
	t.Logf("client got %s with %s: %s\n%s", resp.Status, generatedHeader, resp.Header.Get(generatedHeader), body)

	e := p.row(t, "/checked")
	if e.status == nil || *e.status != http.StatusBadGateway || e.aborted {
		t.Errorf("history: status %v aborted %v, want 502 and not aborted", e.status, e.aborted)
	}
	if got := e.respHeader[generatedHeader]; len(got) != 1 || got[0] != "upstream-certificate-failed" {
		t.Errorf("history response headers lack %s: %v", generatedHeader, e.respHeader)
	}
	if !strings.Contains(string(e.respBody), "failed verification") {
		t.Errorf("history body %q", e.respBody)
	}
}

func TestCertSwitchDoesNotReuseConnections(t *testing.T) {
	p := newTestProxy(t)
	log := &connLog{}
	upstream := newSelfSigned(t, log)

	// On: fails.
	if resp, body, err := p.get(t, upstream.URL+"/a", nil); err != nil || resp.StatusCode != 502 {
		t.Fatalf("checks on: %v %v %q", resp, err, body)
	}
	// Off: succeeds, and the insecure transport keeps the connection for reuse.
	p.up.setIgnoreCertErrors(true)
	resp, body, err := p.get(t, upstream.URL+"/b", nil)
	if err != nil || resp.StatusCode != 200 || body != "upstream ok" {
		t.Fatalf("checks off: %v %v %q", resp, err, body)
	}
	log.waitFor(t, http.StateIdle, 1)
	closedBefore := log.count(http.StateClosed)

	// Back on: the pooled connection is closed, and the request fails again.
	p.up.setIgnoreCertErrors(false)
	log.waitFor(t, http.StateClosed, closedBefore+1)
	resp, body, err = p.get(t, upstream.URL+"/c", nil)
	if err != nil {
		t.Fatal(err)
	}
	checkCertificateFailure(t, resp, body, strings.TrimPrefix(upstream.URL, "https://"))
	log.mu.Lock()
	served := log.served
	log.mu.Unlock()
	if served != 1 {
		t.Errorf("upstream served %d requests, want only the one sent while checks were off", served)
	}
}

// The reverse direction: a connection opened while checks were on is closed when
// they are turned off. A plain HTTP upstream lets both transports connect.
func TestCertSwitchClosesVerifyingConnections(t *testing.T) {
	p := newTestProxy(t)
	log := &connLog{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }))
	srv.Config.ConnState = log.track
	srv.Start()
	defer srv.Close()

	if resp, _, err := p.get(t, srv.URL+"/x", nil); err != nil || resp.StatusCode != 200 {
		t.Fatal(resp, err)
	}
	log.waitFor(t, http.StateIdle, 1)
	p.up.setIgnoreCertErrors(true)
	log.waitFor(t, http.StateClosed, 1)
	p.up.setIgnoreCertErrors(false)
}

func TestNonCertificateFailuresUnchanged(t *testing.T) {
	p := newTestProxy(t)
	// Nothing listens on port 1: connection refused, inside an HTTPS tunnel.
	resp, body, err := p.get(t, "https://127.0.0.1:1/refused", nil)
	if err == nil {
		t.Fatalf("got a response (%d %q), want the connection closed as before", resp.StatusCode, body)
	}
	t.Logf("client error (unchanged behaviour): %v", err)
	e := p.row(t, "/refused")
	if _, has := e.respHeader[generatedHeader]; e.status != nil || !e.aborted || has {
		t.Errorf("history: status %v aborted %v header %v, want no status, aborted, no %s", e.status, e.aborted, e.respHeader, generatedHeader)
	}

	// Plain HTTP keeps goproxy's 500 with the error text.
	resp, body, err = p.get(t, "http://127.0.0.1:1/refused-plain", nil)
	if err != nil || resp.StatusCode != 500 || resp.Header.Get(generatedHeader) != "" || strings.Contains(body, "certificate") {
		t.Errorf("plain HTTP refused: %v %v %q", resp, err, body)
	}
}

func TestCertificateFailureClassification(t *testing.T) {
	wrap := func(err error) error { return &tls.CertificateVerificationError{Err: err} }
	certErrors := map[string]error{
		"doesn't trust":     wrap(x509.UnknownAuthorityError{}),
		"not valid for the": wrap(x509.HostnameError{Host: "example.test", Certificate: &x509.Certificate{}}),
		"expired":           wrap(x509.CertificateInvalidError{Reason: x509.Expired, Cert: &x509.Certificate{}}),
	}
	for want, err := range certErrors {
		reason, ok := certificateFailure(err)
		if !ok || !strings.Contains(reason, want) {
			t.Errorf("%v: got %q %v, want a certificate failure mentioning %q", err, reason, ok, want)
		}
	}
	others := []error{
		&net.DNSError{Err: "no such host", Name: "x.invalid", IsNotFound: true},
		&net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED},
		context.DeadlineExceeded,
		&net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded},
		errors.New("tls: handshake failure"),
		tls.AlertError(40),
	}
	for _, err := range others {
		if reason, ok := certificateFailure(err); ok {
			t.Errorf("%v classed as a certificate failure (%q)", err, reason)
		}
	}
}

func TestWebSocketUpgradeObeysCertSetting(t *testing.T) {
	p := newTestProxy(t)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
		rw.Flush()
	}))
	upstream.StartTLS()
	defer upstream.Close()

	ws := http.Header{
		"Connection":            {"Upgrade"},
		"Upgrade":               {"websocket"},
		"Sec-Websocket-Version": {"13"},
		"Sec-Websocket-Key":     {"dGhlIHNhbXBsZSBub25jZQ=="},
	}
	resp, body, err := p.get(t, upstream.URL+"/ws-on", ws)
	if err != nil {
		t.Fatal(err)
	}
	checkCertificateFailure(t, resp, body, strings.TrimPrefix(upstream.URL, "https://"))

	p.up.setIgnoreCertErrors(true)
	req, _ := http.NewRequest("GET", upstream.URL+"/ws-off", nil)
	req.Header = ws
	resp, err = p.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Errorf("checks off: status %d, want 101", resp.StatusCode)
	}
}

func TestEnvironmentProxyIgnored(t *testing.T) {
	// Directly: neither transport reads the environment, and the CONNECT dialer is
	// the direct one. (Go caches the environment on its first proxy lookup, so
	// setting variables in a test alone could prove nothing.)
	dead := "http://127.0.0.1:1"
	t.Setenv("HTTP_PROXY", dead)
	t.Setenv("HTTPS_PROXY", dead)
	t.Setenv("NO_PROXY", "")
	p := newTestProxy(t)
	if p.up.verifying.Proxy != nil || p.up.insecure.Proxy != nil {
		t.Fatal("a transport still has a Proxy function")
	}
	if p.proxy.Tr != p.up.verifying {
		t.Fatal("proxy.Tr is not the verifying transport")
	}
	if p.proxy.ConnectDialWithReq != nil || reflect.ValueOf(p.proxy.ConnectDial).Pointer() != reflect.ValueOf(dialDirect).Pointer() {
		t.Fatal("the CONNECT dialer is not dialDirect")
	}

	// goproxy, left alone, would have built its dialer from HTTPS_PROXY, which
	// fails here; ours connects directly.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "direct") }))
	defer target.Close()
	addr := strings.TrimPrefix(target.URL, "http://")
	envDial := goproxy.NewProxyHttpServer().ConnectDial
	if envDial == nil {
		t.Fatal("goproxy did not read HTTPS_PROXY (test is not proving anything)")
	}
	if c, err := envDial("tcp", addr); err == nil {
		c.Close()
		t.Fatal("goproxy's environment dialer reached the target despite the dead proxy")
	}
	c, err := p.proxy.ConnectDial("tcp", addr)
	if err != nil {
		t.Fatalf("direct dial: %v", err)
	}
	c.Close()

	// Behaviour through the proxy with the variables set: requests still go direct.
	if resp, body, err := p.get(t, target.URL+"/env", nil); err != nil || body != "direct" {
		t.Fatalf("plain HTTP with HTTP_PROXY set: %v %v %q", resp, err, body)
	}
	p.up.setIgnoreCertErrors(true)
	upstream := newSelfSigned(t, nil)
	if resp, body, err := p.get(t, upstream.URL+"/env-tls", nil); err != nil || body != "upstream ok" {
		t.Fatalf("HTTPS with HTTPS_PROXY set: %v %v %q", resp, err, body)
	}
}

func TestUpstreamHTTP2Unchanged(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	h2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Proto)
		mu.Unlock()
	}))
	h2.EnableHTTP2 = true
	h2.StartTLS()
	defer h2.Close()

	// The transport goproxy built, which the proxy used before (it trusts h2's
	// certificate here through a test-only config copy).
	protoVia := func(base *http.Transport) string {
		tr := base.Clone()
		cfg := tr.TLSClientConfig.Clone()
		cfg.RootCAs = x509.NewCertPool()
		cfg.RootCAs.AddCert(h2.Certificate())
		tr.TLSClientConfig = cfg
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr}).Get(h2.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.Proto
	}
	before := protoVia(goproxyTransport())
	up := newUpstream(goproxyTransport())
	for name, tr := range map[string]*http.Transport{"verifying": up.verifying, "insecure": up.insecure} {
		if got := protoVia(tr); got != before {
			t.Errorf("%s transport speaks %s upstream, goproxy's spoke %s", name, got, before)
		}
		if tr.Protocols == nil || !tr.Protocols.HTTP1() || tr.Protocols.HTTP2() || tr.ForceAttemptHTTP2 {
			t.Errorf("%s transport protocols %v", name, tr.Protocols)
		}
	}

	// And through the proxy itself.
	p := newTestProxy(t)
	p.up.setIgnoreCertErrors(true)
	if _, _, err := p.get(t, h2.URL+"/via-proxy", nil); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, proto := range seen {
		if proto != "HTTP/1.1" {
			t.Errorf("upstream saw %s", proto)
		}
	}
	t.Logf("goproxy's transport spoke %s to an HTTP/2-capable website; the server saw %v", before, seen)
}

func TestForwardingSettingsSingleSource(t *testing.T) {
	check := func() {
		t.Helper()
		p := newTestProxy(t)
		if p.proxy.KeepAcceptEncoding != forwarding.KeepAcceptEncoding || p.proxy.KeepHeader != forwarding.KeepHeader {
			t.Errorf("proxy settings %v/%v, forwarding %+v", p.proxy.KeepAcceptEncoding, p.proxy.KeepHeader, forwarding)
		}
		for _, tr := range []*http.Transport{p.up.verifying, p.up.insecure} {
			if tr.DisableCompression != forwarding.DisableCompression {
				t.Errorf("DisableCompression %v, forwarding %+v", tr.DisableCompression, forwarding)
			}
		}
		kept, _ := forwardedHeaders(http.Header{"Accept-Encoding": {"gzip"}, "Proxy-Connection": {"keep-alive"}}, &url.URL{Scheme: "http", Host: "a.test"})
		// goproxy removes nothing at all when KeepHeader is set.
		if (kept.Get("Accept-Encoding") != "") != (forwarding.KeepAcceptEncoding || forwarding.KeepHeader) {
			t.Errorf("Repeater rebuild kept Accept-Encoding=%v, forwarding %+v", kept.Get("Accept-Encoding") != "", forwarding)
		}
		if (kept.Get("Proxy-Connection") != "") != forwarding.KeepHeader {
			t.Errorf("Repeater rebuild kept Proxy-Connection=%v, forwarding %+v", kept.Get("Proxy-Connection") != "", forwarding)
		}
	}
	check()
	// Changing the one definition changes both the proxy and Repeater.
	saved := forwarding
	defer func() { forwarding = saved }()
	forwarding = forwardingSettings{KeepAcceptEncoding: false, KeepHeader: false, DisableCompression: false}
	check()
	forwarding = forwardingSettings{KeepAcceptEncoding: false, KeepHeader: true, DisableCompression: true}
	check()
}
