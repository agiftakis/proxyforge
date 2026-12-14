package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- Test kit ---------------------------------------------------------------

// icTarget is a raw TCP website (optionally TLS) that records the exact bytes of
// every request it receives and answers each with ok200, keeping the connection.
type icTarget struct {
	url  string
	hits chan icHit
}

// icHit is one request as the target received it.
type icHit struct {
	raw     []byte // the exact bytes, head and body as framed on the wire
	method  string
	path    string
	header  http.Header
	body    []byte // decoded from any chunking
	chunked bool
	length  int64 // the Content-Length, or -1
}

func newICTarget(t *testing.T, useTLS bool) *icTarget {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	scheme := "http"
	if useTLS {
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{icTargetCert(t)}})
		scheme = "https"
	}
	tg := &icTarget{url: scheme + "://" + ln.Addr().String(), hits: make(chan icHit, 256)}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				var raw bytes.Buffer
				br := bufio.NewReader(io.TeeReader(conn, &raw))
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					body, err := io.ReadAll(req.Body)
					if err != nil {
						return
					}
					// The proxy waits for each response before sending another
					// request on this connection, so raw is exactly this request.
					tg.hits <- icHit{
						raw: bytes.Clone(raw.Bytes()), method: req.Method, path: req.URL.RequestURI(),
						header: req.Header, body: body, length: req.ContentLength,
						chunked: slices.Contains(req.TransferEncoding, "chunked"),
					}
					raw.Reset()
					if _, err := io.WriteString(conn, ok200); err != nil {
						return
					}
				}
			}()
		}
	}()
	return tg
}

// icTargetCert is httptest's self-signed certificate for 127.0.0.1.
func icTargetCert(t *testing.T) tls.Certificate {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	return srv.TLS.Certificates[0]
}

func (tg *icTarget) next(t *testing.T) icHit {
	t.Helper()
	select {
	case h := <-tg.hits:
		return h
	case <-time.After(10 * time.Second):
		t.Fatal("the website received no request")
		return icHit{}
	}
}

// none fails if the website receives anything within d.
func (tg *icTarget) none(t *testing.T, d time.Duration) {
	t.Helper()
	select {
	case h := <-tg.hits:
		t.Fatalf("the website received %s %s, want nothing", h.method, h.path)
	case <-time.After(d):
	}
}

// icEnv is a CA in a temp app-data folder and a pool trusting it.
type icEnv struct {
	ca   *tls.Certificate
	pool *x509.CertPool
}

func newICEnv(t *testing.T) *icEnv {
	t.Helper()
	appData := t.TempDir()
	t.Setenv("APPDATA", appData)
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
	return &icEnv{ca: ca, pool: pool}
}

// icProxy is the real proxy (newProxy) with an Intercept service, on a random
// loopback port.
type icProxy struct {
	svc    *InterceptService // nil: no service at all
	store  *trafficStore     // nil: nothing saved
	addr   string
	client *http.Client
	close  func()
}

func (env *icEnv) start(t *testing.T, svc *InterceptService, withStore bool) *icProxy {
	t.Helper()
	var store *trafficStore
	if withStore {
		store = testStore(t)
	}
	up := newUpstream(goproxyTransport())
	up.ignore.Store(true) // the test websites use a self-signed certificate
	srv := httptest.NewServer(newProxy(env.ca, store, up, func(*exchange) {}, svc))
	proxyURL, _ := url.Parse(srv.URL)
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		TLSClientConfig:       &tls.Config{RootCAs: env.pool},
		DisableCompression:    true,
		ExpectContinueTimeout: 5 * time.Second,
	}
	p := &icProxy{
		svc: svc, store: store, addr: proxyURL.Host,
		client: &http.Client{Transport: tr, Timeout: 30 * time.Second},
	}
	var once sync.Once
	p.close = func() {
		once.Do(func() {
			tr.CloseIdleConnections()
			srv.CloseClientConnections()
			srv.Close()
			up.verifying.CloseIdleConnections()
			up.insecure.CloseIdleConnections()
		})
	}
	t.Cleanup(p.close)
	if svc != nil {
		// Cleanups run last first: release anything still paused before closing.
		t.Cleanup(func() { svc.ServiceShutdown() })
	}
	return p
}

// dialTunnel opens a CONNECT tunnel through the proxy to target and starts TLS
// inside it, as a browser does for HTTPS.
func (p *icProxy) dialTunnel(t *testing.T, env *icEnv, target string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	host := strings.TrimPrefix(target, "https://")
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 || br.Buffered() != 0 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	tlsConn := tls.Client(conn, &tls.Config{RootCAs: env.pool, ServerName: "127.0.0.1"})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return tlsConn
}

// icResult is a response received through the proxy.
type icResult struct {
	resp *http.Response
	body string
	err  error
}

// send sends req through the proxy in the background.
func (p *icProxy) send(req *http.Request) <-chan icResult {
	ch := make(chan icResult, 1)
	go func() {
		resp, err := p.client.Do(req)
		if err != nil {
			ch <- icResult{err: err}
			return
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		ch <- icResult{resp: resp, body: string(body), err: err}
	}()
	return ch
}

func icWait(t *testing.T, ch <-chan icResult) icResult {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("client error: %v", r.err)
		}
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("no response reached the client")
		return icResult{}
	}
}

func icRequest(t *testing.T, method, target string, body []byte) *http.Request {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, target, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Test", "intercept")
	return req
}

// icChunked makes req send its body in chunks (no Content-Length).
func icChunked(req *http.Request, body []byte) *http.Request {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = -1
	req.GetBody = nil
	return req
}

// waitPaused waits until n requests are paused and returns them.
func waitPaused(t *testing.T, svc *InterceptService, n int) []InterceptSummary {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		snap := svc.ListPaused()
		if len(snap.Items) >= n {
			return snap.Items
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d requests paused, want %d", len(snap.Items), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// pausedDetail returns the detail of a paused request.
func pausedDetail(t *testing.T, svc *InterceptService, id int64) *InterceptDetail {
	t.Helper()
	res := svc.GetPaused(id)
	if res.Error != nil {
		t.Fatalf("GetPaused(%d): %s: %s", id, res.Error.Kind, res.Error.Message)
	}
	return res.Detail
}

// forwardUnchanged forwards a paused request exactly as shown.
func forwardUnchanged(t *testing.T, svc *InterceptService, id int64) {
	t.Helper()
	d := pausedDetail(t, svc, id)
	if res := svc.Forward(id, d.Request.Head, d.Request.Body); res.Error != nil {
		t.Fatalf("Forward(%d): %s: %s", id, res.Error.Kind, res.Error.Message)
	}
}

func enabledService() *InterceptService {
	svc := newInterceptService()
	svc.SetEnabled(true)
	return svc
}

func checkDrop(t *testing.T, r icResult, value string) {
	t.Helper()
	if r.resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502; body %q", r.resp.StatusCode, r.body)
	}
	if got := r.resp.Header.Get(generatedHeader); got != value {
		t.Errorf("%s = %q, want %q", generatedHeader, got, value)
	}
	if ct := r.resp.Header.Get("Content-Type"); ct != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type %q", ct)
	}
	if !strings.Contains(r.body, "never reached the website") {
		t.Errorf("body %q", r.body)
	}
}

func icRows(t *testing.T, store *trafficStore) []*exchange {
	t.Helper()
	rows, err := store.list(100, 0)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// waitRows waits until the store holds n rows.
func waitRows(t *testing.T, store *trafficStore, n int) []*exchange {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows := icRows(t, store)
		if len(rows) == n {
			return rows
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d history rows, want %d", len(rows), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

var icModes = []struct {
	name string
	tls  bool
}{{"plain", false}, {"mitm", true}}

// icText is a text body of n bytes with CRLF line breaks.
func icText(n int) []byte {
	line := []byte("field=value&other=0123456789abcdefghijklmnopqrstuvwxyz\r\n")
	return bytes.Repeat(line, n/len(line)+1)[:n]
}

// --- Filter -----------------------------------------------------------------

func TestFilterStaticExtensions(t *testing.T) {
	on := InterceptSettings{Enabled: true, SkipStaticFiles: true}
	off := InterceptSettings{Enabled: true, SkipStaticFiles: false}
	exts := []string{"png", "jpg", "jpeg", "gif", "webp", "avif", "ico", "svg", "bmp", "css", "js", "mjs", "map", "woff", "woff2", "ttf", "otf", "eot", "mp4", "webm", "mp3", "wav"}
	if len(exts) != len(staticExtensions) {
		t.Errorf("staticExtensions has %d entries, want %d", len(staticExtensions), len(exts))
	}
	for _, ext := range exts {
		for _, p := range []string{"/a." + ext, "/dir/A." + strings.ToUpper(ext), "/a." + ext + "?v=1"} {
			req := httptest.NewRequest("GET", "http://example.test"+p, nil)
			if interceptEligible(req, on) {
				t.Errorf("%s paused with SkipStaticFiles on", p)
			}
			if !interceptEligible(req, off) {
				t.Errorf("%s not paused with SkipStaticFiles off", p)
			}
		}
	}
	for _, p := range []string{"/", "/api", "/a.json", "/a.html", "/style.css/edit", "/a.jsx", "/a.php?file=x.png"} {
		if !interceptEligible(httptest.NewRequest("POST", "http://example.test"+p, nil), on) {
			t.Errorf("%s not paused", p)
		}
	}
}

func TestFilterHostFragments(t *testing.T) {
	s := InterceptSettings{Enabled: true, HostFilter: " Example ,, API.test , "}
	cases := map[string]bool{
		"http://www.example.com/":         true,
		"http://EXAMPLE.org:8080/":        true,
		"https://api.test.local/x":        true,
		"http://other.org/":               false,
		"http://127.0.0.1:9/example.com/": false, // the path doesn't count
		"http://apitest.org/":             false,
	}
	for target, want := range cases {
		if got := interceptEligible(httptest.NewRequest("GET", target, nil), s); got != want {
			t.Errorf("%s: eligible %v, want %v", target, got, want)
		}
	}
	s.HostFilter = ""
	if !interceptEligible(httptest.NewRequest("GET", "http://other.org/", nil), s) {
		t.Error("an empty filter didn't let every host pause")
	}
}

func TestFilterSkipsWebSocketAndConnect(t *testing.T) {
	s := InterceptSettings{Enabled: true}
	connect := httptest.NewRequest("GET", "http://example.test/", nil)
	connect.Method = "CONNECT"
	if interceptEligible(connect, s) {
		t.Error("CONNECT paused")
	}
	connect.Method = "connect"
	if interceptEligible(connect, s) {
		t.Error("lower-case CONNECT paused")
	}
	for _, upgrade := range []string{"websocket", "WebSocket", "h2c, websocket", " WEBSOCKET "} {
		req := httptest.NewRequest("GET", "http://example.test/ws", nil)
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", upgrade)
		if interceptEligible(req, s) {
			t.Errorf("Upgrade %q paused", upgrade)
		}
	}
	req := httptest.NewRequest("GET", "http://example.test/", nil)
	req.Header.Set("Upgrade", "h2c")
	if !interceptEligible(req, s) {
		t.Error("a non-WebSocket Upgrade was not paused")
	}
}

// --- Display ----------------------------------------------------------------

func TestDetailMatchesRepeaterLayout(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, true)

	body := []byte(`{"a":1}`)
	req := icRequest(t, "POST", tg.url+"/api/items?x=1&y=two", body)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Proxy-Connection", "keep-alive")
	req.Header.Add("Cookie", "a=1")
	req.Header.Add("Cookie", "b=2")
	done := p.send(req)

	id := waitPaused(t, svc, 1)[0].ID
	d := pausedDetail(t, svc, id)

	svc.mu.Lock()
	live := svc.items[id].req
	svc.mu.Unlock()
	e := &exchange{method: live.Method, url: live.URL.String(), reqHeader: live.Header.Clone(), reqBody: body, reqBodySize: int64(len(body))}
	want, err := rebuildRequest(e)
	if err != nil {
		t.Fatal(err)
	}
	if d.Request.Head != want.Head {
		t.Errorf("Intercept head:\n%s\n\nRepeater head:\n%s", d.Request.Head, want.Head)
	}
	if d.Request.Body != want.Body || d.Request.LineBreaks != want.LineBreaks || d.Request.Binary != want.Binary {
		t.Errorf("body differs from Repeater's: %+v vs %+v", d.Request, want)
	}
	if !slices.Contains(d.Request.RemovedProxyHeaders, "Proxy-Connection") || strings.Contains(d.Request.Head, "Proxy-Connection") {
		t.Errorf("removedProxyHeaders %v, head:\n%s", d.Request.RemovedProxyHeaders, d.Request.Head)
	}
	if d.Request.ID != 0 || d.ItemID != id {
		t.Errorf("Request.ID %d (want 0), ItemID %d (want %d)", d.Request.ID, d.ItemID, id)
	}
	if d.BodyIncomplete || d.BodyReadOnly {
		t.Errorf("small text body: incomplete %v, read-only %v", d.BodyIncomplete, d.BodyReadOnly)
	}
	if !strings.HasPrefix(d.Request.Head, "POST /api/items?x=1&y=two HTTP/1.1\nHost: "+strings.TrimPrefix(tg.url, "http://")+"\n") {
		t.Errorf("head:\n%s", d.Request.Head)
	}
	for _, ts := range []string{d.Arrival, d.Deadline} {
		if _, err := time.Parse(interceptTimeFormat, ts); err != nil || !strings.HasSuffix(ts, "Z") {
			t.Errorf("time %q: %v", ts, err)
		}
	}
	t.Logf("Intercept head:\n%s", d.Request.Head)
	forwardUnchanged(t, svc, id)
	icWait(t, done)
	tg.next(t)
}

func TestDetailIncompleteBodyKnownLength(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	body := icText(maxHeldBody + 1000)
	req := icRequest(t, "POST", tg.url+"/upload", body)
	req.Header.Set("Content-Encoding", "gzip") // not really gzip: it must never be decoded
	done := p.send(req)
	id := waitPaused(t, svc, 1)[0].ID
	d := pausedDetail(t, svc, id)

	if !d.BodyIncomplete || !d.BodyReadOnly || !d.Request.Incomplete {
		t.Errorf("incomplete %v read-only %v request.incomplete %v", d.BodyIncomplete, d.BodyReadOnly, d.Request.Incomplete)
	}
	if want := fmt.Sprintf("Content-Length: %d", len(body)); !strings.Contains(d.Request.Head, want+"\n") && !strings.HasSuffix(d.Request.Head, want) {
		t.Errorf("head lacks %q:\n%s", want, d.Request.Head)
	}
	if strings.Contains(d.Request.Head, "Content-Length: 1048576") || !strings.Contains(d.Request.Head, "Content-Encoding: gzip") {
		t.Errorf("head:\n%s", d.Request.Head)
	}
	if got := decodeB64(t, d.Request.Body); !bytes.Equal(got, body[:maxHeldBody]) {
		t.Errorf("shown body is %d bytes, want the first %d bytes exactly", len(got), maxHeldBody)
	}
	if d.Request.ContentEncodingRemoved || d.Request.BodyEncoding != "gzip" || !d.Request.Binary {
		t.Errorf("the body was treated as decodable: %+v", d.Request.Notes)
	}
	if d.Request.RequestBodySize != int64(len(body)) || d.Request.StoredBodySize != maxHeldBody {
		t.Errorf("sizes %d / %d", d.Request.RequestBodySize, d.Request.StoredBodySize)
	}
	t.Logf("notes: %q", d.Request.Notes)

	// A text body over 1 MiB is read-only too, though not binary.
	forwardUnchanged(t, svc, id)
	icWait(t, done)
	if h := tg.next(t); !bytes.Equal(h.body, body) {
		t.Errorf("website received %d bytes, want %d", len(h.body), len(body))
	}
	done = p.send(icRequest(t, "POST", tg.url+"/text", body))
	id = waitPaused(t, svc, 1)[0].ID
	d = pausedDetail(t, svc, id)
	if d.Request.Binary || !d.BodyReadOnly || d.Request.LineBreaks != lineBreaksCRLF {
		t.Errorf("text over 1 MiB: binary %v read-only %v lineBreaks %q", d.Request.Binary, d.BodyReadOnly, d.Request.LineBreaks)
	}
	forwardUnchanged(t, svc, id)
	icWait(t, done)
	tg.next(t)
}

func TestDetailIncompleteBodyChunked(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	body := icText(maxHeldBody + maxHeldBody/2)
	done := p.send(icChunked(icRequest(t, "POST", tg.url+"/chunked", nil), body))
	id := waitPaused(t, svc, 1)[0].ID
	d := pausedDetail(t, svc, id)

	if strings.Contains(strings.ToLower(d.Request.Head), "content-length") {
		t.Errorf("head has a Content-Length line:\n%s", d.Request.Head)
	}
	if !slices.ContainsFunc(d.Request.Notes, func(n string) bool {
		return strings.Contains(n, "total size unknown (the browser sent it in chunks)")
	}) {
		t.Errorf("notes %q", d.Request.Notes)
	}
	if !slices.ContainsFunc(d.Request.Notes, func(n string) bool { return strings.Contains(n, "no Content-Length line") }) {
		t.Errorf("no note about the missing Content-Length: %q", d.Request.Notes)
	}
	if d.Request.RequestBodySize == -1 || d.Request.RequestBodySize != maxHeldBody+1 {
		t.Errorf("RequestBodySize %d, want the %d bytes held", d.Request.RequestBodySize, maxHeldBody+1)
	}
	if !d.BodyIncomplete || !d.BodyReadOnly || !d.Request.Incomplete {
		t.Errorf("incomplete %v read-only %v", d.BodyIncomplete, d.BodyReadOnly)
	}
	if got := decodeB64(t, d.Request.Body); !bytes.Equal(got, body[:maxHeldBody]) {
		t.Errorf("shown body is %d bytes", len(got))
	}
	forwardUnchanged(t, svc, id)
	icWait(t, done)
	if h := tg.next(t); !h.chunked || !bytes.Equal(h.body, body) {
		t.Errorf("website: chunked %v, %d bytes (want %d)", h.chunked, len(h.body), len(body))
	}
}

// --- Forwarding -------------------------------------------------------------

func TestUnchangedForwardUntouched(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		for _, chunked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/chunked=%v", mode.name, chunked), func(t *testing.T) {
				tg := newICTarget(t, mode.tls)
				body := icText(5000)
				build := func() *http.Request {
					req := icRequest(t, "PUT", tg.url+"/item/7?q=a%20b", body)
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.Header.Set("Authorization", "Bearer abc")
					if chunked {
						icChunked(req, body)
					}
					return req
				}

				off := env.start(t, newInterceptService(), true)
				r := icWait(t, off.send(build()))
				if r.resp.StatusCode != 200 {
					t.Fatalf("Intercept off: %d %q", r.resp.StatusCode, r.body)
				}
				before := tg.next(t)

				svc := enabledService()
				on := env.start(t, svc, true)
				done := on.send(build())
				id := waitPaused(t, svc, 1)[0].ID
				forwardUnchanged(t, svc, id)
				if r := icWait(t, done); r.resp.StatusCode != 200 || r.body != "ok" {
					t.Fatalf("forwarded: %d %q", r.resp.StatusCode, r.body)
				}
				after := tg.next(t)

				if chunked {
					if !after.chunked || !before.chunked || !bytes.Equal(after.body, before.body) {
						t.Errorf("chunked %v/%v, bodies equal %v", before.chunked, after.chunked, bytes.Equal(after.body, before.body))
					}
					if fmt.Sprint(after.header) != fmt.Sprint(before.header) {
						t.Errorf("headers differ:\n%v\n%v", before.header, after.header)
					}
				} else if !bytes.Equal(before.raw, after.raw) {
					t.Errorf("the website received different bytes:\noff: %q\non:  %q", before.raw, after.raw)
				}

				rows := waitRows(t, on.store, 1)
				if rows[0].requestEdited {
					t.Error("History row says the request was edited")
				}
				full, err := on.store.get(rows[0].id)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(full.reqBody, body) || full.reqBodySize != int64(len(body)) {
					t.Errorf("History body %d bytes, size %d", len(full.reqBody), full.reqBodySize)
				}
			})
		}
	}
}

func TestChangedSubmissionRejectedForNow(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	body := []byte("line one\r\nline two\r\n")
	done := p.send(icRequest(t, "POST", tg.url+"/form", body))
	item := waitPaused(t, svc, 1)[0]
	d := pausedDetail(t, svc, item.ID)
	b64 := base64.StdEncoding.EncodeToString

	attempts := map[string][2]string{
		"extra header": {d.Request.Head + "\nX-New: 1", d.Request.Body},
		"changed line": {strings.Replace(d.Request.Head, "POST", "PUT", 1), d.Request.Body},
		"changed body": {d.Request.Head, b64([]byte("line one\nline 2\n"))},
		"empty body":   {d.Request.Head, ""},
	}
	for name, a := range attempts {
		res := svc.Forward(item.ID, a[0], a[1])
		if res.Error == nil || res.Error.Kind != errKindInvalid || res.Error.Message != editingNotBuilt {
			t.Errorf("%s: %+v", name, res.Error)
		}
	}
	if res := svc.Forward(item.ID, d.Request.Head, "not base64!"); res.Error == nil || res.Error.Kind != errKindInvalid {
		t.Errorf("invalid base64: %+v", res.Error)
	}
	still := svc.ListPaused().Items
	if len(still) != 1 || still[0].ID != item.ID || still[0].Deadline != item.Deadline {
		t.Fatalf("after rejected submissions: %+v, want %+v", still, item)
	}
	tg.none(t, 100*time.Millisecond)

	// Line-break style and trailing blank lines don't count as changes.
	crlfHead := strings.ReplaceAll(d.Request.Head, "\n", "\r\n") + "\r\n\r\n"
	lfBody := b64([]byte("line one\nline two\n"))
	if res := svc.Forward(item.ID, crlfHead, lfBody); res.Error != nil || res.Edited {
		t.Fatalf("unchanged apart from line breaks: %+v", res)
	}
	icWait(t, done)
	if h := tg.next(t); !bytes.Equal(h.body, body) {
		t.Errorf("website received %q", h.body)
	}
}

func TestReadOnlyBodyIgnoresSubmitted(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	binary := make([]byte, 4096)
	for i := range binary {
		binary[i] = byte(i)
	}
	large := icText(maxHeldBody + 10)
	for name, body := range map[string][]byte{"binary": binary, "incomplete": large} {
		done := p.send(icRequest(t, "POST", tg.url+"/"+name, body))
		id := waitPaused(t, svc, 1)[0].ID
		d := pausedDetail(t, svc, id)
		if !d.BodyReadOnly {
			t.Fatalf("%s: not read-only", name)
		}
		if res := svc.Forward(id, d.Request.Head, "%%% not base64 and not the body %%%"); res.Error != nil {
			t.Fatalf("%s: %s: %s", name, res.Error.Kind, res.Error.Message)
		}
		icWait(t, done)
		if h := tg.next(t); !bytes.Equal(h.body, body) {
			t.Errorf("%s: website received %d bytes, not the original %d", name, len(h.body), len(body))
		}
	}
}

func TestFirstDecisionWins(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	for i := range 200 {
		svc := enabledService()
		svc.autoDropIn = func(string) time.Duration { return time.Duration(rand.IntN(3000)) * time.Microsecond }
		p := env.start(t, svc, false)
		done := p.send(icRequest(t, "POST", tg.url+"/race", []byte("x=1")))

		// Wait until the request is paused, or already timed out.
		deadline := time.Now().Add(10 * time.Second)
		for {
			svc.mu.Lock()
			n := len(svc.items) + len(svc.resolved)
			svc.mu.Unlock()
			if n > 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("never paused")
			}
			time.Sleep(time.Millisecond)
		}
		const id = 1
		var head, body string
		if res := svc.GetPaused(id); res.Detail != nil {
			head, body = res.Detail.Request.Head, res.Detail.Request.Body
		}

		var (
			wg       sync.WaitGroup
			start    = make(chan struct{})
			fwd      *ForwardResult
			drop     *DropResult
			disabled int
		)
		wg.Add(4)
		go func() { defer wg.Done(); <-start; fwd = svc.Forward(id, head, body) }()
		go func() { defer wg.Done(); <-start; drop = svc.Drop(id) }()
		go func() { defer wg.Done(); <-start; disabled = svc.SetEnabled(false) }()
		go func() { defer wg.Done(); <-start; svc.ServiceShutdown() }()
		close(start)
		wg.Wait()

		svc.mu.Lock()
		outcome := svc.resolved[id]
		paused := len(svc.items)
		svc.mu.Unlock()

		wins := map[string]bool{
			outcomeForwarded:          fwd.Error == nil,
			outcomeDropped:            drop.Error == nil,
			outcomeForwardedTurnedOff: disabled == 1,
			outcomeTimedOut:           outcome == outcomeTimedOut,
			outcomeShutdown:           outcome == outcomeShutdown,
		}
		n := 0
		for o, won := range wins {
			if won {
				n++
				if o != outcome {
					t.Fatalf("iteration %d: %s won but the outcome is %q", i, o, outcome)
				}
			}
		}
		if n != 1 || paused != 0 {
			t.Fatalf("iteration %d: %d winners %v, %d still paused", i, n, wins, paused)
		}
		if fwd.Error != nil && fwd.Error.Kind != errKindGone {
			t.Fatalf("iteration %d: losing Forward got %+v", i, fwd.Error)
		}
		if drop.Error != nil && drop.Error.Kind != errKindGone {
			t.Fatalf("iteration %d: losing Drop got %+v", i, drop.Error)
		}

		r := icWait(t, done)
		forwarded := outcome == outcomeForwarded || outcome == outcomeForwardedTurnedOff
		if forwarded != (r.resp.StatusCode == 200) {
			t.Fatalf("iteration %d: outcome %s but the client got %d", i, outcome, r.resp.StatusCode)
		}
		hits := len(tg.hits)
		for range hits {
			<-tg.hits
		}
		if want := map[bool]int{true: 1, false: 0}[forwarded]; hits != want {
			t.Fatalf("iteration %d: outcome %s, the website received %d requests", i, outcome, hits)
		}
		p.close()
	}
}

func TestTurnOffForwardsAll(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)
	var dones []<-chan icResult
	for i := range 3 {
		dones = append(dones, p.send(icRequest(t, "POST", fmt.Sprintf("%s/off/%d", tg.url, i), []byte("b"))))
	}
	waitPaused(t, svc, 3)
	if n := svc.SetEnabled(false); n != 3 {
		t.Fatalf("SetEnabled(false) forwarded %d, want 3", n)
	}
	for _, done := range dones {
		if r := icWait(t, done); r.resp.StatusCode != 200 {
			t.Errorf("status %d", r.resp.StatusCode)
		}
	}
	for range 3 {
		tg.next(t)
	}
	snap := svc.ListPaused()
	if snap.Settings.Enabled || snap.Counts.Forwarded != 3 || snap.Counts.Paused != 0 {
		t.Errorf("after turning off: %+v", snap)
	}
	for id := int64(1); id <= 3; id++ {
		if res := svc.Drop(id); res.Error == nil || !strings.Contains(res.Error.Message, "turned off") {
			t.Errorf("Drop(%d) after turning off: %+v", id, res.Error)
		}
	}
	if n := svc.SetEnabled(true); n != 0 {
		t.Errorf("turning on returned %d", n)
	}
}

func TestForwardAllDropAllCounts(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	var fwd, drop []<-chan icResult
	for i := range 3 {
		fwd = append(fwd, p.send(icRequest(t, "GET", fmt.Sprintf("%s/f/%d", tg.url, i), nil)))
	}
	waitPaused(t, svc, 3)
	if n := svc.ForwardAll(); n != 3 {
		t.Fatalf("ForwardAll = %d", n)
	}
	for i := range 2 {
		drop = append(drop, p.send(icRequest(t, "GET", fmt.Sprintf("%s/d/%d", tg.url, i), nil)))
	}
	waitPaused(t, svc, 2)
	if n := svc.DropAll(); n != 2 {
		t.Fatalf("DropAll = %d", n)
	}
	for _, d := range fwd {
		if r := icWait(t, d); r.resp.StatusCode != 200 {
			t.Errorf("forwarded: %d", r.resp.StatusCode)
		}
	}
	for _, d := range drop {
		checkDrop(t, icWait(t, d), generatedInterceptDropped)
	}
	for range 3 {
		tg.next(t)
	}
	tg.none(t, 100*time.Millisecond)
	if n := svc.ForwardAll() + svc.DropAll(); n != 0 {
		t.Errorf("empty queue: %d", n)
	}
	c := svc.ListPaused().Counts
	if c != (InterceptCounts{Paused: 0, Forwarded: 3, Dropped: 2}) {
		t.Errorf("counts %+v", c)
	}
}

func TestAutoDropAppliesToNewItemsOnly(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	fixed := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	svc.now = func() time.Time { return fixed }
	svc.autoDropIn = func(s string) time.Duration {
		if s == "30s" {
			return 100 * time.Millisecond
		}
		return time.Hour
	}
	p := env.start(t, svc, false)

	a := p.send(icRequest(t, "GET", tg.url+"/a", nil))
	first := waitPaused(t, svc, 1)[0]
	if _, err := svc.SetInterceptOptions(true, "", "30s"); err != nil {
		t.Fatal(err)
	}
	b := p.send(icRequest(t, "GET", tg.url+"/b", nil))
	checkDrop(t, icWait(t, b), generatedInterceptTimedOut)

	items := svc.ListPaused().Items
	if len(items) != 1 || items[0].ID != first.ID || items[0].Deadline != first.Deadline {
		t.Fatalf("the earlier request changed: %+v", items)
	}
	if want := fixed.Add(time.Hour).Format(interceptTimeFormat); first.Deadline != want {
		t.Errorf("deadline %s, want %s", first.Deadline, want)
	}
	if res := svc.GetPaused(2); res.Error == nil || !strings.Contains(res.Error.Message, "auto-drop") {
		t.Errorf("timed-out item: %+v", res.Error)
	}
	svc.DropAll()
	checkDrop(t, icWait(t, a), generatedInterceptDropped)
	tg.none(t, 50*time.Millisecond)
	if c := svc.ListPaused().Counts; c.TimedOut != 1 || c.Dropped != 1 {
		t.Errorf("counts %+v", c)
	}
}

func TestSetOptionsRejectsUnknownDuration(t *testing.T) {
	svc := newInterceptService()
	var events []InterceptChanged
	svc.setNotify(func(c InterceptChanged) { events = append(events, c) })
	if got := svc.GetInterceptSettings(); got != (InterceptSettings{Enabled: false, SkipStaticFiles: true, HostFilter: "", AutoDropAfter: "5m"}) {
		t.Fatalf("defaults %+v", got)
	}
	for _, bad := range []string{"10m", "5M", "", "300s", "1h"} {
		got, err := svc.SetInterceptOptions(false, "changed", bad)
		if err == nil || !strings.Contains(err.Error(), "30s, 2m, 5m or 15m") {
			t.Errorf("%q: err %v", bad, err)
		}
		if got != svc.GetInterceptSettings() || got.HostFilter != "" || !got.SkipStaticFiles || got.AutoDropAfter != "5m" {
			t.Errorf("%q changed the settings: %+v", bad, got)
		}
	}
	if len(events) != 0 {
		t.Errorf("rejected changes emitted %d events", len(events))
	}
	for _, good := range []string{"30s", "2m", "5m", "15m"} {
		got, err := svc.SetInterceptOptions(false, "a.test", good)
		if err != nil || got.AutoDropAfter != good || got.SkipStaticFiles || got.HostFilter != "a.test" {
			t.Errorf("%q: %+v %v", good, got, err)
		}
	}
	if len(events) != 4 || events[3].Reason != "settings" || events[3].Seq != 4 {
		t.Errorf("events %+v", events)
	}
}

func TestQueueCap(t *testing.T) {
	if interceptQueueCap != 100 {
		t.Fatalf("interceptQueueCap = %d, want 100", interceptQueueCap)
	}
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			svc.queueCap = 2
			var mu sync.Mutex
			var events []InterceptChanged
			svc.setNotify(func(c InterceptChanged) { mu.Lock(); events = append(events, c); mu.Unlock() })
			p := env.start(t, svc, false)

			a := p.send(icRequest(t, "GET", tg.url+"/1", nil))
			b := p.send(icRequest(t, "GET", tg.url+"/2", nil))
			waitPaused(t, svc, 2)

			// The third request announces a 100-byte body and sends none of it.
			var conn net.Conn
			if mode.tls {
				conn = p.dialTunnel(t, env, tg.url)
				fmt.Fprintf(conn, "POST /3 HTTP/1.1\r\nHost: %s\r\nContent-Length: 100\r\n\r\n", strings.TrimPrefix(tg.url, "https://"))
			} else {
				c, err := net.Dial("tcp", p.addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				conn = c
				fmt.Fprintf(conn, "POST %s/3 HTTP/1.1\r\nHost: %s\r\nContent-Length: 100\r\n\r\n", tg.url, strings.TrimPrefix(tg.url, "http://"))
			}

			// Intercept turns it away without waiting for the body.
			deadline := time.Now().Add(3 * time.Second)
			for svc.ListPaused().Counts.QueueFull != 1 {
				if time.Now().After(deadline) {
					t.Fatal("the full queue waited for the body")
				}
				time.Sleep(2 * time.Millisecond)
			}
			if !mode.tls {
				// Go's HTTP server reads up to 256 KB of an unread body before
				// replying, so on plain HTTP the reply follows the body. Inside a
				// tunnel the reply is written at once.
				io.WriteString(conn, strings.Repeat("z", 100))
			}
			conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("no reply for a full queue: %v", err)
			}
			full, _ := io.ReadAll(resp.Body)
			checkDrop(t, icResult{resp: resp, body: string(full)}, generatedInterceptQueueFull)

			snap := svc.ListPaused()
			if len(snap.Items) != 2 || snap.Counts.QueueFull != 1 {
				t.Errorf("snapshot %+v", snap)
			}
			mu.Lock()
			sawFull := slices.ContainsFunc(events, func(c InterceptChanged) bool {
				return c.Reason == "resolved" && len(c.Resolved) == 1 && c.Resolved[0] == InterceptResolved{ID: 0, Outcome: outcomeQueueFull}
			})
			mu.Unlock()
			if !sawFull {
				t.Error("no queue-full event")
			}
			svc.DropAll()
			icWait(t, a)
			icWait(t, b)
			tg.none(t, 50*time.Millisecond)
		})
	}
}

func TestTimerDrops(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			svc.autoDropIn = func(string) time.Duration { return 50 * time.Millisecond }
			p := env.start(t, svc, true)
			r := icWait(t, p.send(icRequest(t, "POST", tg.url+"/slow", []byte("data"))))
			checkDrop(t, r, generatedInterceptTimedOut)
			if !strings.Contains(r.body, "auto-drop time") || !strings.Contains(r.body, "POST "+tg.url+"/slow") {
				t.Errorf("body %q", r.body)
			}
			tg.none(t, 100*time.Millisecond)
			if rows := icRows(t, p.store); len(rows) != 0 {
				t.Errorf("%d History rows", len(rows))
			}
			if c := svc.ListPaused().Counts; c.TimedOut != 1 || c.Paused != 0 {
				t.Errorf("counts %+v", c)
			}
		})
	}
}

func TestDropResponses(t *testing.T) {
	values := map[string]string{
		generatedInterceptDropped:   "dropped in ProxyForge's Intercept",
		generatedInterceptTimedOut:  "auto-drop time ran out",
		generatedInterceptQueueFull: "too many requests were already paused",
		generatedInterceptShutdown:  "ProxyForge was closing",
	}
	for value, reason := range values {
		req := httptest.NewRequest("DELETE", "https://shop.example/cart/9?x=1", nil)
		resp := interceptDropResponse(req, value)
		body, _ := io.ReadAll(resp.Body)
		text := string(body)
		if resp.StatusCode != 502 || resp.Status != "502 Bad Gateway" || resp.Request != req || resp.Close {
			t.Errorf("%s: %d %q request %v close %v", value, resp.StatusCode, resp.Status, resp.Request == req, resp.Close)
		}
		if got := resp.Header["X-ProxyForge-Generated"]; len(got) != 1 || got[0] != value {
			t.Errorf("%s: header map %v", value, resp.Header)
		}
		if resp.Header.Get("Content-Type") != "text/plain; charset=utf-8" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", value, resp.Header)
		}
		if resp.Header.Get("Content-Length") != fmt.Sprint(len(body)) || resp.ContentLength != int64(len(body)) {
			t.Errorf("%s: Content-Length %q / %d for %d bytes", value, resp.Header.Get("Content-Length"), resp.ContentLength, len(body))
		}
		for _, want := range []string{"DELETE https://shop.example/cart/9?x=1", "never reached the website", reason} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: body lacks %q:\n%s", value, want, text)
			}
		}
		if !strings.HasSuffix(strings.TrimRight(text, "\n"), "This response was generated by ProxyForge, not by the website.") {
			t.Errorf("%s: body ends %q", value, text)
		}
	}

	// On the wire, through the real proxy, the header keeps its exact spelling.
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)
	conn, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s/wire HTTP/1.1\r\nHost: %s\r\n\r\n", tg.url, strings.TrimPrefix(tg.url, "http://"))
	id := waitPaused(t, svc, 1)[0].ID
	svc.Drop(id)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var raw bytes.Buffer
	resp, err := http.ReadResponse(bufio.NewReader(io.TeeReader(conn, &raw)), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	if !strings.Contains(raw.String(), "\r\nX-ProxyForge-Generated: intercept-dropped\r\n") {
		t.Errorf("raw response:\n%s", raw.String())
	}
	tg.none(t, 50*time.Millisecond)
}

func TestLargeBodyKnownLength(t *testing.T) {
	env := newICEnv(t)
	body := make([]byte, 3<<20)
	for i := range body {
		body[i] = byte(i*7 + i/1000)
	}
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, false)
			done := p.send(icRequest(t, "POST", tg.url+"/big", body))
			id := waitPaused(t, svc, 1)[0].ID
			if d := pausedDetail(t, svc, id); !d.BodyIncomplete || d.Request.RequestBodySize != int64(len(body)) {
				t.Errorf("detail: incomplete %v size %d", d.BodyIncomplete, d.Request.RequestBodySize)
			}
			forwardUnchanged(t, svc, id)
			if r := icWait(t, done); r.resp.StatusCode != 200 {
				t.Fatalf("status %d", r.resp.StatusCode)
			}
			h := tg.next(t)
			if h.chunked || h.length != int64(len(body)) || h.header.Get("Content-Length") != fmt.Sprint(len(body)) || !bytes.Equal(h.body, body) {
				t.Errorf("website: chunked %v length %d, %d bytes, equal %v", h.chunked, h.length, len(h.body), bytes.Equal(h.body, body))
			}
		})
	}
}

func TestLargeBodyChunked(t *testing.T) {
	env := newICEnv(t)
	body := icText(3 << 20)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, false)
			done := p.send(icChunked(icRequest(t, "POST", tg.url+"/bigchunks", nil), body))
			id := waitPaused(t, svc, 1)[0].ID
			forwardUnchanged(t, svc, id)
			if r := icWait(t, done); r.resp.StatusCode != 200 {
				t.Fatalf("status %d", r.resp.StatusCode)
			}
			h := tg.next(t)
			if !h.chunked || h.header.Get("Content-Length") != "" || !bytes.Equal(h.body, body) {
				t.Errorf("website: chunked %v, Content-Length %q, %d bytes", h.chunked, h.header.Get("Content-Length"), len(h.body))
			}
		})
	}
}

func TestExpectContinueForwards(t *testing.T) {
	env := newICEnv(t)
	body := icText(10000)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, false)
			req := icRequest(t, "POST", tg.url+"/expect", body)
			req.Header.Set("Expect", "100-continue")
			start := time.Now()
			done := p.send(req)
			id := waitPaused(t, svc, 1)[0].ID
			// The client waits up to 5 s for "100 Continue"; the body arrived sooner.
			if waited := time.Since(start); waited > 3*time.Second {
				t.Errorf("paused after %v: the proxy didn't ask for the body", waited)
			}
			d := pausedDetail(t, svc, id)
			if got := decodeB64(t, d.Request.Body); !bytes.Equal(got, body) {
				t.Errorf("paused body is %d bytes, want %d", len(got), len(body))
			}
			forwardUnchanged(t, svc, id)
			if r := icWait(t, done); r.resp.StatusCode != 200 {
				t.Fatalf("status %d", r.resp.StatusCode)
			}
			if h := tg.next(t); !bytes.Equal(h.body, body) {
				t.Errorf("website received %d bytes", len(h.body))
			}
		})
	}
}

func TestStalledBodyDoesNotBlockOthers(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	// Client A sends 10 bytes of a 100-byte body, then stalls.
	a, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	fmt.Fprintf(a, "POST %s/stalled HTTP/1.1\r\nHost: %s\r\nContent-Length: 100\r\n\r\n%s", tg.url, strings.TrimPrefix(tg.url, "http://"), strings.Repeat("a", 10))
	time.Sleep(200 * time.Millisecond)
	if n := len(svc.ListPaused().Items); n != 0 {
		t.Fatalf("%d paused while A's body is incomplete", n)
	}

	// Client B pauses and is forwarded normally.
	done := p.send(icRequest(t, "POST", tg.url+"/b", []byte("b")))
	items := waitPaused(t, svc, 1)
	if len(items) != 1 || items[0].Path != "/b" {
		t.Fatalf("queue %+v", items)
	}
	forwardUnchanged(t, svc, items[0].ID)
	if r := icWait(t, done); r.resp.StatusCode != 200 {
		t.Fatalf("B: %d", r.resp.StatusCode)
	}
	if h := tg.next(t); h.path != "/b" {
		t.Fatalf("website received %s", h.path)
	}

	start := time.Now()
	svc.ServiceShutdown()
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Errorf("ServiceShutdown took %v", took)
	}

	// When A's body finally arrives, ProxyForge has shut down: A is dropped.
	io.WriteString(a, strings.Repeat("a", 90))
	a.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(a), nil)
	if err != nil {
		t.Fatal(err)
	}
	text, _ := io.ReadAll(resp.Body)
	checkDrop(t, icResult{resp: resp, body: string(text)}, generatedInterceptShutdown)
	tg.none(t, 50*time.Millisecond)
}

func TestNoHistoryForDroppedItems(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	svc.autoDropIn = func(s string) time.Duration {
		if s == "30s" {
			return 50 * time.Millisecond
		}
		return time.Hour
	}
	p := env.start(t, svc, true)

	dropped := p.send(icRequest(t, "POST", tg.url+"/dropped", []byte("1")))
	svc.Drop(waitPaused(t, svc, 1)[0].ID)
	checkDrop(t, icWait(t, dropped), generatedInterceptDropped)

	svc.SetInterceptOptions(true, "", "30s")
	checkDrop(t, icWait(t, p.send(icRequest(t, "POST", tg.url+"/timed-out", []byte("2")))), generatedInterceptTimedOut)

	svc.SetInterceptOptions(true, "", "5m")
	svc.mu.Lock()
	svc.queueCap = 1
	svc.mu.Unlock()
	held := p.send(icRequest(t, "POST", tg.url+"/shutdown", []byte("3")))
	waitPaused(t, svc, 1)
	checkDrop(t, icWait(t, p.send(icRequest(t, "POST", tg.url+"/queue-full", []byte("4")))), generatedInterceptQueueFull)
	svc.ServiceShutdown()
	checkDrop(t, icWait(t, held), generatedInterceptShutdown)

	tg.none(t, 200*time.Millisecond)
	if rows := icRows(t, p.store); len(rows) != 0 {
		t.Errorf("%d History rows for dropped requests", len(rows))
	}
}

func TestTimestampAfterPause(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, true)

	done := p.send(icRequest(t, "POST", tg.url+"/later", []byte("x")))
	item := waitPaused(t, svc, 1)[0]
	time.Sleep(300 * time.Millisecond)
	forwardedAt := time.Now().UTC().Truncate(time.Millisecond)
	forwardUnchanged(t, svc, item.ID)
	icWait(t, done)
	tg.next(t)

	row := waitRows(t, p.store, 1)[0]
	ts, err := time.Parse(interceptTimeFormat, row.timestamp)
	if err != nil {
		t.Fatal(err)
	}
	arrival, _ := time.Parse(interceptTimeFormat, item.Arrival)
	if ts.Before(forwardedAt) || ts.Sub(arrival) < 250*time.Millisecond {
		t.Errorf("History timestamp %s; paused at %s, forwarded at %s", row.timestamp, item.Arrival, forwardedAt.Format(interceptTimeFormat))
	}
}

func TestShutdownReleasesAll(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	var mu sync.Mutex
	var events []InterceptChanged
	svc.setNotify(func(c InterceptChanged) { mu.Lock(); events = append(events, c); mu.Unlock() })
	p := env.start(t, svc, true)

	var dones []<-chan icResult
	for i := range 20 {
		dones = append(dones, p.send(icRequest(t, "POST", fmt.Sprintf("%s/s/%d", tg.url, i), []byte("x"))))
	}
	waitPaused(t, svc, 20)
	time.Sleep(50 * time.Millisecond) // let the "paused" events land
	mu.Lock()
	before := len(events)
	mu.Unlock()

	start := time.Now()
	if err := svc.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > 100*time.Millisecond {
		t.Errorf("ServiceShutdown took %v", took)
	}
	for _, d := range dones {
		checkDrop(t, icWait(t, d), generatedInterceptShutdown)
	}
	mu.Lock()
	final := events[before:]
	mu.Unlock()
	if len(final) != 1 || len(final[0].Resolved) != 20 || final[0].Counts.Dropped != 20 {
		t.Errorf("%d final events: %+v", len(final), final)
	}
	svc.ServiceShutdown() // a second call changes nothing
	tg.none(t, 100*time.Millisecond)

	start = time.Now()
	checkDrop(t, icWait(t, p.send(icRequest(t, "POST", tg.url+"/after", []byte("y")))), generatedInterceptShutdown)
	if took := time.Since(start); took > time.Second {
		t.Errorf("a request after shutdown waited %v", took)
	}
	tg.none(t, 50*time.Millisecond)

	svc.SetEnabled(false)
	if r := icWait(t, p.send(icRequest(t, "POST", tg.url+"/passes", []byte("z")))); r.resp.StatusCode != 200 {
		t.Errorf("Intercept off after shutdown: %d", r.resp.StatusCode)
	}
	if h := tg.next(t); h.path != "/passes" {
		t.Errorf("website received %s", h.path)
	}
	if rows := waitRows(t, p.store, 1); !strings.HasSuffix(rows[0].url, "/passes") {
		t.Errorf("History row %s", rows[0].url)
	}
}

func TestEventsCarryNoBodies(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := newInterceptService()
	var mu sync.Mutex
	var events []InterceptChanged
	svc.setNotify(func(c InterceptChanged) { mu.Lock(); events = append(events, c); mu.Unlock() })
	svc.SetEnabled(true)
	p := env.start(t, svc, false)

	marker := "SECRET-BODY-MARKER-7f3a"
	body := []byte("token=" + marker)
	var dones []<-chan icResult
	for i := range 3 {
		dones = append(dones, p.send(icRequest(t, "POST", fmt.Sprintf("%s/e/%d", tg.url, i), body)))
	}
	items := waitPaused(t, svc, 3)
	snapJSON, _ := json.Marshal(svc.ListPaused())
	svc.SetInterceptOptions(false, "", "2m")
	forwardUnchanged(t, svc, items[0].ID)
	svc.Drop(items[1].ID)
	svc.SetEnabled(false)
	for _, d := range dones {
		icWait(t, d)
	}
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	all, _ := json.Marshal(events)
	b64 := base64.StdEncoding.EncodeToString(body)
	for _, data := range [][]byte{snapJSON, all} {
		if bytes.Contains(data, []byte(marker)) || bytes.Contains(data, []byte(b64)) {
			t.Errorf("an event carries body bytes: %s", data)
		}
	}
	for _, key := range []string{`"seq"`, `"reason"`, `"resolved"`, `"settings"`, `"items"`, `"counts"`, `"skipStaticFiles"`, `"hostFilter"`, `"autoDropAfter"`, `"timedOut"`, `"queueFull"`, `"deadline"`} {
		if !bytes.Contains(all, []byte(key)) {
			t.Errorf("events lack %s", key)
		}
	}
	seqs := make([]int64, len(events))
	for i, e := range events {
		seqs[i] = e.Seq
	}
	slices.Sort(seqs)
	for i, s := range seqs {
		if s != int64(i+1) {
			t.Fatalf("seqs %v, want 1..%d", seqs, len(seqs))
		}
	}
	if len(seqs) != 8 { // settings (on), 3 paused, settings, resolved, resolved, settings (off)
		t.Errorf("%d events, want 8", len(seqs))
	}
	if snap := svc.ListPaused(); snap.Seq != 8 || snap.Reason != "snapshot" {
		t.Errorf("snapshot seq %d reason %q", snap.Seq, snap.Reason)
	}
}

func TestResolvedRecordBounded(t *testing.T) {
	svc := enabledService()
	svc.autoDropIn = func(string) time.Duration { return time.Hour }
	for range 1500 {
		req := httptest.NewRequest("GET", "http://example.test/r", nil)
		held := heldBody{complete: true}
		view, ok := interceptView(req, held)
		if !ok {
			t.Fatal("not viewable")
		}
		item, _, paused := svc.pause(req, held, view)
		if !paused {
			t.Fatal("not paused")
		}
		if res := svc.Drop(item.id); res.Error != nil {
			t.Fatal(res.Error)
		}
	}
	svc.mu.Lock()
	kept, order := len(svc.resolved), len(svc.resolvedOrder)
	_, hasOldest := svc.resolved[500]
	_, hasNewest := svc.resolved[1500]
	_, hasFirstKept := svc.resolved[501]
	svc.mu.Unlock()
	if kept > maxResolvedRecord || order > maxResolvedRecord || kept != order {
		t.Errorf("kept %d outcomes (order %d), want at most %d", kept, order, maxResolvedRecord)
	}
	if hasOldest || !hasNewest || !hasFirstKept {
		t.Errorf("record holds 500: %v, 501: %v, 1500: %v", hasOldest, hasFirstKept, hasNewest)
	}
	if res := svc.Drop(1500); res.Error == nil || res.Error.Kind != errKindGone || !strings.Contains(res.Error.Message, "dropped") {
		t.Errorf("Drop(1500): %+v", res.Error)
	}
	if res := svc.Drop(1); res.Error == nil || res.Error.Kind != errKindGone {
		t.Errorf("Drop(1): %+v", res.Error)
	}
	if c := svc.ListPaused().Counts; c.Dropped != 1500 {
		t.Errorf("counts %+v", c)
	}
}

func TestInterceptOffUnchanged(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			build := func() []*http.Request {
				post := icRequest(t, "POST", tg.url+"/form?x=1", icText(3000))
				post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				return []*http.Request{
					icRequest(t, "GET", tg.url+"/page.html", nil),
					post,
					icRequest(t, "GET", tg.url+"/img.png", nil),
				}
			}
			var got [2][][]byte
			for i, svc := range []*InterceptService{newInterceptService(), nil} {
				p := env.start(t, svc, true)
				for _, req := range build() {
					if r := icWait(t, p.send(req)); r.resp.StatusCode != 200 {
						t.Fatalf("status %d", r.resp.StatusCode)
					}
					got[i] = append(got[i], tg.next(t).raw)
				}
			}
			for i := range got[0] {
				if !bytes.Equal(got[0][i], got[1][i]) {
					t.Errorf("request %d differs:\ndisabled: %q\nno service: %q", i, got[0][i], got[1][i])
				}
			}
		})
	}
}
