package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rawServer is a local TCP server that records each request's exact bytes and
// answers with a canned reply.
type rawServer struct {
	ln       net.Listener
	host     string
	port     int
	accepted atomic.Int32
	requests chan []byte
}

// newRawServer answers every request with reply. A nil reply means never answer.
func newRawServer(t *testing.T, reply func(conn net.Conn)) *rawServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &rawServer{ln: ln, requests: make(chan []byte, 10)}
	addr := ln.Addr().(*net.TCPAddr)
	s.host, s.port = addr.IP.String(), addr.Port
	t.Cleanup(func() { ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			go func() {
				defer conn.Close()
				var raw bytes.Buffer
				req, err := http.ReadRequest(bufio.NewReader(io.TeeReader(conn, &raw)))
				if err != nil {
					return
				}
				io.Copy(io.Discard, req.Body)
				s.requests <- bytes.Clone(raw.Bytes())
				if reply == nil {
					io.Copy(io.Discard, conn) // hang until the client goes away
					return
				}
				reply(conn)
			}()
		}
	}()
	return s
}

// received returns the next request the server got.
func (s *rawServer) received(t *testing.T) []byte {
	t.Helper()
	select {
	case raw := <-s.requests:
		return raw
	case <-time.After(5 * time.Second):
		t.Fatal("the server received no request")
		return nil
	}
}

func replyWith(text string) func(net.Conn) {
	return func(conn net.Conn) { io.WriteString(conn, text) }
}

const ok200 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: text/plain\r\n\r\nok"

func input(s *rawServer, head string, body []byte) SendInput {
	return SendInput{
		SendID: fmt.Sprintf("test-%d", time.Now().UnixNano()),
		Head:   head,
		Body:   base64.StdEncoding.EncodeToString(body),
		Scheme: "http",
		Host:   s.host,
		Port:   s.port,
	}
}

// inputFrom sends a rebuilt request unedited, as the frontend would.
func inputFrom(s *rawServer, raw *RawRequest) SendInput {
	return SendInput{
		SendID:       fmt.Sprintf("test-%d", time.Now().UnixNano()),
		Head:         raw.Head,
		Body:         raw.Body,
		Binary:       raw.Binary,
		BodyEncoding: raw.BodyEncoding,
		LineBreaks:   raw.LineBreaks,
		Scheme:       "http",
		Host:         s.host,
		Port:         s.port,
	}
}

func mustSend(t *testing.T, svc *RepeaterService, in SendInput) *SendResult {
	t.Helper()
	res := svc.SendRepeaterRequest(context.Background(), in)
	if res.Error != nil {
		t.Fatalf("send failed: %s: %s", res.Error.Kind, res.Error.Message)
	}
	return res
}

func splitRequest(t *testing.T, raw []byte) (head string, body []byte) {
	t.Helper()
	h, b, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok {
		t.Fatalf("no end of headers in %q", raw)
	}
	return string(h), b
}

func headerLines(head string, name string) []string {
	var out []string
	for _, line := range strings.Split(head, "\r\n")[1:] {
		if n, v, _ := strings.Cut(line, ":"); strings.EqualFold(n, name) {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return out
}

func decodeB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(data)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func status(code int) *int { return &code }

func TestSendEditedHeaderAndBody(t *testing.T) {
	srv := newRawServer(t, replyWith(ok200))
	svc := &RepeaterService{}
	head := "POST /api?x=1 HTTP/1.1\nHost: example.test\nX-Edited: new value\nContent-Length: 999\nTransfer-Encoding: chunked\nContent-Type: application/json"
	body := []byte(`{"edited":true}`)
	in := input(srv, head, body)
	in.BodyEdited, in.LineBreaks = true, lineBreaksNone
	res := mustSend(t, svc, in)

	got := srv.received(t)
	want := "POST /api?x=1 HTTP/1.1\r\nHost: example.test\r\nX-Edited: new value\r\nContent-Length: 15\r\nContent-Type: application/json\r\n\r\n" + string(body)
	if string(got) != want {
		t.Errorf("server received\n%q\nwant\n%q", got, want)
	}
	if res.Response.StatusCode != 200 || res.Response.Message.Body.Text != "ok" || !res.HostMismatch {
		t.Errorf("result %+v, response %+v", res, res.Response)
	}
}

func TestSendBodylessGetHasNoContentLength(t *testing.T) {
	srv := newRawServer(t, replyWith(ok200))
	mustSend(t, &RepeaterService{}, input(srv, "GET / HTTP/1.1\nAccept: */*", nil))
	head, body := splitRequest(t, srv.received(t))
	if len(headerLines(head, "Content-Length")) != 0 || len(body) != 0 {
		t.Errorf("received %q", head)
	}
	if len(headerLines(head, "Host")) != 1 {
		t.Errorf("expected a generated Host header in %q", head)
	}
}

// testStore opens a throwaway database with the real schema.
func testStore(t *testing.T) *trafficStore {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "traffic.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	return &trafficStore{db: db}
}

func TestMultiValueHeadersStaySeparate(t *testing.T) {
	store := testStore(t)
	e := &exchange{
		timestamp: "2026-12-12T00:00:00.000Z", method: "GET", url: "http://example.test/", host: "example.test",
		reqHeader: http.Header{"Cookie": {"a=1", "b=2"}, "Accept": {"*/*"}},
	}
	if err := store.save(e); err != nil {
		t.Fatal(err)
	}
	svc := &RepeaterService{store: store}
	raw, err := svc.GetRawRequest(e.id)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw.Head, "Cookie: a=1\nCookie: b=2") {
		t.Errorf("rebuilt head:\n%s", raw.Head)
	}

	srv := newRawServer(t, replyWith(ok200))
	mustSend(t, svc, inputFrom(srv, raw))
	head, _ := splitRequest(t, srv.received(t))
	if got := headerLines(head, "Cookie"); len(got) != 2 || got[0] != "a=1" || got[1] != "b=2" {
		t.Errorf("sent Cookie lines %q in\n%s", got, head)
	}
	t.Logf("rebuilt head:\n%s", raw.Head)
}

func TestRebuildRejectsTunnelsAndStreams(t *testing.T) {
	sse := http.Header{"Content-Type": {"text/event-stream"}}
	for name, e := range map[string]*exchange{
		"CONNECT":      {id: 1, method: "CONNECT", url: "//example.test:443", reqHeader: http.Header{}},
		"WebSocket":    {id: 2, method: "GET", url: "http://example.test/ws", reqHeader: http.Header{"Upgrade": {"websocket"}}, status: status(101)},
		"event stream": {id: 3, method: "GET", url: "http://example.test/events", reqHeader: http.Header{}, status: status(200), respHeader: sse},
	} {
		raw, err := rebuildRequest(e)
		if err == nil || raw != nil {
			t.Errorf("%s: got %+v, %v", name, raw, err)
			continue
		}
		t.Logf("%s: %v", name, err)
	}
}

func TestLineBreaks(t *testing.T) {
	t.Run("LF head is sent with CRLF", func(t *testing.T) {
		srv := newRawServer(t, replyWith(ok200))
		mustSend(t, &RepeaterService{}, input(srv, "GET /a HTTP/1.1\nHost: x\nA: 1\n\n\n", nil))
		got := srv.received(t)
		if bytes.Count(got, []byte("\n")) != bytes.Count(got, []byte("\r\n")) || !bytes.HasSuffix(got, []byte("A: 1\r\n\r\n")) {
			t.Errorf("received %q", got)
		}
	})

	t.Run("edited multipart body gets CRLF back", func(t *testing.T) {
		srv := newRawServer(t, replyWith(ok200))
		typed := "--b\nContent-Disposition: form-data; name=\"f\"\n\nline1\nline2\n--b--\n"
		in := input(srv, "POST /up HTTP/1.1\nHost: x\nContent-Type: multipart/form-data; boundary=b", []byte(typed))
		in.BodyEdited, in.LineBreaks = true, lineBreaksCRLF
		mustSend(t, &RepeaterService{}, in)
		head, body := splitRequest(t, srv.received(t))
		want := strings.ReplaceAll(typed, "\n", "\r\n")
		if string(body) != want || headerLines(head, "Content-Length")[0] != strconv.Itoa(len(want)) {
			t.Errorf("body %q, head %q", body, head)
		}
	})

	t.Run("existing CRLF is not doubled", func(t *testing.T) {
		srv := newRawServer(t, replyWith(ok200))
		typed := "a\r\nb\nc\r\n\r\nd\n"
		in := input(srv, "POST / HTTP/1.1\nHost: x", []byte(typed))
		in.BodyEdited, in.LineBreaks = true, lineBreaksCRLF
		mustSend(t, &RepeaterService{}, in)
		head, body := splitRequest(t, srv.received(t))
		want := "a\r\nb\r\nc\r\n\r\nd\r\n"
		if string(body) != want || bytes.Contains(body, []byte("\r\r")) || headerLines(head, "Content-Length")[0] != strconv.Itoa(len(want)) {
			t.Errorf("body %q, head %q", body, head)
		}
	})

	t.Run("unedited body is byte-exact", func(t *testing.T) {
		stored := []byte("line1\r\nline2 has a lone \r carriage return\r\nend")
		e := &exchange{method: "POST", url: "http://x/", reqHeader: http.Header{"Content-Type": {"text/plain"}, "Content-Length": {"47"}, "X-A": {"old"}},
			reqBody: stored, reqBodySize: int64(len(stored))}
		raw, err := rebuildRequest(e)
		if err != nil {
			t.Fatal(err)
		}
		if raw.Binary || raw.LineBreaks != lineBreaksMixed {
			t.Fatalf("got %+v", raw)
		}
		srv := newRawServer(t, replyWith(ok200))
		in := inputFrom(srv, raw)
		in.Head = strings.Replace(in.Head, "X-A: old", "X-A: new", 1) // a header-only edit
		mustSend(t, &RepeaterService{}, in)
		head, body := splitRequest(t, srv.received(t))
		if !bytes.Equal(body, stored) || headerLines(head, "X-A")[0] != "new" {
			t.Errorf("body %q, head %q", body, head)
		}
	})

	for body, want := range map[string]string{"": "none", "a\r\nb\r\n": "crlf", "a\nb": "lf", "a\r\nb\n": "mixed", "a\rb": "mixed", "plain": "none"} {
		if got := lineBreakStyle([]byte(body)); got != want {
			t.Errorf("lineBreakStyle(%q) = %s, want %s", body, got, want)
		}
	}
}

func TestTextDetection(t *testing.T) {
	json := &exchange{method: "POST", url: "http://x/", reqHeader: http.Header{"Content-Type": {"application/json"}},
		reqBody: []byte("{\n\t\"a\": \"tab\tand newline\"\r\n}")}
	json.reqBodySize = int64(len(json.reqBody))
	raw, err := rebuildRequest(json)
	if err != nil || raw.Binary {
		t.Errorf("JSON with tabs and newlines: %+v, %v", raw, err)
	}

	nul := &exchange{method: "POST", url: "http://x/", reqHeader: http.Header{"Content-Type": {"text/plain"}},
		reqBody: []byte("abc\x00def")}
	nul.reqBodySize = int64(len(nul.reqBody))
	raw, err = rebuildRequest(nul)
	if err != nil || !raw.Binary {
		t.Errorf("body with NUL: %+v, %v", raw, err)
	}
}

func TestHTTPSVerification(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "secure") }))
	defer ts.Close()
	addr := ts.Listener.Addr().(*net.TCPAddr)
	in := SendInput{Head: "GET / HTTP/1.1\nHost: localhost", Scheme: "https", Host: "127.0.0.1", Port: addr.Port}
	svc := &RepeaterService{}

	in.SendID = "tls-verify"
	res := svc.SendRepeaterRequest(context.Background(), in)
	if res.Error == nil || res.Error.Kind != errKindTLS {
		t.Fatalf("verification on: got %+v", res)
	}
	t.Logf("verification on: %s", res.Error.Message)

	in.SendID, in.IgnoreTLSErrors = "tls-ignore", true
	res = mustSend(t, svc, in)
	if res.Response.StatusCode != 200 || res.Response.Message.Body.Text != "secure" {
		t.Errorf("ignore TLS errors: %+v", res.Response)
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	srv := newRawServer(t, replyWith("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\nContent-Length: 0\r\n\r\n"))
	res := mustSend(t, &RepeaterService{}, input(srv, "GET / HTTP/1.1\nHost: x", nil))
	if res.Response.StatusCode != 302 {
		t.Errorf("got %d", res.Response.StatusCode)
	}
}

func TestInterimAndBodylessResponses(t *testing.T) {
	// Each reply keeps the connection open afterwards, so reading past the end would hang.
	hold := func(text string) func(net.Conn) {
		return func(conn net.Conn) {
			io.WriteString(conn, text)
			io.Copy(io.Discard, conn)
		}
	}
	tests := []struct {
		name, method, reply string
		status              int
		body                string
	}{
		{"100 then 200", "POST", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal", 200, "final"},
		{"HEAD", "HEAD", "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n", 200, ""},
		{"204", "GET", "HTTP/1.1 204 No Content\r\n\r\n", 204, ""},
		{"304", "GET", "HTTP/1.1 304 Not Modified\r\nContent-Length: 1000\r\n\r\n", 304, ""},
		{"101", "GET", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n\x81\x05hello", 101, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			closed := make(chan struct{})
			srv := newRawServer(t, func(conn net.Conn) { hold(tt.reply)(conn); close(closed) })
			svc := &RepeaterService{totalTimeout: 5 * time.Second}
			start := time.Now()
			res := mustSend(t, svc, input(srv, tt.method+" / HTTP/1.1\nHost: x", []byte("data")))
			if res.Response.StatusCode != tt.status || res.Response.Message.Body.Text != tt.body || time.Since(start) > 2*time.Second {
				t.Errorf("got %d %q after %v", res.Response.StatusCode, res.Response.Message.Body.Text, time.Since(start))
			}
			select {
			case <-closed: // the client closed its end
			case <-time.After(2 * time.Second):
				t.Error("the connection was not closed")
			}
		})
	}
}

func TestMalformedInputSendsNothing(t *testing.T) {
	srv := newRawServer(t, replyWith(ok200))
	svc := &RepeaterService{}
	for name, head := range map[string]string{
		"garbage request line": "this is not a request",
		"bad header name":      "GET / HTTP/1.1\nBad Header: x",
		"no colon":             "GET / HTTP/1.1\nNoColonHere",
		"blank line inside":    "GET / HTTP/1.1\nA: 1\n\nB: 2",
		"HTTP/2":               "GET / HTTP/2\nHost: x",
		"empty":                "\n\n",
	} {
		res := svc.SendRepeaterRequest(context.Background(), input(srv, head, nil))
		if res.Error == nil || res.Error.Kind != errKindInvalid || res.SentHead != "" {
			t.Errorf("%s: got %+v", name, res)
			continue
		}
		t.Logf("%s: %s", name, res.Error.Message)
	}
	time.Sleep(100 * time.Millisecond)
	if n := srv.accepted.Load(); n != 0 {
		t.Errorf("the server got %d connections", n)
	}
}

func TestCompressedTextBody(t *testing.T) {
	text := []byte(`{"msg": "hello"}`)
	stored := gzipBytes(t, text)
	e := &exchange{method: "POST", url: "http://x/api", reqBody: stored, reqBodySize: int64(len(stored)),
		reqHeader: http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"application/json"}, "Content-Length": {strconv.Itoa(len(stored))}}}
	raw, err := rebuildRequest(e)
	if err != nil {
		t.Fatal(err)
	}
	if raw.Binary || !raw.Compressed || !raw.ContentEncodingRemoved || raw.BodyEncoding != "" ||
		strings.Contains(raw.Head, "Content-Encoding") || !bytes.Equal(decodeB64(t, raw.Body), text) {
		t.Fatalf("got %+v", raw)
	}

	srv := newRawServer(t, replyWith(ok200))
	res := mustSend(t, &RepeaterService{}, inputFrom(srv, raw))
	head, body := splitRequest(t, srv.received(t))
	if !bytes.Equal(body, text) || len(headerLines(head, "Content-Encoding")) != 0 || res.EncodingMismatch ||
		headerLines(head, "Content-Length")[0] != strconv.Itoa(len(text)) {
		t.Errorf("sent %q / %q, mismatch %v", head, body, res.EncodingMismatch)
	}
}

func compressedBinaryExchange(t *testing.T) (*exchange, []byte) {
	stored := gzipBytes(t, []byte("\x89PNG\x00\x01\x02binary"))
	return &exchange{method: "PUT", url: "http://x/img", reqBody: stored, reqBodySize: int64(len(stored)),
		reqHeader: http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"image/png"}}}, stored
}

func TestCompressedBinaryBody(t *testing.T) {
	e, stored := compressedBinaryExchange(t)
	raw, err := rebuildRequest(e)
	if err != nil {
		t.Fatal(err)
	}
	if !raw.Binary || raw.ContentEncodingRemoved || raw.BodyEncoding != "gzip" || !strings.Contains(raw.Head, "Content-Encoding: gzip") ||
		!bytes.Equal(decodeB64(t, raw.Body), stored) {
		t.Fatalf("got %+v", raw)
	}

	srv := newRawServer(t, replyWith(ok200))
	in := inputFrom(srv, raw)
	in.Head += "\nX-Edited: yes" // headers stay editable
	res := mustSend(t, &RepeaterService{}, in)
	head, body := splitRequest(t, srv.received(t))
	if !bytes.Equal(body, stored) || headerLines(head, "Content-Encoding")[0] != "gzip" || headerLines(head, "X-Edited")[0] != "yes" || res.EncodingMismatch {
		t.Errorf("sent %q, body equal %v, mismatch %v", head, bytes.Equal(body, stored), res.EncodingMismatch)
	}
}

func TestEncodingMismatch(t *testing.T) {
	e, stored := compressedBinaryExchange(t)
	raw, _ := rebuildRequest(e)
	srv := newRawServer(t, replyWith(ok200))
	in := inputFrom(srv, raw)
	in.Head = strings.Replace(in.Head, "Content-Encoding: gzip\n", "", 1)
	res := mustSend(t, &RepeaterService{}, in)
	head, body := splitRequest(t, srv.received(t))
	if !res.EncodingMismatch || len(headerLines(head, "Content-Encoding")) != 0 || !bytes.Equal(body, stored) {
		t.Errorf("mismatch %v, sent %q", res.EncodingMismatch, head)
	}

	// Adding Content-Encoding by hand to a decoded text body is flagged too.
	in = input(srv, "POST / HTTP/1.1\nHost: x\nContent-Encoding: gzip", []byte("plain"))
	if res = mustSend(t, &RepeaterService{}, in); !res.EncodingMismatch {
		t.Error("added Content-Encoding was not flagged")
	}
	srv.received(t)
}

func TestIncompleteBody(t *testing.T) {
	e := &exchange{method: "POST", url: "http://x/", reqHeader: http.Header{}, reqBody: []byte("0123456789"), reqBodySize: 100}
	raw, err := rebuildRequest(e)
	if err != nil || !raw.Incomplete || len(raw.Notes) == 0 {
		t.Errorf("got %+v, %v", raw, err)
	}
	e.reqBodySize = 10
	if raw, _ = rebuildRequest(e); raw.Incomplete {
		t.Error("a complete body was flagged incomplete")
	}
}

func TestBinaryBodyUnchanged(t *testing.T) {
	stored := []byte{0x00, 0xff, 0x10, '\r', '\n', 0x7f, 0x80}
	e := &exchange{method: "POST", url: "http://x/upload", reqHeader: http.Header{"Content-Type": {"application/octet-stream"}}, reqBody: stored, reqBodySize: int64(len(stored))}
	raw, _ := rebuildRequest(e)
	if !raw.Binary {
		t.Fatal("not flagged binary")
	}
	srv := newRawServer(t, replyWith(ok200))
	in := inputFrom(srv, raw)
	in.Head = strings.Replace(in.Head, "POST /upload", "POST /upload2", 1) + "\nX-New: 1"
	mustSend(t, &RepeaterService{}, in)
	head, body := splitRequest(t, srv.received(t))
	if !bytes.Equal(body, stored) || !strings.HasPrefix(head, "POST /upload2 ") {
		t.Errorf("sent %q / %v", head, body)
	}

	in.BodyEdited = true
	if res := (&RepeaterService{}).SendRepeaterRequest(context.Background(), in); res.Error == nil || res.Error.Kind != errKindInvalid {
		t.Errorf("editing a binary body was allowed: %+v", res)
	}
}

func TestCancel(t *testing.T) {
	srv := newRawServer(t, nil) // never answers
	svc := &RepeaterService{}
	in := input(srv, "GET / HTTP/1.1\nHost: x", nil)
	in.SendID = "cancel-me"

	done := make(chan *SendResult)
	go func() { done <- svc.SendRepeaterRequest(context.Background(), in) }()
	srv.received(t) // the request is now waiting for a response

	if dup := svc.SendRepeaterRequest(context.Background(), in); dup.Error == nil || dup.Error.Kind != errKindDuplicate {
		t.Errorf("duplicate ID: %+v", dup)
	} else {
		t.Logf("duplicate ID: %s", dup.Error.Message)
	}

	start := time.Now()
	svc.CancelRepeaterSend("cancel-me")
	select {
	case res := <-done:
		if res.Error == nil || res.Error.Kind != errKindCancelled {
			t.Errorf("got %+v", res)
		}
		t.Logf("cancelled after %v: %s", time.Since(start), res.Error.Message)
	case <-time.After(2 * time.Second):
		t.Fatal("cancel did not stop the send")
	}

	svc.CancelRepeaterSend("cancel-me")     // finished: no-op
	svc.CancelRepeaterSend("never-existed") // unknown: no-op
	if len(svc.inFlight) != 0 {
		t.Errorf("still registered: %v", svc.inFlight)
	}
}

func TestConnectionErrors(t *testing.T) {
	// A port that was free a moment ago.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closedPort := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	silent := newRawServer(t, nil)

	tests := []struct {
		name, host string
		port       int
		kind       string
	}{
		{"connection refused", "127.0.0.1", closedPort, errKindRefused},
		{"timeout", silent.host, silent.port, errKindTimeout},
		{"DNS failure", "no-such-host.invalid", 80, errKindDNS},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &RepeaterService{totalTimeout: 500 * time.Millisecond, connectTimeout: 5 * time.Second}
			in := SendInput{SendID: tt.name, Head: "GET / HTTP/1.1\nHost: x", Scheme: "http", Host: tt.host, Port: tt.port}
			start := time.Now()
			res := svc.SendRepeaterRequest(context.Background(), in)
			if res.Error == nil || res.Error.Kind != tt.kind {
				t.Fatalf("got %+v", res.Error)
			}
			t.Logf("%s after %v: %s", tt.kind, time.Since(start).Round(time.Millisecond), res.Error.Message)
		})
	}
}

func TestLargeResponse(t *testing.T) {
	const size = 1<<20 + 512<<10 // 1.5 MB
	srv := newRawServer(t, func(conn net.Conn) {
		fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n", size)
		conn.Write(bytes.Repeat([]byte("a"), size))
	})
	res := mustSend(t, &RepeaterService{}, input(srv, "GET /big HTTP/1.1\nHost: x", nil))
	b := res.Response.Message.Body
	if b.TrueSize == nil || *b.TrueSize != size || b.StoredSize != maxStoredBody || len(b.Text) != maxStoredBody {
		t.Errorf("true %v, kept %d, text %d", b.TrueSize, b.StoredSize, len(b.Text))
	}
	t.Logf("true size %d, kept %d, %d ms", *b.TrueSize, b.StoredSize, res.Response.TimeMs)
}

func TestHostHeader(t *testing.T) {
	if got := hostHeaderValue("https", "::1", 443); got != "[::1]" {
		t.Errorf("got %s", got)
	}
	if got := hostHeaderValue("http", "::1", 8080); got != "[::1]:8080" {
		t.Errorf("got %s", got)
	}
	for value, want := range map[string]bool{"example.test": true, "EXAMPLE.test:443": true, "example.test:8443": false, "other.test": false} {
		if sameHost(value, "https", "example.test", 443) != want {
			t.Errorf("sameHost(%q) != %v", value, want)
		}
	}

	// A real IPv6 loopback target, if this machine has one.
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback")
	}
	port := ln.Addr().(*net.TCPAddr).Port
	got := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, _ := http.ReadRequest(bufio.NewReader(conn))
		got <- req.Host
		io.WriteString(conn, ok200)
	}()
	defer ln.Close()
	res := mustSend(t, &RepeaterService{}, SendInput{SendID: "v6", Head: "GET / HTTP/1.1", Scheme: "http", Host: "[::1]", Port: port})
	if h := <-got; h != fmt.Sprintf("[::1]:%d", port) || !res.HostGenerated || res.HostMismatch {
		t.Errorf("Host %q, result %+v", h, res)
	}
}

func TestProxyOnlyHeadersRemoved(t *testing.T) {
	e := &exchange{method: "GET", url: "http://example.test/", reqHeader: http.Header{
		"Proxy-Connection":    {"keep-alive"},
		"Proxy-Authorization": {"Basic eDp5"},
		"Connection":          {"keep-alive, X-Hop"},
		"X-Hop":               {"1"},
		"Keep-Alive":          {"timeout=5"},
		"Accept-Encoding":     {"gzip, br"},
		"Cookie":              {"a=1"},
	}}
	raw, err := rebuildRequest(e)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "X-Hop", "Keep-Alive"} {
		if strings.Contains(raw.Head, name+":") {
			t.Errorf("%s was kept", name)
		}
	}
	for _, line := range []string{"Accept-Encoding: gzip, br", "Cookie: a=1"} {
		if !strings.Contains(raw.Head, line) {
			t.Errorf("%q was dropped", line)
		}
	}
	want := []string{"Connection", "Keep-Alive", "Proxy-Authorization", "Proxy-Connection", "X-Hop"}
	if !slices.Equal(raw.RemovedProxyHeaders, want) {
		t.Errorf("removed %q, want %q", raw.RemovedProxyHeaders, want)
	}
	t.Logf("rebuilt head:\n%s\nremoved: %q", raw.Head, raw.RemovedProxyHeaders)

	// Only Proxy-Connection, the case the fix is for.
	e.reqHeader = http.Header{"Proxy-Connection": {"keep-alive"}, "Accept": {"*/*"}}
	if raw, _ = rebuildRequest(e); strings.Contains(raw.Head, "Proxy-Connection") || !slices.Equal(raw.RemovedProxyHeaders, []string{"Proxy-Connection"}) {
		t.Errorf("got head %q, removed %q", raw.Head, raw.RemovedProxyHeaders)
	}
}
