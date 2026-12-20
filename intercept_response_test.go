package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- Response-stage test kit -------------------------------------------------

// pausedResponseDetail returns the detail of a paused response.
func pausedResponseDetail(t *testing.T, svc *InterceptService, id int64) *InterceptResponseDetail {
	t.Helper()
	res := svc.GetPausedResponse(id)
	if res.Error != nil {
		t.Fatalf("GetPausedResponse(%d): %s: %s", id, res.Error.Kind, res.Error.Message)
	}
	return res.Detail
}

// forwardResponseUnchanged forwards a paused response exactly as shown.
func forwardResponseUnchanged(t *testing.T, svc *InterceptService, id int64) {
	t.Helper()
	d := pausedResponseDetail(t, svc, id)
	if res := svc.ForwardResponse(id, d.Response.Head, d.Response.Body); res.Error != nil {
		t.Fatalf("ForwardResponse(%d): %s: %s", id, res.Error.Kind, res.Error.Message)
	}
}

// forwardPause sends req through p, forwards the paused request with
// pause-response set, and returns the request item and the client's result
// channel. The response pauses when it arrives.
func forwardPause(t *testing.T, p *icProxy, req *http.Request) (InterceptSummary, <-chan icResult) {
	t.Helper()
	done := p.send(req)
	item := waitPaused(t, p.svc, 1)[0]
	d := pausedDetail(t, p.svc, item.ID)
	if res := p.svc.ForwardPauseResponse(item.ID, d.Request.Head, d.Request.Body); res.Error != nil {
		t.Fatalf("ForwardPauseResponse(%d): %s: %s", item.ID, res.Error.Kind, res.Error.Message)
	}
	return item, done
}

// icResponseTarget is a plain httptest website whose handler the test controls.
func icResponseTarget(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func checkResponseDrop(t *testing.T, r icResult, value string) {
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
	if !strings.Contains(r.body, "never reached the browser") {
		t.Errorf("body %q", r.body)
	}
}

// waitResponsePaused waits until a response-stage item is paused and returns it.
func waitResponsePaused(t *testing.T, svc *InterceptService) InterceptSummary {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		for _, item := range svc.ListPaused().Items {
			if item.Stage == stageResponse {
				return item
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("no response paused")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// --- The mark (step 2) --------------------------------------------------------

// TestForwardPauseResponseMarksRequest drives handle directly: a request
// forwarded with ForwardPauseResponse comes out of handle carrying the response
// mark, on both the unchanged and the edited return path, and a plain Forward
// carries none.
func TestForwardPauseResponseMarksRequest(t *testing.T) {
	svc := enabledService()
	type handleResult struct {
		req  *http.Request
		resp *http.Response
	}
	run := func(target string) chan handleResult {
		req := httptest.NewRequest("POST", target, strings.NewReader("a=1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		ch := make(chan handleResult, 1)
		go func() {
			out, resp := svc.handle(req, nil)
			ch <- handleResult{out, resp}
		}()
		return ch
	}
	markOf := func(r handleResult) *interceptResponseMark {
		if r.resp != nil {
			t.Fatalf("handle returned a response: %d", r.resp.StatusCode)
		}
		mark, _ := r.req.Context().Value(interceptResponseMarkKey{}).(*interceptResponseMark)
		return mark
	}

	// Unchanged forward, with the response pause asked for.
	ch := run("http://example.test/mark-unchanged")
	item := waitPaused(t, svc, 1)[0]
	d := pausedDetail(t, svc, item.ID)
	if res := svc.ForwardPauseResponse(item.ID, d.Request.Head, d.Request.Body); res.Error != nil {
		t.Fatalf("ForwardPauseResponse: %+v", res.Error)
	}
	if mark := markOf(<-ch); mark == nil || mark.itemID != item.ID || mark.edited.Load() {
		t.Errorf("unchanged path: mark %+v, want item %d, not edited", mark, item.ID)
	}

	// Edited forward, with the response pause asked for.
	ch = run("http://example.test/mark-edited")
	item = waitPaused(t, svc, 1)[0]
	d = pausedDetail(t, svc, item.ID)
	res := svc.ForwardPauseResponse(item.ID, d.Request.Head+"\nX-New: 1", d.Request.Body)
	if res.Error != nil || !res.Edited {
		t.Fatalf("ForwardPauseResponse edited: %+v", res)
	}
	if mark := markOf(<-ch); mark == nil || mark.itemID != item.ID {
		t.Errorf("edited path: mark %+v, want item %d", mark, item.ID)
	}

	// Plain forward: no mark.
	ch = run("http://example.test/mark-plain")
	item = waitPaused(t, svc, 1)[0]
	forwardUnchanged(t, svc, item.ID)
	if mark := markOf(<-ch); mark != nil {
		t.Errorf("plain Forward carried a mark: %+v", mark)
	}
}

// --- Pausing responses --------------------------------------------------------

func TestResponsePauseForwardUnchanged(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Target", "yes")
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "hello response")
	})
	svc := enabledService()
	p := env.start(t, svc, true)

	reqItem, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/page", nil))
	respItem := waitResponsePaused(t, svc)
	if respItem.Stage != stageResponse || respItem.StatusCode != 200 || respItem.RequestID != reqItem.ID {
		t.Errorf("summary %+v, want a response item for status 200 from request %d", respItem, reqItem.ID)
	}
	if respItem.Method != "GET" || respItem.Path != "/page" || respItem.Host != strings.TrimPrefix(target.URL, "http://") {
		t.Errorf("summary %+v", respItem)
	}
	d := pausedResponseDetail(t, svc, respItem.ID)
	if d.Method != "GET" || d.URL != target.URL+"/page" || d.ItemID != respItem.ID {
		t.Errorf("detail %+v", d)
	}
	if !strings.HasPrefix(d.Response.Head, "HTTP/1.1 200 OK\n") || !strings.Contains(d.Response.Head, "X-Target: yes") {
		t.Errorf("head:\n%s", d.Response.Head)
	}
	if got := decodeB64(t, d.Response.Body); string(got) != "hello response" {
		t.Errorf("body %q", got)
	}
	if d.BodyIncomplete || d.BodyReadOnly {
		t.Errorf("incomplete %v, read-only %v", d.BodyIncomplete, d.BodyReadOnly)
	}

	// The two getters are stage-safe: each answers gone for the other stage.
	if res := svc.GetPaused(respItem.ID); res.Error == nil || res.Error.Kind != errKindGone {
		t.Errorf("GetPaused(response item): %+v", res.Error)
	}
	if res := svc.GetPausedResponse(reqItem.ID); res.Error == nil || res.Error.Kind != errKindGone {
		t.Errorf("GetPausedResponse(request item): %+v", res.Error)
	}

	forwardResponseUnchanged(t, svc, respItem.ID)
	r := icWait(t, done)
	if r.resp.StatusCode != 200 || r.resp.Header.Get("X-Target") != "yes" || r.body != "hello response" {
		t.Errorf("client got %d %q %q", r.resp.StatusCode, r.resp.Header.Get("X-Target"), r.body)
	}
	c := svc.ListPaused().Counts
	if c.ResponsesForwarded != 1 || c.ResponsesEdited != 0 || c.Forwarded != 1 || c.Paused != 0 {
		t.Errorf("counts %+v", c)
	}
	rows := waitRows(t, p.store, 1)
	if rows[0].responseEdited || rows[0].requestEdited {
		t.Errorf("History flags: responseEdited %v, requestEdited %v", rows[0].responseEdited, rows[0].requestEdited)
	}
	if rows[0].status == nil || *rows[0].status != 200 {
		t.Errorf("History status %v", rows[0].status)
	}
}

func TestResponsePauseEdited(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Orig", "one")
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "original response body")
	})
	svc := enabledService()
	p := env.start(t, svc, true)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/edit", nil))
	respItem := waitResponsePaused(t, svc)
	d := pausedResponseDetail(t, svc, respItem.ID)

	// The view's layout: status line first, headers sorted by name, and the
	// Content-Length of the body shown.
	lines := strings.Split(d.Response.Head, "\n")
	if lines[0] != "HTTP/1.1 200 OK" {
		t.Errorf("first line %q", lines[0])
	}
	if want := fmt.Sprintf("Content-Length: %d", len("original response body")); !strings.Contains(d.Response.Head, want) {
		t.Errorf("head lacks %q:\n%s", want, d.Response.Head)
	}
	names := make([]string, 0, len(lines)-1)
	for _, line := range lines[1:] {
		name, _, _ := strings.Cut(line, ":")
		names = append(names, name)
	}
	if !slices.IsSorted(names) {
		t.Errorf("headers not sorted: %v", names)
	}

	head := strings.Replace(d.Response.Head, "HTTP/1.1 200 OK", "HTTP/1.1 201 Created", 1)
	head = strings.Replace(head, "X-Orig: one", "X-Orig: two", 1)
	body := base64.StdEncoding.EncodeToString([]byte("edited response body"))
	res := svc.ForwardResponse(respItem.ID, head, body)
	if res.Error != nil || !res.Edited {
		t.Fatalf("ForwardResponse: %+v", res)
	}
	r := icWait(t, done)
	if r.resp.StatusCode != 201 || r.resp.Header.Get("X-Orig") != "two" || r.body != "edited response body" {
		t.Errorf("client got %d %q %q", r.resp.StatusCode, r.resp.Header.Get("X-Orig"), r.body)
	}
	if c := svc.ListPaused().Counts; c.ResponsesEdited != 1 || c.ResponsesForwarded != 0 {
		t.Errorf("counts %+v", c)
	}
	rows := waitRows(t, p.store, 1)
	if !rows[0].responseEdited || rows[0].requestEdited {
		t.Errorf("History flags: responseEdited %v, requestEdited %v", rows[0].responseEdited, rows[0].requestEdited)
	}
	if rows[0].status == nil || *rows[0].status != 201 {
		t.Errorf("History status %v", rows[0].status)
	}
	full, err := p.store.get(rows[0].id)
	if err != nil {
		t.Fatal(err)
	}
	if string(full.respBody) != "edited response body" {
		t.Errorf("History response body %q", full.respBody)
	}
}

func TestResponseDrop(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "website body")
	})
	svc := enabledService()
	p := env.start(t, svc, true)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/drop", nil))
	respItem := waitResponsePaused(t, svc)
	if res := svc.DropResponse(respItem.ID); res.Error != nil {
		t.Fatalf("DropResponse: %+v", res.Error)
	}
	r := icWait(t, done)
	checkResponseDrop(t, r, generatedResponseDropped)
	if !strings.Contains(r.body, "ProxyForge dropped this response in Intercept") || !strings.Contains(r.body, "GET "+target.URL+"/drop") {
		t.Errorf("body %q", r.body)
	}
	if c := svc.ListPaused().Counts; c.ResponsesDropped != 1 {
		t.Errorf("counts %+v", c)
	}
	// A dropped response IS recorded (the request reached the website), unlike a
	// dropped request: see TestNoHistoryForDroppedItems.
	rows := waitRows(t, p.store, 1)
	if rows[0].status == nil || *rows[0].status != 502 {
		t.Errorf("History status %v, want 502", rows[0].status)
	}
	full, err := p.store.get(rows[0].id)
	if err != nil {
		t.Fatal(err)
	}
	// The generated header is stored under its exact spelling, as on the wire:
	// Header.Get would canonicalise it away, so read the map directly (as
	// TestDropResponses does).
	if got := full.respHeader[generatedHeader]; len(got) != 1 || got[0] != generatedResponseDropped {
		t.Errorf("History %s = %v", generatedHeader, got)
	}
}

func TestResponseTimerDrops(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "too slow")
	})
	svc := enabledService()
	svc.autoDropIn = func(string) time.Duration { return 50 * time.Millisecond }
	p := env.start(t, svc, false)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/slow", nil))
	waitResponsePaused(t, svc)
	r := icWait(t, done)
	checkResponseDrop(t, r, generatedResponseTimedOut)
	if !strings.Contains(r.body, "auto-drop time") {
		t.Errorf("body %q", r.body)
	}
	if c := svc.ListPaused().Counts; c.ResponsesTimedOut != 1 || c.Paused != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestResponseTooLargePassesThrough(t *testing.T) {
	env := newICEnv(t)
	body := bytes.Repeat([]byte("x"), maxHeldBody+100)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body)
	})
	svc := newInterceptService()
	var mu sync.Mutex
	var events []InterceptChanged
	svc.setNotify(func(c InterceptChanged) { mu.Lock(); events = append(events, c); mu.Unlock() })
	svc.SetEnabled(true)
	p := env.start(t, svc, true)

	reqItem, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/big", nil))
	r := icWait(t, done)
	if r.resp.StatusCode != 200 || r.body != string(body) {
		t.Fatalf("client got %d and %d bytes, want 200 and %d", r.resp.StatusCode, len(r.body), len(body))
	}
	if items := svc.ListPaused().Items; len(items) != 0 {
		t.Errorf("%d items paused, want none", len(items))
	}
	mu.Lock()
	reported := slices.ContainsFunc(events, func(c InterceptChanged) bool {
		return slices.ContainsFunc(c.Resolved, func(res InterceptResolved) bool {
			return res.ID == reqItem.ID && res.Outcome == outcomeResponseNotPaused && strings.Contains(res.Detail, "too large")
		})
	})
	mu.Unlock()
	if !reported {
		t.Error("no response-not-paused event for the request item")
	}
	rows := waitRows(t, p.store, 1)
	if rows[0].respBodySize == nil || *rows[0].respBodySize != int64(len(body)) {
		t.Errorf("History response size %v", rows[0].respBodySize)
	}
}

func TestResponseStreamPassesThrough(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, "data: one\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: two\n\n")
	})
	svc := enabledService()
	p := env.start(t, svc, false)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/events", nil))
	r := icWait(t, done)
	if r.resp.StatusCode != 200 || !strings.Contains(r.body, "data: one") || !strings.Contains(r.body, "data: two") {
		t.Errorf("client got %d %q", r.resp.StatusCode, r.body)
	}
	if items := svc.ListPaused().Items; len(items) != 0 {
		t.Errorf("%d items paused, want none", len(items))
	}
	if c := svc.ListPaused().Counts; c.ResponsesForwarded != 0 || c.ResponsesDropped != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestResponseFirstDecisionWins(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first wins")
	})
	svc := enabledService()
	p := env.start(t, svc, false)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/race", nil))
	respItem := waitResponsePaused(t, svc)
	forwardResponseUnchanged(t, svc, respItem.ID)
	if res := svc.ForwardResponse(respItem.ID, "HTTP/1.1 200 OK", ""); res.Error == nil || res.Error.Kind != errKindGone ||
		!strings.Contains(res.Error.Message, "forwarded to the browser unchanged") {
		t.Errorf("second ForwardResponse: %+v", res.Error)
	}
	if res := svc.DropResponse(respItem.ID); res.Error == nil || res.Error.Kind != errKindGone ||
		!strings.Contains(res.Error.Message, "forwarded to the browser unchanged") {
		t.Errorf("DropResponse after forward: %+v", res.Error)
	}
	if r := icWait(t, done); r.resp.StatusCode != 200 || r.body != "first wins" {
		t.Errorf("client got %d %q", r.resp.StatusCode, r.body)
	}
}

func TestResponseInvalidEditStaysPaused(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "some body")
	})
	svc := enabledService()
	p := env.start(t, svc, false)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/invalid", nil))
	respItem := waitResponsePaused(t, svc)
	d := pausedResponseDetail(t, svc, respItem.ID)

	head1xx := strings.Replace(d.Response.Head, "HTTP/1.1 200 OK", "HTTP/1.1 100 Continue", 1)
	if res := svc.ForwardResponse(respItem.ID, head1xx, d.Response.Body); res.Error == nil || res.Error.Kind != errKindInvalid ||
		!strings.Contains(res.Error.Message, "1xx") {
		t.Errorf("1xx edit: %+v", res.Error)
	}
	head204 := strings.Replace(d.Response.Head, "HTTP/1.1 200 OK", "HTTP/1.1 204 No Content", 1)
	if res := svc.ForwardResponse(respItem.ID, head204, d.Response.Body); res.Error == nil || res.Error.Kind != errKindInvalid ||
		!strings.Contains(res.Error.Message, "can't have a body") {
		t.Errorf("204 edit: %+v", res.Error)
	}
	still := pausedResponseDetail(t, svc, respItem.ID)
	if still.Deadline != respItem.Deadline {
		t.Errorf("deadline moved: %s, was %s", still.Deadline, respItem.Deadline)
	}
	forwardResponseUnchanged(t, svc, respItem.ID)
	if r := icWait(t, done); r.resp.StatusCode != 200 || r.body != "some body" {
		t.Errorf("client got %d %q", r.resp.StatusCode, r.body)
	}
}

func TestTurnOffReleasesResponses(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	})
	svc := enabledService()
	p := env.start(t, svc, false)

	_, doneA := forwardPause(t, p, icRequest(t, "GET", target.URL+"/a", nil))
	waitResponsePaused(t, svc)
	doneB := p.send(icRequest(t, "GET", target.URL+"/b", nil))
	waitPaused(t, svc, 2)

	if n := svc.SetEnabled(false); n != 2 {
		t.Fatalf("SetEnabled(false) released %d, want 2", n)
	}
	if r := icWait(t, doneA); r.resp.StatusCode != 200 || r.body != "ok" {
		t.Errorf("response exchange: %d %q", r.resp.StatusCode, r.body)
	}
	if r := icWait(t, doneB); r.resp.StatusCode != 200 {
		t.Errorf("request exchange: %d", r.resp.StatusCode)
	}
	c := svc.ListPaused().Counts
	// Forwarded 2: A's request (ForwardPauseResponse) and B's (turned off).
	if c.ResponsesForwarded != 1 || c.Forwarded != 2 || c.Paused != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestShutdownReleasesResponses(t *testing.T) {
	env := newICEnv(t)
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	})
	svc := enabledService()
	p := env.start(t, svc, false)

	_, doneA := forwardPause(t, p, icRequest(t, "GET", target.URL+"/a", nil))
	waitResponsePaused(t, svc)
	doneB := p.send(icRequest(t, "GET", target.URL+"/b", nil))
	waitPaused(t, svc, 2)

	if err := svc.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}
	checkResponseDrop(t, icWait(t, doneA), generatedResponseShutdown)
	checkDrop(t, icWait(t, doneB), generatedInterceptShutdown)
	c := svc.ListPaused().Counts
	if c.ResponsesDropped != 1 || c.Dropped != 1 || c.Paused != 0 {
		t.Errorf("counts %+v", c)
	}
}

func TestResponsePauseHTTPS(t *testing.T) {
	env := newICEnv(t)
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Target", "secure")
		io.WriteString(w, "secure ok")
	}))
	t.Cleanup(target.Close)
	svc := enabledService()
	p := env.start(t, svc, false)

	conn := p.dialTunnel(t, env, target.URL)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	host := strings.TrimPrefix(target.URL, "https://")
	write := func(path string) {
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\n\r\n", path, host)
	}
	read := func() (*http.Response, string) {
		resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp, string(body)
	}

	// The full cycle inside the tunnel: pause the request, forward it with
	// pause-response set, pause the response, forward it.
	write("/secure")
	item := waitPaused(t, svc, 1)[0]
	d := pausedDetail(t, svc, item.ID)
	if res := svc.ForwardPauseResponse(item.ID, d.Request.Head, d.Request.Body); res.Error != nil {
		t.Fatalf("ForwardPauseResponse: %+v", res.Error)
	}
	respItem := waitResponsePaused(t, svc)
	forwardResponseUnchanged(t, svc, respItem.ID)
	resp, body := read()
	if resp.StatusCode != 200 || body != "secure ok" || resp.Header.Get("X-Target") != "secure" {
		t.Errorf("tunnel response: %d %q %q", resp.StatusCode, body, resp.Header.Get("X-Target"))
	}

	// A second request in the same tunnel, forwarded plainly: its response is
	// not paused. The mark must not leak from the first request.
	write("/second")
	item = waitPaused(t, svc, 1)[0]
	forwardUnchanged(t, svc, item.ID)
	resp, body = read()
	if resp.StatusCode != 200 || body != "secure ok" {
		t.Errorf("second response: %d %q", resp.StatusCode, body)
	}
	if items := svc.ListPaused().Items; len(items) != 0 {
		t.Errorf("%d items still paused", len(items))
	}
	if c := svc.ListPaused().Counts; c.ResponsesForwarded != 1 {
		t.Errorf("counts %+v", c)
	}
}

func TestResponseEventsCarryNoBodies(t *testing.T) {
	env := newICEnv(t)
	marker := "SECRET-RESPONSE-MARKER-9b2c"
	target := icResponseTarget(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "token="+marker)
	})
	svc := newInterceptService()
	var mu sync.Mutex
	var events []InterceptChanged
	svc.setNotify(func(c InterceptChanged) { mu.Lock(); events = append(events, c); mu.Unlock() })
	svc.SetEnabled(true)
	p := env.start(t, svc, false)

	_, done := forwardPause(t, p, icRequest(t, "GET", target.URL+"/e", nil))
	respItem := waitResponsePaused(t, svc)
	snapJSON, _ := json.Marshal(svc.ListPaused())
	forwardResponseUnchanged(t, svc, respItem.ID)
	if r := icWait(t, done); !strings.Contains(r.body, marker) {
		t.Fatalf("client body %q", r.body)
	}
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	all, _ := json.Marshal(events)
	b64 := base64.StdEncoding.EncodeToString([]byte("token=" + marker))
	for _, data := range [][]byte{snapJSON, all} {
		if bytes.Contains(data, []byte(marker)) || bytes.Contains(data, []byte(b64)) {
			t.Errorf("an event carries response body bytes: %s", data)
		}
	}
}
