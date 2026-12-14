package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// --- Edit kit ----------------------------------------------------------------

var b64 = base64.StdEncoding.EncodeToString

// setHeadLine replaces the value of the first header line named name (ignoring
// case), or adds the line at the end if there is none.
func setHeadLine(head, name, value string) string {
	lines := strings.Split(head, "\n")
	for i, line := range lines[1:] {
		if n, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(n, name) {
			lines[i+1] = name + ": " + value
			return strings.Join(lines, "\n")
		}
	}
	return head + "\n" + name + ": " + value
}

// dropHeadLines removes every header line named name (ignoring case).
func dropHeadLines(head, name string) string {
	lines := strings.Split(head, "\n")
	out := lines[:1]
	for _, line := range lines[1:] {
		if n, _, ok := strings.Cut(line, ":"); ok && strings.EqualFold(n, name) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

// setRequestLine replaces the request line.
func setRequestLine(head, line string) string {
	_, rest, _ := strings.Cut(head, "\n")
	return line + "\n" + rest
}

// pauseOne sends req through the proxy and waits until it is paused.
func pauseOne(t *testing.T, p *icProxy, req *http.Request) (<-chan icResult, int64, *InterceptDetail) {
	t.Helper()
	done := p.send(req)
	id := waitPaused(t, p.svc, 1)[0].ID
	return done, id, pausedDetail(t, p.svc, id)
}

// mustForwardEdited forwards a submission that must be accepted as an edit.
func mustForwardEdited(t *testing.T, svc *InterceptService, id int64, head, body string) *ForwardResult {
	t.Helper()
	res := svc.Forward(id, head, body)
	if res.Error != nil {
		t.Fatalf("Forward(%d): %s: %s", id, res.Error.Kind, res.Error.Message)
	}
	if !res.Edited {
		t.Fatalf("Forward(%d) was not treated as an edit: %+v", id, res)
	}
	return res
}

// mustRefuse forwards a submission that must be refused as invalid.
func mustRefuse(t *testing.T, svc *InterceptService, id int64, head, body, want string) {
	t.Helper()
	res := svc.Forward(id, head, body)
	if res.Error == nil || res.Error.Kind != errKindInvalid || !strings.Contains(res.Error.Message, want) {
		t.Errorf("head:\n%s\nresult %+v, want invalid containing %q", head, res.Error, want)
		return
	}
	t.Logf("refused: %s", res.Error.Message)
}

func hasNote(res *ForwardResult, fragment string) bool {
	return slices.ContainsFunc(res.Notes, func(n string) bool { return strings.Contains(n, fragment) })
}

// rawHeadLines returns the values of the header lines named name exactly as
// received (case-insensitive name match).
func rawHeadLines(raw []byte, name string) []string {
	head, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	return headerLines(string(head), name)
}

// --- Editing ------------------------------------------------------------------

func TestEditHeaderAndBody(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, true)
			req := icRequest(t, "POST", tg.url+"/form", []byte("a=1"))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			done, id, d := pauseOne(t, p, req)

			newBody := []byte("a=2&b=three")
			head := setHeadLine(d.Request.Head, "X-Edited", "yes")
			head = setHeadLine(head, "Content-Length", fmt.Sprint(len(newBody)))
			res := mustForwardEdited(t, svc, id, head, b64(newBody))
			if res.ContentLengthIgnored || res.HostMismatch || res.HostGenerated || res.SentChunked || res.EncodingMismatch {
				t.Errorf("result %+v", res)
			}
			if r := icWait(t, done); r.resp.StatusCode != 200 || r.body != "ok" {
				t.Fatalf("client got %d %q", r.resp.StatusCode, r.body)
			}
			h := tg.next(t)
			if h.header.Get("X-Edited") != "yes" || !bytes.Equal(h.body, newBody) || h.length != int64(len(newBody)) || h.chunked {
				t.Errorf("website: %v %q length %d chunked %v", h.header, h.body, h.length, h.chunked)
			}
			if got := rawHeadLines(h.raw, "Content-Length"); len(got) != 1 || got[0] != fmt.Sprint(len(newBody)) {
				t.Errorf("Content-Length lines %q in %q", got, h.raw)
			}

			rows := waitRows(t, p.store, 1)
			if !rows[0].requestEdited {
				t.Error("History row is not marked edited")
			}
			full, err := p.store.get(rows[0].id)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(full.reqBody, newBody) || full.reqBodySize != int64(len(newBody)) || full.reqHeader.Get("X-Edited") != "yes" {
				t.Errorf("History: body %q size %d headers %v", full.reqBody, full.reqBodySize, full.reqHeader)
			}
			shown, err := rebuildRequest(full)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(shown.Head, "POST /form HTTP/1.1\n") || !strings.Contains(shown.Head, "\nX-Edited: yes") {
				t.Errorf("History head:\n%s", shown.Head)
			}

			svc.mu.Lock()
			outcome := svc.resolved[id]
			svc.mu.Unlock()
			if outcome != outcomeForwardedEdited {
				t.Errorf("outcome %q", outcome)
			}
			if c := svc.ListPaused().Counts; c.Edited != 1 || c.Forwarded != 0 || c.Paused != 0 {
				t.Errorf("counts %+v", c)
			}
			if res := svc.Drop(id); res.Error == nil || !strings.Contains(res.Error.Message, "forwarded with your edits") {
				t.Errorf("Drop after editing: %+v", res.Error)
			}
		})
	}
}

func TestEditHeadOnlyKeepsBodyBytes(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	body := []byte("one\r\ntwo\nthree\rfour\r\n")
	done, id, d := pauseOne(t, p, icRequest(t, "POST", tg.url+"/mixed", body))
	if d.BodyReadOnly || d.Request.LineBreaks != lineBreaksMixed {
		t.Fatalf("read-only %v line breaks %q", d.BodyReadOnly, d.Request.LineBreaks)
	}
	// The text box turns every line break into LF.
	asTyped := b64([]byte("one\ntwo\nthree\nfour\n"))
	mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "X-Head", "changed"), asTyped)
	icWait(t, done)
	h := tg.next(t)
	if !bytes.Equal(h.body, body) || h.header.Get("X-Head") != "changed" || h.length != int64(len(body)) {
		t.Errorf("website received %q (length %d), headers %v", h.body, h.length, h.header)
	}
}

func TestEditHeadOnlyDecodedBody(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	text := []byte("hello\r\nworld\r\n")
	req := icRequest(t, "POST", tg.url+"/gz", gzipBytes(t, text))
	req.Header.Set("Content-Encoding", "gzip")
	done, id, d := pauseOne(t, p, req)
	if !d.Request.ContentEncodingRemoved || d.BodyReadOnly {
		t.Fatalf("not decoded for editing: %+v", d.Request)
	}
	res := mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "X-Head", "1"), b64([]byte("hello\nworld\n")))
	if res.EncodingMismatch {
		t.Errorf("result %+v", res)
	}
	icWait(t, done)
	h := tg.next(t)
	if !bytes.Equal(h.body, text) || h.header.Get("Content-Encoding") != "" || h.length != int64(len(text)) {
		t.Errorf("website received %q (length %d), Content-Encoding %q", h.body, h.length, h.header.Get("Content-Encoding"))
	}
}

func TestEditDecodedBodyChanged(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	req := icRequest(t, "POST", tg.url+"/gz", gzipBytes(t, []byte("original text")))
	req.Header.Set("Content-Encoding", "gzip")
	done, id, d := pauseOne(t, p, req)
	edited := []byte("changed text, longer than before")
	head := setHeadLine(d.Request.Head, "Content-Length", fmt.Sprint(len(edited)))
	res := mustForwardEdited(t, svc, id, head, b64(edited))
	if res.EncodingMismatch || res.ContentLengthIgnored {
		t.Errorf("result %+v", res)
	}
	icWait(t, done)
	h := tg.next(t)
	if !bytes.Equal(h.body, edited) || h.header.Get("Content-Encoding") != "" || h.length != int64(len(edited)) {
		t.Errorf("website received %q (length %d), Content-Encoding %q", h.body, h.length, h.header.Get("Content-Encoding"))
	}
}

func TestEditLineBreakRule(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	cases := []struct {
		name, style   string
		original, typ string
		want          string
	}{
		{"crlf", lineBreaksCRLF, "a\r\nb\r\n", "a\r\nb\nc\n\n", "a\r\nb\r\nc\r\n\r\n"},
		{"lf", lineBreaksLF, "a\nb\n", "a\nb\nc\n", "a\nb\nc\n"},
	}
	for _, c := range cases {
		done, id, d := pauseOne(t, p, icRequest(t, "POST", tg.url+"/"+c.name, []byte(c.original)))
		if d.Request.LineBreaks != c.style {
			t.Fatalf("%s: line breaks %q", c.name, d.Request.LineBreaks)
		}
		mustForwardEdited(t, svc, id, d.Request.Head, b64([]byte(c.typ)))
		icWait(t, done)
		if h := tg.next(t); string(h.body) != c.want {
			t.Errorf("%s: website received %q, want %q", c.name, h.body, c.want)
		}
	}
}

func TestEditInvalidHeadStaysPaused(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, true)

	done := p.send(icRequest(t, "POST", tg.url+"/form", []byte("x=1")))
	item := waitPaused(t, svc, 1)[0]
	d := pausedDetail(t, svc, item.ID)
	head := d.Request.Head

	cases := []struct{ name, head, want string }{
		{"bad request line", setRequestLine(head, "POST /form"), "request line"},
		{"bad header name", head + "\nBad Name: x", `"Bad Name" is not a valid header name`},
		{"blank line", head + "\n\nX-After: 1", "is blank"},
		{"duplicate Host", head + "\nHost: other.test", "second Host line"},
		{"control character", head + "\nX-Ctl: a\x01b", "contains a control character"},
		{"invalid Host", setHeadLine(head, "Host", "exa mple.test"), "is not a Host value"},
		{"invalid method", setRequestLine(head, "PO(ST /form HTTP/1.1"), "not a valid HTTP method"},
		{"HTTP/1.0", setRequestLine(head, "POST /form HTTP/1.0"), "Intercept sends HTTP/1.1"},
		{"HTTP/2", setRequestLine(head, "POST /form HTTP/2"), "Intercept sends HTTP/1.1"},
		{"fragment", setRequestLine(head, "POST /form#top HTTP/1.1"), `contains "#"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { mustRefuse(t, svc, item.ID, c.head, d.Request.Body, c.want) })
	}
	for _, c := range cases[1:6] {
		if res := svc.Forward(item.ID, c.head, d.Request.Body); res.Error != nil && !strings.Contains(res.Error.Message, "Line ") {
			t.Errorf("%s: the message doesn't name the line: %q", c.name, res.Error.Message)
		}
	}

	still := svc.ListPaused()
	if len(still.Items) != 1 || still.Items[0].ID != item.ID || still.Items[0].Deadline != item.Deadline {
		t.Fatalf("after refused edits: %+v, want %+v", still.Items, item)
	}
	if still.Counts.Edited != 0 || still.Counts.Forwarded != 0 {
		t.Errorf("counts %+v", still.Counts)
	}
	tg.none(t, 100*time.Millisecond)
	if rows := icRows(t, p.store); len(rows) != 0 {
		t.Errorf("%d History rows", len(rows))
	}

	forwardUnchanged(t, svc, item.ID)
	icWait(t, done)
	tg.next(t)
}

func TestEditRejectsAbsoluteFormAndConnect(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/x", nil))
	host := strings.TrimPrefix(tg.url, "http://")
	for _, line := range []string{
		"GET http://other.test/x HTTP/1.1",
		"GET " + tg.url + "/x HTTP/1.1", // even the same destination, written absolute
		"GET other.test:80 HTTP/1.1",
		"CONNECT " + host + " HTTP/1.1",
		"CONNECT /x HTTP/1.1",
		"connect /x HTTP/1.1",
	} {
		mustRefuse(t, svc, id, setRequestLine(d.Request.Head, line), d.Request.Body, "Repeater")
	}
	if n := len(svc.ListPaused().Items); n != 1 {
		t.Fatalf("%d paused", n)
	}
	tg.none(t, 50*time.Millisecond)
	forwardUnchanged(t, svc, id)
	icWait(t, done)
	tg.next(t)
}

func TestEditRejectsHeadChange(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	for _, c := range []struct{ from, to string }{{"GET", "HEAD"}, {"HEAD", "GET"}, {"HEAD", "head"}} {
		// A proxy per case: the test website answers HEAD with a body too, which
		// must not reach a reused connection.
		svc := enabledService()
		p := env.start(t, svc, false)
		done, id, d := pauseOne(t, p, icRequest(t, c.from, tg.url+"/h", nil))
		mustRefuse(t, svc, id, setRequestLine(d.Request.Head, c.to+" /h HTTP/1.1"), d.Request.Body, "Use Repeater")
		tg.none(t, 50*time.Millisecond)
		forwardUnchanged(t, svc, id)
		icWait(t, done)
		if h := tg.next(t); h.method != c.from {
			t.Errorf("%s→%s: website received %s", c.from, c.to, h.method)
		}
	}
}

func TestEditLowercaseHeadIsNotHead(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/lower", nil))
	res := mustForwardEdited(t, svc, id, setRequestLine(d.Request.Head, "head /lower HTTP/1.1"), d.Request.Body)
	if !hasNote(res, `Methods are case-sensitive: "head" is not HEAD, and most websites won't treat it as HEAD.`) {
		t.Errorf("notes %q", res.Notes)
	}
	if r := icWait(t, done); r.resp.StatusCode != 200 || r.body != "ok" {
		t.Errorf("client got %d %q", r.resp.StatusCode, r.body)
	}
	if h := tg.next(t); h.method != "head" || !bytes.HasPrefix(h.raw, []byte("head /lower HTTP/1.1\r\n")) {
		t.Errorf("website received %q", h.raw)
	}
}

func TestEditPathAndQuery(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, true)

			done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/orig?x=1", nil))
			const target = "/new/a%2Fb/path?y=2&z=%20&q"
			mustForwardEdited(t, svc, id, setRequestLine(d.Request.Head, "GET "+target+" HTTP/1.1"), d.Request.Body)
			icWait(t, done)
			if h := tg.next(t); h.path != target || !bytes.HasPrefix(h.raw, []byte("GET "+target+" HTTP/1.1\r\n")) {
				t.Errorf("website received %q", h.raw)
			}
			row := waitRows(t, p.store, 1)[0]
			if row.url != tg.url+target || row.host != strings.TrimPrefix(strings.TrimPrefix(tg.url, "https://"), "http://") || !row.requestEdited {
				t.Errorf("History url %q host %q edited %v", row.url, row.host, row.requestEdited)
			}
		})
	}
}

func TestEditHostMismatch(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, false)

			done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/host", nil))
			res := mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "Host", "other.example:8443"), d.Request.Body)
			if !res.HostMismatch || res.HostGenerated || res.HostHeader != "other.example:8443" {
				t.Errorf("result %+v", res)
			}
			icWait(t, done)
			// The website at the original destination received it, with the Host as typed.
			if h := tg.next(t); !slices.Equal(rawHeadLines(h.raw, "Host"), []string{"other.example:8443"}) {
				t.Errorf("website received %q", h.raw)
			}

			// The destination's own Host line, kept while something else is edited,
			// is not a mismatch.
			done, id, d = pauseOne(t, p, icRequest(t, "GET", tg.url+"/same", nil))
			dest := strings.TrimPrefix(strings.TrimPrefix(tg.url, "https://"), "http://")
			res = mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "X-Other", "1"), d.Request.Body)
			if res.HostMismatch || res.HostGenerated || res.HostHeader != dest {
				t.Errorf("unchanged Host line: %+v", res)
			}
			icWait(t, done)
			tg.next(t)
		})
	}
}

func TestEditHostRemoved(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, false)
			dest := strings.TrimPrefix(strings.TrimPrefix(tg.url, "https://"), "http://")

			done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/nohost", nil))
			res := mustForwardEdited(t, svc, id, dropHeadLines(d.Request.Head, "Host"), d.Request.Body)
			if !res.HostGenerated || res.HostMismatch || res.HostHeader != dest {
				t.Errorf("result %+v, want HostHeader %q", res, dest)
			}
			icWait(t, done)
			if h := tg.next(t); !slices.Equal(rawHeadLines(h.raw, "Host"), []string{dest}) {
				t.Errorf("website received %q", h.raw)
			}
		})
	}
}

func TestEditTypedFramingIgnored(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	body := []byte("abc")
	done, id, d := pauseOne(t, p, icRequest(t, "POST", tg.url+"/framing", body))
	head := setHeadLine(d.Request.Head, "Content-Length", "999")
	head = setHeadLine(head, "Transfer-Encoding", "chunked")
	res := mustForwardEdited(t, svc, id, head, d.Request.Body)
	if !res.ContentLengthIgnored || res.SentChunked || !hasNote(res, "Transfer-Encoding line was ignored") || !hasNote(res, "Content-Length line was ignored") {
		t.Errorf("result %+v", res)
	}
	icWait(t, done)
	h := tg.next(t)
	if h.chunked || h.length != 3 || !bytes.Equal(h.body, body) || len(rawHeadLines(h.raw, "Transfer-Encoding")) != 0 ||
		!slices.Equal(rawHeadLines(h.raw, "Content-Length"), []string{"3"}) {
		t.Errorf("website received %q", h.raw)
	}
}

func TestEditUserAgentRemoved(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, true)

			done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/ua", nil))
			if !strings.Contains(d.Request.Head, "\nUser-Agent: ") {
				t.Fatalf("no User-Agent to remove:\n%s", d.Request.Head)
			}
			res := mustForwardEdited(t, svc, id, dropHeadLines(d.Request.Head, "User-Agent"), d.Request.Body)
			if !hasNote(res, "no User-Agent line") {
				t.Errorf("notes %q", res.Notes)
			}
			icWait(t, done)
			if h := tg.next(t); len(rawHeadLines(h.raw, "User-Agent")) != 0 {
				t.Errorf("website received %q", h.raw)
			}
			full, err := p.store.get(waitRows(t, p.store, 1)[0].id)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := full.reqHeader["User-Agent"]; ok {
				t.Errorf("History headers %v", full.reqHeader)
			}
		})
	}
}

func TestEditTrailerNotSentOrRecorded(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, true)

			done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/trailer", nil))
			res := mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "Trailer", "X-Sum"), d.Request.Body)
			if !hasNote(res, "The Trailer line was left out") {
				t.Errorf("notes %q", res.Notes)
			}
			icWait(t, done)
			if h := tg.next(t); len(rawHeadLines(h.raw, "Trailer")) != 0 {
				t.Errorf("website received %q", h.raw)
			}
			full, err := p.store.get(waitRows(t, p.store, 1)[0].id)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := full.reqHeader["Trailer"]; ok || !full.requestEdited {
				t.Errorf("History headers %v, edited %v", full.reqHeader, full.requestEdited)
			}
			shown, err := rebuildRequest(full)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(strings.ToLower(shown.Head), "\ntrailer:") {
				t.Errorf("History head:\n%s", shown.Head)
			}
		})
	}
}

func TestEditSecondUserAgentNotRecorded(t *testing.T) {
	env := newICEnv(t)
	for _, mode := range icModes {
		t.Run(mode.name, func(t *testing.T) {
			tg := newICTarget(t, mode.tls)
			svc := enabledService()
			p := env.start(t, svc, true)

			done, id, d := pauseOne(t, p, icRequest(t, "GET", tg.url+"/two-ua", nil))
			head := setHeadLine(d.Request.Head, "User-Agent", "first-agent/1.0")
			head += "\nUser-Agent: second-agent/2.0"
			res := mustForwardEdited(t, svc, id, head, d.Request.Body)
			if !hasNote(res, "Only the first User-Agent line was sent") {
				t.Errorf("notes %q", res.Notes)
			}
			icWait(t, done)
			if h := tg.next(t); !slices.Equal(rawHeadLines(h.raw, "User-Agent"), []string{"first-agent/1.0"}) {
				t.Errorf("website received %q", h.raw)
			}
			full, err := p.store.get(waitRows(t, p.store, 1)[0].id)
			if err != nil {
				t.Fatal(err)
			}
			if got := full.reqHeader["User-Agent"]; !slices.Equal(got, []string{"first-agent/1.0"}) || !full.requestEdited {
				t.Errorf("History User-Agent %q, edited %v", got, full.requestEdited)
			}
			shown, err := rebuildRequest(full)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(shown.Head, "second-agent") || !strings.Contains(shown.Head, "\nUser-Agent: first-agent/1.0") {
				t.Errorf("History head:\n%s", shown.Head)
			}
		})
	}
}

func TestCaptureOmitsEmptyUserAgent(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	p := env.start(t, newInterceptService(), true) // Intercept off

	conn, err := net.Dial("tcp", p.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET %s/empty-ua HTTP/1.1\r\nHost: %s\r\nUser-Agent:\r\n\r\n", tg.url, strings.TrimPrefix(tg.url, "http://"))
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if h := tg.next(t); len(rawHeadLines(h.raw, "User-Agent")) != 0 {
		t.Errorf("website received %q", h.raw)
	}
	full, err := p.store.get(waitRows(t, p.store, 1)[0].id)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := full.reqHeader["User-Agent"]; ok || full.requestEdited {
		t.Errorf("History headers %v, edited %v", full.reqHeader, full.requestEdited)
	}
}

func TestEditReadOnlyBodies(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	svc := enabledService()
	p := env.start(t, svc, false)

	t.Run("binary", func(t *testing.T) {
		binary := make([]byte, 4096)
		for i := range binary {
			binary[i] = byte(i)
		}
		req := icRequest(t, "POST", tg.url+"/binary", binary)
		req.Header.Set("Content-Encoding", "gzip") // not really gzip, so it can't be decoded
		done, id, d := pauseOne(t, p, req)
		if !d.BodyReadOnly || !d.Request.Binary {
			t.Fatalf("read-only %v binary %v", d.BodyReadOnly, d.Request.Binary)
		}
		res := mustForwardEdited(t, svc, id, dropHeadLines(d.Request.Head, "Content-Encoding"), b64([]byte("ignored")))
		if !res.EncodingMismatch || res.SentChunked || res.ContentLengthIgnored {
			t.Errorf("result %+v", res)
		}
		icWait(t, done)
		if h := tg.next(t); !bytes.Equal(h.body, binary) || h.header.Get("Content-Encoding") != "" {
			t.Errorf("website received %d bytes, Content-Encoding %q", len(h.body), h.header.Get("Content-Encoding"))
		}
	})

	t.Run("over 1 MiB, known length", func(t *testing.T) {
		body := icText(maxHeldBody + 5000)
		done, id, d := pauseOne(t, p, icRequest(t, "POST", tg.url+"/large", body))
		res := mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "Content-Length", "5"), b64([]byte("short")))
		if !res.ContentLengthIgnored || res.SentChunked {
			t.Errorf("result %+v", res)
		}
		icWait(t, done)
		if h := tg.next(t); h.chunked || h.length != int64(len(body)) || !bytes.Equal(h.body, body) {
			t.Errorf("website: chunked %v length %d, %d bytes", h.chunked, h.length, len(h.body))
		}
	})

	t.Run("over 1 MiB, chunked", func(t *testing.T) {
		body := icText(maxHeldBody + maxHeldBody/2)
		done, id, d := pauseOne(t, p, icChunked(icRequest(t, "POST", tg.url+"/chunks", nil), body))
		res := mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "X-Head", "1"), d.Request.Body)
		if !res.SentChunked || res.ContentLengthIgnored || !hasNote(res, "sent in chunks") {
			t.Errorf("result %+v", res)
		}
		icWait(t, done)
		if h := tg.next(t); !h.chunked || h.header.Get("X-Head") != "1" || !bytes.Equal(h.body, body) {
			t.Errorf("website: chunked %v, %d bytes", h.chunked, len(h.body))
		}
	})
}

func TestEditRaceWithTimer(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, false)
	var forwardWins, timerWins int
	defer func() { t.Logf("Forward won %d times, the timer %d times", forwardWins, timerWins) }()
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
		head, body := "POST /race HTTP/1.1", b64([]byte("x=1"))
		if res := svc.GetPaused(id); res.Detail != nil {
			head, body = res.Detail.Request.Head, res.Detail.Request.Body
		}
		res := svc.Forward(id, setHeadLine(head, "X-Race", "edited"), body)

		svc.mu.Lock()
		outcome := svc.resolved[id]
		paused := len(svc.items)
		svc.mu.Unlock()
		c := svc.ListPaused().Counts
		won := res.Error == nil
		if won {
			forwardWins++
		} else {
			timerWins++
		}
		switch {
		case paused != 0 || c.Edited+c.TimedOut != 1:
			t.Fatalf("iteration %d: %d paused, counts %+v", i, paused, c)
		case won && (outcome != outcomeForwardedEdited || !res.Edited):
			t.Fatalf("iteration %d: Forward won but the outcome is %q", i, outcome)
		case !won && (res.Error.Kind != errKindGone || outcome != outcomeTimedOut):
			t.Fatalf("iteration %d: Forward lost with %+v, outcome %q", i, res.Error, outcome)
		}

		r := icWait(t, done)
		if won != (r.resp.StatusCode == 200) {
			t.Fatalf("iteration %d: outcome %s but the client got %d", i, outcome, r.resp.StatusCode)
		}
		if !won {
			checkDrop(t, r, generatedInterceptTimedOut)
		}
		hits := len(tg.hits)
		for range hits {
			if h := <-tg.hits; h.header.Get("X-Race") != "edited" {
				t.Fatalf("iteration %d: website received %q", i, h.raw)
			}
		}
		if want := map[bool]int{true: 1, false: 0}[won]; hits != want {
			t.Fatalf("iteration %d: outcome %s, the website received %d requests", i, outcome, hits)
		}
		p.close()
	}
}

func TestEditedMarkDoesNotLeak(t *testing.T) {
	env := newICEnv(t)
	tg := newICTarget(t, true)
	svc := enabledService()
	p := env.start(t, svc, true)
	conn := p.dialTunnel(t, env, tg.url)
	br := bufio.NewReader(conn)
	host := strings.TrimPrefix(tg.url, "https://")

	roundTrip := func(path string, edit bool) {
		t.Helper()
		fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 1\r\n\r\na", path, host)
		id := waitPaused(t, svc, 1)[0].ID
		if edit {
			d := pausedDetail(t, svc, id)
			mustForwardEdited(t, svc, id, setHeadLine(d.Request.Head, "X-Edited", "1"), d.Request.Body)
		} else {
			forwardUnchanged(t, svc, id)
		}
		conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		io.ReadAll(resp.Body)
		if resp.StatusCode != 200 {
			t.Fatalf("%s: status %d", path, resp.StatusCode)
		}
		if h := tg.next(t); h.path != path || (h.header.Get("X-Edited") == "1") != edit {
			t.Fatalf("website received %q", h.raw)
		}
	}
	roundTrip("/first", true)
	roundTrip("/second", false)

	rows := waitRows(t, p.store, 2) // newest first
	if !strings.HasSuffix(rows[1].url, "/first") || !rows[1].requestEdited {
		t.Errorf("first row %s edited %v", rows[1].url, rows[1].requestEdited)
	}
	if !strings.HasSuffix(rows[0].url, "/second") || rows[0].requestEdited {
		t.Errorf("second row %s edited %v", rows[0].url, rows[0].requestEdited)
	}
}
