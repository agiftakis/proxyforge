package main

import (
	"bytes"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/elazarl/goproxy"
)

// maxStoredBody caps how much of each body is kept, so large downloads don't
// exhaust memory. The client and server still exchange the full body.
const maxStoredBody = 1 << 20 // 1 MB

// captureRoundTripper forwards req and saves it with its response once the
// response body has been relayed, or as soon as the exchange fails. onSaved is
// then called with the new row. Requests go to the website through forward.
//
// It works here rather than in goproxy's OnResponse hook because goproxy drops
// Content-Length from any response whose body a hook replaces.
//
// req is the request as the earlier hooks returned it: for a request edited in
// Intercept, the rebuilt one, which is what goes to the website. Its context
// carries interceptEditedKey; goproxy's ctx.Req, the browser's original, never does.
func captureRoundTripper(store *trafficStore, onSaved func(*exchange), req *http.Request, forward http.RoundTripper) goproxy.RoundTripper {
	edited, _ := req.Context().Value(interceptEditedKey{}).(bool)
	// Set by the response tripper (inside forward) if this exchange's response
	// goes to the browser edited; read when the row is saved, at body close.
	mark, _ := req.Context().Value(interceptResponseMarkKey{}).(*interceptResponseMark)
	e := &exchange{
		timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		method:    req.Method,
		url:       req.URL.String(),
		host:      req.URL.Host,
		// Copied now, as the client sent them: goproxy strips some before forwarding.
		reqHeader:     historyRequestHeader(req.Header),
		requestEdited: edited,
	}

	return goproxy.RoundTripperFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Response, error) {
		var reqBody *bodyRecorder
		if req.Body != nil && req.Body != http.NoBody {
			reqBody = &bodyRecorder{ReadCloser: req.Body}
			req.Body = reqBody
		}

		// resp.size is only meaningful, and so only stored, if respSizeKnown.
		save := func(resp recording, respSizeKnown bool) {
			sent := recording{complete: true}
			if reqBody != nil {
				sent = reqBody.recorded()
			}
			e.reqBody, e.respBody = sent.body, resp.body
			e.reqBodySize = sent.size
			e.responseEdited = mark != nil && mark.edited.Load()
			if respSizeKnown {
				e.respBodySize = &resp.size
			}
			e.aborted = !sent.complete || !resp.complete
			e.truncated = !e.aborted && (sent.capped || resp.capped)
			if err := store.save(e); err != nil {
				log.Printf("traffic not saved for %s %s: %v", e.method, e.url, err)
				return
			}
			onSaved(e)
		}

		resp, err := forward.RoundTrip(req)
		if err != nil {
			save(recording{complete: false}, false)
			return nil, err
		}
		e.status = &resp.StatusCode
		e.respHeader = resp.Header.Clone()

		// With no finite body to wait for, save the row now. After a 101 the body is
		// the raw upgraded connection (e.g. WebSocket), which goproxy needs unwrapped.
		if resp.StatusCode == http.StatusSwitchingProtocols || isEventStream(resp) {
			save(recording{complete: true}, false)
			return resp, nil
		}
		if resp.Body == http.NoBody {
			save(recording{complete: true}, true)
			return resp, nil
		}
		resp.Body = &bodyRecorder{ReadCloser: resp.Body, onClose: func(r recording) { save(r, true) }}
		return resp, nil
	})
}

// historyRequestHeader copies request headers for History. A User-Agent whose
// only value is empty is left out: Go never sends an empty User-Agent (an empty
// value is how a request asks for none), so the website never received one.
func historyRequestHeader(h http.Header) http.Header {
	out := h.Clone()
	if ua := out["User-Agent"]; len(ua) == 1 && ua[0] == "" {
		delete(out, "User-Agent")
	}
	return out
}

// isEventStream reports whether resp is an open-ended stream of server-sent events.
func isEventStream(resp *http.Response) bool {
	mediaType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(mediaType), "text/event-stream")
}

// recording is what was captured of a body.
type recording struct {
	body     []byte
	size     int64 // bytes transferred, including any not kept in body
	capped   bool  // the body went past maxStoredBody
	complete bool  // the body was read to its end
}

// bodyRecorder keeps a copy of the start of a body as it streams through.
type bodyRecorder struct {
	io.ReadCloser
	onClose func(recording) // optional, called once

	closeOnce sync.Once
	mu        sync.Mutex // the transport may still be sending a request body when its response arrives
	buf       bytes.Buffer
	size      int64 // bytes read so far, not just those kept in buf
	eof       bool
}

func (b *bodyRecorder) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.size += int64(n)
	b.buf.Write(p[:min(n, maxStoredBody-b.buf.Len())])
	b.eof = b.eof || err == io.EOF
	return n, err
}

func (b *bodyRecorder) Close() error {
	err := b.ReadCloser.Close()
	if b.onClose != nil {
		b.closeOnce.Do(func() { b.onClose(b.recorded()) })
	}
	return err
}

func (b *bodyRecorder) recorded() recording {
	b.mu.Lock()
	defer b.mu.Unlock()
	return recording{
		body:     bytes.Clone(b.buf.Bytes()),
		size:     b.size,
		capped:   b.size > int64(b.buf.Len()),
		complete: b.eof,
	}
}
