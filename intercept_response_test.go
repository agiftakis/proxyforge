package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// --- Response-stage test kit -------------------------------------------------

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
// carries none. No response can be held yet at this step; the mark is inert.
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
