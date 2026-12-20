package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Values of the generatedHeader on the responses Intercept makes itself when a
// paused response does not reach the browser.
const (
	generatedResponseDropped  = "intercept-response-dropped"
	generatedResponseTimedOut = "intercept-response-timed-out"
	generatedResponseShutdown = "intercept-response-shutdown"
)

// holdResponseBody reads all of resp's body if it is 1 MiB or less, otherwise
// the first 1 MiB and one byte more — holdBody's rule, for responses. It does
// not change resp. A response is paused only once its whole body has arrived:
// an edited prefix can't be spliced into an unread remainder.
//
// The read has holdBody's documented limit: no helper goroutine, no deadline. A
// website that stalls mid-body holds up only its own exchange, and the response
// does not appear in the queue until its body has arrived.
//
// On an error, what was read is returned with it, so the response can carry on
// with the same bytes and fail the same way it would have with Intercept off.
func holdResponseBody(resp *http.Response) (heldBody, error) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return heldBody{complete: true}, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxHeldBody+1))
	return heldBody{data: data, complete: err == nil && len(data) <= maxHeldBody}, err
}

// interceptResponseView rebuilds a held response for display, the response
// sibling of interceptView: the same body decoding as rebuildCore, over a
// status line and headers instead of a request line.
func interceptResponseView(resp *http.Response, held heldBody) RawResponse {
	raw := RawResponse{
		StatusCode:       resp.StatusCode,
		ResponseBodySize: int64(len(held.data)),
		StoredBodySize:   int64(len(held.data)),
		Notes:            []string{},
	}

	body := held.data
	contentEncoding := strings.Join(resp.Header.Values("Content-Encoding"), ", ")
	raw.Compressed = !isIdentityCoding(contentEncoding)
	if raw.Compressed && len(body) > 0 {
		decoded, notes, ok := decompress(contentEncoding, body)
		if ok {
			// A note from a successful decompression means data is missing.
			if len(notes) > 0 {
				raw.Incomplete = true
				raw.Notes = append(raw.Notes, notes...)
			}
			body = decoded
		} else {
			raw.Notes = append(raw.Notes, notes...)
			body = nil // can't decode: keep the held bytes as binary
		}
	}

	switch {
	case body != nil && isEditableText(body, raw.Incomplete):
		body = trimPartialRune(body, raw.Incomplete)
		raw.LineBreaks = lineBreakStyle(body)
		raw.ContentEncodingRemoved = raw.Compressed && len(held.data) > 0
	case len(held.data) == 0:
		body = nil
		raw.LineBreaks = lineBreaksNone
	default:
		// Binary bodies are shown exactly as held, still compressed if they were.
		raw.Binary = true
		body = held.data
		raw.BodyEncoding = contentEncoding
	}
	raw.Body = base64.StdEncoding.EncodeToString(body)
	if raw.ContentEncodingRemoved {
		raw.Notes = append(raw.Notes, fmt.Sprintf(
			"The body was decompressed from %s for editing. It will be sent uncompressed, so the Content-Encoding header was removed.",
			contentEncoding))
	}
	if slices.Contains(resp.TransferEncoding, "chunked") {
		raw.Notes = append(raw.Notes,
			"The response arrived in chunks (Transfer-Encoding: chunked). Sent on, it will carry a Content-Length instead; the body bytes are the same.")
	}
	if len(resp.Trailer) > 0 {
		names := slices.Sorted(maps.Keys(resp.Trailer))
		raw.Notes = append(raw.Notes, fmt.Sprintf(
			"The response ended with trailers (%s). Trailers aren't carried through a pause, so they won't reach the browser.",
			strings.Join(names, ", ")))
	}

	var head strings.Builder
	status := resp.Status
	if status == "" {
		status = strings.TrimSpace(fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode)))
	}
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	fmt.Fprintf(&head, "%s %s\n", proto, status)
	// The Content-Length line: the length as received, or the decoded length if
	// the body was decompressed for display. Several conflicting lengths are
	// dropped; sending sets the right one. A chunked response has none.
	lengths := resp.Header.Values("Content-Length")
	writeLength := ""
	switch {
	case raw.ContentEncodingRemoved:
		writeLength = strconv.Itoa(len(body))
	case len(lengths) == 1:
		writeLength = lengths[0]
	case len(lengths) == 0 && resp.ContentLength >= 0:
		writeLength = strconv.FormatInt(resp.ContentLength, 10)
	}
	names := slices.Sorted(maps.Keys(resp.Header))
	if writeLength != "" && !slices.Contains(names, "Content-Length") {
		names = append(names, "Content-Length")
		slices.Sort(names)
	}
	for _, name := range names {
		switch {
		case name == "Content-Length":
			fmt.Fprintf(&head, "Content-Length: %s\n", writeLength)
		case strings.EqualFold(name, "Content-Encoding") && raw.ContentEncodingRemoved:
			continue
		default:
			for _, value := range resp.Header[name] {
				fmt.Fprintf(&head, "%s: %s\n", name, value)
			}
		}
	}
	raw.Head = strings.TrimSuffix(head.String(), "\n")
	return raw
}

// responsePauseTripper wraps the forwarder inside captureRoundTripper: a
// response to a request forwarded with pause-response set is held here, before
// capture sees it, so History records the response the browser actually got.
// It is deliberately not a goproxy OnResponse hook (see capture.go).
type responsePauseTripper struct {
	svc *InterceptService
	up  http.RoundTripper
}

// responsePauseTripper returns up wrapped so marked responses pause. With no
// service it returns up itself.
func newResponsePauseTripper(svc *InterceptService, up http.RoundTripper) http.RoundTripper {
	if svc == nil {
		return up
	}
	return &responsePauseTripper{svc: svc, up: up}
}

func (t *responsePauseTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	mark, _ := req.Context().Value(interceptResponseMarkKey{}).(*interceptResponseMark)
	if mark == nil {
		return t.up.RoundTrip(req)
	}
	resp, err := t.up.RoundTrip(req)
	if err != nil {
		// No response to pause: the exchange fails exactly as it does today.
		return nil, err
	}

	// Responses that can't be held go straight through, with a notice. A fetched
	// response is never dropped for a bookkeeping reason.
	switch {
	case resp.StatusCode == http.StatusSwitchingProtocols:
		t.svc.responseNotPaused(mark.itemID, "it switches protocols")
		return resp, nil
	case isEventStream(resp):
		t.svc.responseNotPaused(mark.itemID, "it is an open-ended event stream")
		return resp, nil
	case req.Method != http.MethodHead && resp.ContentLength > maxHeldBody:
		// Known to be over the cap: skip the read entirely. (A HEAD response's
		// Content-Length describes a body it doesn't carry, so it never counts.)
		t.svc.responseNotPaused(mark.itemID, "it was too large to hold")
		return resp, nil
	}

	held, err := holdResponseBody(resp)
	if err != nil {
		// The body didn't arrive: carry on exactly as with Intercept off.
		return restoreResponseBody(resp, held), nil
	}
	if !held.complete {
		t.svc.responseNotPaused(mark.itemID, "it was too large to hold")
		return restoreResponseBody(resp, held), nil
	}
	resp.Body.Close()

	item, action := t.svc.pauseResponse(mark, req, resp, held)
	switch action {
	case pauseResponseShutdown:
		return interceptResponseDropResponse(req, generatedResponseShutdown), nil
	case pauseResponseFull:
		resp.Body = io.NopCloser(bytes.NewReader(held.data))
		return resp, nil
	}

	d := <-item.decision
	if d.response != nil {
		mark.edited.Store(true)
		return d.response, nil
	}
	switch d.outcome {
	case outcomeResponseForwarded, outcomeResponseForwardedAll, outcomeResponseForwardedTurnedOff:
		return releaseResponse(resp, held), nil
	}
	return interceptResponseDropResponse(req, responseDropValue(d.outcome)), nil
}

// restoreResponseBody puts a partly read response body back together: the held
// prefix, then the rest of the original stream, with ContentLength and
// TransferEncoding exactly as received.
func restoreResponseBody(resp *http.Response, held heldBody) *http.Response {
	resp.Body = &restoredBody{
		Reader: io.MultiReader(bytes.NewReader(held.data), resp.Body),
		orig:   resp.Body,
	}
	return resp
}

// releaseResponse returns a held response for delivery, its body re-supplied
// from the held bytes. A response that arrived chunked comes back with a
// Content-Length, since the whole body is now in memory; the bytes are
// identical. Trailers are not carried through a pause (see the view's notes).
func releaseResponse(resp *http.Response, held heldBody) *http.Response {
	resp.Body = io.NopCloser(bytes.NewReader(held.data))
	if slices.Contains(resp.TransferEncoding, "chunked") {
		resp.TransferEncoding = nil
		resp.ContentLength = int64(len(held.data))
	}
	resp.Trailer = nil
	return resp
}

// responseDropValue is the generatedHeader value for a dropping response outcome.
func responseDropValue(outcome string) string {
	switch outcome {
	case outcomeResponseTimedOut:
		return generatedResponseTimedOut
	case outcomeResponseShutdown:
		return generatedResponseShutdown
	}
	return generatedResponseDropped
}

// interceptResponseDropResponse is the plain-text 502 sent to the browser in
// place of a response Intercept did not send on. Unlike a dropped request, it
// is recorded in History: the request did reach the website. value is the
// generatedHeader value.
func interceptResponseDropResponse(req *http.Request, value string) *http.Response {
	what := fmt.Sprintf("%s %s", req.Method, req.URL)
	var reason string
	switch value {
	case generatedResponseTimedOut:
		reason = "ProxyForge dropped this response because it stayed paused in Intercept until its auto-drop time ran out"
	case generatedResponseShutdown:
		reason = "ProxyForge dropped this response because ProxyForge was closing while Intercept was holding it"
	default:
		reason = "ProxyForge dropped this response in Intercept before the browser received it"
	}
	body := fmt.Sprintf(
		"%s:\n\n%s\n\nThe website's response never reached the browser.\n\n"+
			"This response was generated by ProxyForge, not by the website.\n",
		reason, what)
	header := http.Header{}
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	// Set directly, not with Set, so the name keeps its exact spelling on the wire
	// and in History.
	header[generatedHeader] = []string{value}
	return &http.Response{
		Status:        "502 Bad Gateway",
		StatusCode:    http.StatusBadGateway,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        header,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
