package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/elazarl/goproxy"
)

// Default limits for a Repeater send. RepeaterService fields override them in tests.
const (
	defaultConnectTimeout = 10 * time.Second
	defaultTotalTimeout   = 30 * time.Second
)

// Line-break styles of a text body.
const (
	lineBreaksCRLF  = "crlf"
	lineBreaksLF    = "lf"
	lineBreaksMixed = "mixed"
	lineBreaksNone  = "none"
)

// RepeaterService rebuilds captured requests for editing and sends edited requests
// directly to their target. Nothing it sends is saved: Repeater state lives in the
// frontend's memory only.
type RepeaterService struct {
	store *trafficStore // nil if the database could not be opened

	// Zero means the default.
	connectTimeout time.Duration
	totalTimeout   time.Duration

	mu       sync.Mutex
	inFlight map[string]context.CancelCauseFunc // by send ID
}

// RawRequest is a captured request rebuilt as editable text.
type RawRequest struct {
	ID int64 `json:"id"`
	// Head is the request line and headers, one per line, separated by LF and with
	// no trailing blank line.
	Head string `json:"head"`
	// Body is base64. For a text body it is the decoded text as UTF-8; for a binary
	// body it is the stored bytes exactly as received, still compressed if they were.
	Body string `json:"body"`
	// BodyEncoding is the Content-Encoding the Body bytes are actually in: empty for
	// a text body, the original coding for a compressed binary body. Pass it back
	// unchanged to SendRepeaterRequest.
	BodyEncoding string `json:"bodyEncoding"`

	Method string `json:"method"`
	URL    string `json:"url"`
	Scheme string `json:"scheme"` // http or https
	Host   string `json:"host"`   // without brackets or port
	Port   int    `json:"port"`

	// RequestBodySize is the true size of the original body as transferred.
	RequestBodySize int64 `json:"requestBodySize"`
	// StoredBodySize is how much of it was stored, before any decompression.
	StoredBodySize int64 `json:"storedBodySize"`

	// Incomplete means the stored body is shorter than the original, or could only
	// partly be decompressed, so sending it may not reproduce the original request.
	Incomplete bool `json:"incomplete"`
	// Compressed means the original body had a Content-Encoding.
	Compressed bool `json:"compressed"`
	// Binary means the body can't be edited as text. Its bytes are sent unchanged.
	Binary bool `json:"binary"`
	// ContentEncodingRemoved means the body was decompressed for editing and its
	// Content-Encoding header taken out of Head, as it will be sent uncompressed.
	ContentEncodingRemoved bool `json:"contentEncodingRemoved"`
	// RemovedProxyHeaders names the headers left out because they were addressed
	// to ProxyForge rather than the website, which never received them.
	RemovedProxyHeaders []string `json:"removedProxyHeaders"`
	// LineBreaks is the text body's line-break style: crlf, lf, mixed or none.
	// Empty for a binary body. Pass it back unchanged to SendRepeaterRequest.
	LineBreaks string `json:"lineBreaks"`
	// Notes explains anything about the rebuilt request worth showing the user.
	Notes []string `json:"notes"`
}

// RawResponse is a live response rebuilt as editable text, the response sibling
// of RawRequest: Intercept builds one for a paused response. Its fields mirror
// RawRequest's, with the same meanings, so the two editors can treat them alike.
type RawResponse struct {
	// StatusCode is the status as received.
	StatusCode int `json:"statusCode"`
	// Head is the status line and headers, one per line, separated by LF and with
	// no trailing blank line.
	Head string `json:"head"`
	// Body is base64. For a text body it is the decoded text as UTF-8; for a binary
	// body it is the bytes exactly as received, still compressed if they were.
	Body string `json:"body"`
	// BodyEncoding is the Content-Encoding the Body bytes are actually in: empty for
	// a text body, the original coding for a compressed binary body.
	BodyEncoding string `json:"bodyEncoding"`

	// ResponseBodySize is the true size of the body as transferred.
	ResponseBodySize int64 `json:"responseBodySize"`
	// StoredBodySize is how much of it is held, before any decompression.
	StoredBodySize int64 `json:"storedBodySize"`

	// Incomplete means the body could only partly be decompressed, so sending it
	// may not reproduce the original response.
	Incomplete bool `json:"incomplete"`
	// Compressed means the original body had a Content-Encoding.
	Compressed bool `json:"compressed"`
	// Binary means the body can't be edited as text. Its bytes are sent unchanged.
	Binary bool `json:"binary"`
	// ContentEncodingRemoved means the body was decompressed for editing and its
	// Content-Encoding header taken out of Head, as it will be sent uncompressed.
	ContentEncodingRemoved bool `json:"contentEncodingRemoved"`
	// LineBreaks is the text body's line-break style: crlf, lf, mixed or none.
	// Empty for a binary body.
	LineBreaks string `json:"lineBreaks"`
	// Notes explains anything about the rebuilt response worth showing the user.
	Notes []string `json:"notes"`
}

// GetRawRequest rebuilds a captured request for editing in Repeater. The stored row
// is only read, never changed.
func (s *RepeaterService) GetRawRequest(id int64) (*RawRequest, error) {
	if s.store == nil {
		return nil, errNoStore
	}
	e, err := s.store.get(id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("request #%d no longer exists", id)
	}
	if err != nil {
		return nil, err
	}
	return rebuildRequest(e)
}

// rebuildRequest turns a stored exchange back into an editable request.
//
// The database holds no raw wire bytes, so the text is rebuilt from the stored
// columns. Go canonicalises header-name capitalisation and doesn't keep the order of
// differently named headers, so headers come out in canonical form, sorted by name,
// with the Host header first. Repeated values of one header stay separate lines in
// their original order. The stored data doesn't include the HTTP version, so the
// request line always says HTTP/1.1.
func rebuildRequest(e *exchange) (*RawRequest, error) {
	if strings.EqualFold(e.method, http.MethodConnect) {
		return nil, fmt.Errorf("request #%d is a CONNECT tunnel, not an HTTP request, so it can't be sent to Repeater", e.id)
	}
	if isWebSocketUpgrade(e) {
		return nil, fmt.Errorf("request #%d opened a WebSocket connection, which Repeater can't send", e.id)
	}
	if e.respHeader != nil && isEventStream(&http.Response{Header: e.respHeader}) {
		return nil, fmt.Errorf("request #%d opened an open-ended event stream, which Repeater can't send", e.id)
	}

	u, err := url.Parse(e.url)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("request #%d has no usable URL (%q), so it can't be rebuilt", e.id, e.url)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("request #%d uses %q, but Repeater can only send http and https requests", e.id, u.Scheme)
	}
	port := defaultPort(scheme)
	if p := u.Port(); p != "" {
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("request #%d has an invalid port %q", e.id, p)
		}
	}

	return rebuildCore(rebuildSource{
		id:     e.id,
		method: e.method,
		url:    e.url,
		u:      u,
		scheme: scheme,
		port:   port,
		// Go keeps the Host header apart from the others. For intercepted HTTPS the
		// URL was built from it, and for plain HTTP it is the absolute URL's host.
		hostLine: u.Host,
		header:   e.reqHeader,
		body:     e.reqBody,
		bodySize: e.reqBodySize,
	}), nil
}

// rebuildSource is a request to rebuild as editable text: a stored History row
// (Repeater) or a live paused request (Intercept).
type rebuildSource struct {
	id       int64 // the History row; 0 for a live request
	method   string
	url      string   // as shown
	u        *url.URL // absolute, the parsed url
	scheme   string   // http or https
	port     int
	hostLine string      // the value of the Host line, which comes first in the head
	header   http.Header // as the client sent it, proxy-only headers included
	body     []byte      // the body bytes held
	bodySize int64       // the true size of the original body
	// partial means body is only the start of a longer body that has not been read
	// in full (Intercept, over 1 MiB). It is shown exactly as received, never
	// decompressed, and the head keeps the client's own Content-Length values.
	partial bool
}

// rebuildCore turns a request into editable text. Repeater and Intercept share
// it, so both show a request the same way: the layout described at
// rebuildRequest, the proxy-only headers left out as the proxy leaves them out,
// and the same body decoding.
func rebuildCore(src rebuildSource) *RawRequest {
	raw := &RawRequest{
		ID:              src.id,
		Method:          src.method,
		URL:             src.url,
		Scheme:          src.scheme,
		Host:            src.u.Hostname(),
		Port:            src.port,
		RequestBodySize: src.bodySize,
		StoredBodySize:  int64(len(src.body)),
		Notes:           []string{},
	}
	if src.partial {
		raw.Incomplete = true
	} else {
		raw.Incomplete = raw.StoredBodySize < raw.RequestBodySize
		if raw.Incomplete {
			raw.Notes = append(raw.Notes, fmt.Sprintf(
				"Only %d of the original %d body bytes were stored, so this body may not reproduce the original request.",
				raw.StoredBodySize, raw.RequestBodySize))
		}
	}

	header, removed := forwardedHeaders(src.header, src.u)
	raw.RemovedProxyHeaders = removed

	body := src.body
	contentEncoding := strings.Join(header.Values("Content-Encoding"), ", ")
	raw.Compressed = !isIdentityCoding(contentEncoding)
	if src.partial {
		// The rest of the body is still to come, so it is shown as received.
		if raw.Compressed || !isEditableText(body, true) {
			raw.Binary = true
			raw.BodyEncoding = contentEncoding
		} else {
			raw.LineBreaks = lineBreakStyle(trimPartialRune(body, true))
		}
	} else {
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
				body = nil // can't decode: keep the stored bytes as binary
			}
		}

		switch {
		case body != nil && isEditableText(body, raw.Incomplete):
			body = trimPartialRune(body, raw.Incomplete)
			raw.LineBreaks = lineBreakStyle(body)
			raw.ContentEncodingRemoved = raw.Compressed && len(src.body) > 0
		case len(src.body) == 0:
			body = nil
			raw.LineBreaks = lineBreaksNone
		default:
			// Binary bodies are sent exactly as stored, still compressed if they were.
			raw.Binary = true
			body = src.body
			raw.BodyEncoding = contentEncoding
		}
	}
	raw.Body = base64.StdEncoding.EncodeToString(body)
	if raw.ContentEncodingRemoved {
		raw.Notes = append(raw.Notes, fmt.Sprintf(
			"The body was decompressed from %s for editing. It will be sent uncompressed, so the Content-Encoding header was removed.",
			contentEncoding))
	}

	var head strings.Builder
	fmt.Fprintf(&head, "%s %s HTTP/1.1\n", src.method, src.u.RequestURI())
	fmt.Fprintf(&head, "Host: %s\n", src.hostLine)
	contentLengths := len(header.Values("Content-Length"))
	for _, name := range slices.Sorted(maps.Keys(header)) {
		switch {
		case strings.EqualFold(name, "Host"):
			continue
		case strings.EqualFold(name, "Content-Length") && !src.partial:
			// Several conflicting lengths are dropped; sending sets the right one.
			if contentLengths == 1 {
				fmt.Fprintf(&head, "%s: %d\n", name, len(body))
			}
			continue
		case strings.EqualFold(name, "Content-Encoding") && raw.ContentEncodingRemoved:
			continue
		}
		// A partial body keeps the client's own Content-Length, written here.
		for _, value := range header[name] {
			fmt.Fprintf(&head, "%s: %s\n", name, value)
		}
	}
	raw.Head = strings.TrimSuffix(head.String(), "\n")
	return raw
}

// forwardedHeaders returns the request headers as the proxy forwarded them to the
// website, and the names of those it dropped. It applies the proxy's own
// forwarding settings (forwarding.go) and runs goproxy's own RemoveProxyHeaders,
// exactly as goproxy does for every request it forwards, so the two can't drift
// apart: it drops Proxy-Connection, Proxy-Authenticate and Proxy-Authorization,
// the Connection header and every header it names, and Upgrade unless the
// request is a protocol switch.
func forwardedHeaders(stored http.Header, u *url.URL) (http.Header, []string) {
	req := &http.Request{URL: u, Header: stored.Clone()}
	if !forwarding.KeepHeader {
		goproxy.RemoveProxyHeaders(&goproxy.ProxyCtx{Proxy: forwarding.forwardingProxy()}, req)
	}
	removed := []string{}
	for name := range stored {
		if _, ok := req.Header[name]; !ok {
			removed = append(removed, name)
		}
	}
	slices.Sort(removed)
	return req.Header, removed
}

// isWebSocketUpgrade reports whether e asked to switch to WebSocket, or was switched
// to another protocol.
func isWebSocketUpgrade(e *exchange) bool {
	if e.status != nil && *e.status == http.StatusSwitchingProtocols {
		return true
	}
	for _, v := range e.reqHeader.Values("Upgrade") {
		for token := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "websocket") {
				return true
			}
		}
	}
	return false
}

// isIdentityCoding reports whether a Content-Encoding value leaves the body as is.
func isIdentityCoding(contentEncoding string) bool {
	return normalizeCoding(contentEncoding) == ""
}

// normalizeCoding lower-cases a Content-Encoding value and drops identity codings
// and spacing, so that two values can be compared.
func normalizeCoding(contentEncoding string) string {
	var codings []string
	for c := range strings.SplitSeq(contentEncoding, ",") {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" && c != "identity" {
			codings = append(codings, c)
		}
	}
	return strings.Join(codings, ",")
}

// isEditableText reports whether data can be edited as text without changing it:
// valid UTF-8 with no control characters other than tab, line feed and carriage
// return. If the body is known to be cut short, a partial last character is allowed.
func isEditableText(data []byte, incomplete bool) bool {
	data = trimPartialRune(data, incomplete)
	if !utf8.Valid(data) {
		return false
	}
	for _, b := range data {
		if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
			return false
		}
	}
	return true
}

// trimPartialRune drops a character cut off at the end of an incomplete body.
func trimPartialRune(data []byte, incomplete bool) []byte {
	if !incomplete {
		return data
	}
	for i := 1; i < utf8.UTFMax && i <= len(data); i++ {
		if tail := data[len(data)-i:]; utf8.RuneStart(tail[0]) {
			if !utf8.FullRune(tail) {
				return data[:len(data)-i]
			}
			break
		}
	}
	return data
}

// lineBreakStyle classifies a text body's line breaks. A lone CR counts as mixed.
func lineBreakStyle(data []byte) string {
	var crlf, lf, cr int
	for i, b := range data {
		switch {
		case b == '\r' && i+1 < len(data) && data[i+1] == '\n':
			crlf++
		case b == '\r':
			cr++
		case b == '\n' && (i == 0 || data[i-1] != '\r'):
			lf++
		}
	}
	switch {
	case crlf == 0 && lf == 0 && cr == 0:
		return lineBreaksNone
	case lf == 0 && cr == 0:
		return lineBreaksCRLF
	case crlf == 0 && cr == 0:
		return lineBreaksLF
	default:
		return lineBreaksMixed
	}
}

func defaultPort(scheme string) int {
	if scheme == "https" {
		return 443
	}
	return 80
}
