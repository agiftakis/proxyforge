package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
)

// interceptEditedKey marks, in its context, a request rebuilt from the user's
// edits in Intercept. captureRoundTripper reads it from the request it is given
// (the rebuilt one) to set History's request_edited flag. A context value is used
// rather than goproxy's UserData, which is copied to every request of a tunnel.
type interceptEditedKey struct{}

// interceptResponseMarkKey carries an interceptResponseMark in a forwarded
// request's context, for the same reason interceptEditedKey is a context value.
type interceptResponseMarkKey struct{}

// interceptResponseMark links a forwarded request to the response pause its
// user asked for. handle creates it; responsePauseTripper reads it from the
// request it is given, and captureRoundTripper reads it to set History's
// response_edited flag once the response has been released.
type interceptResponseMark struct {
	itemID int64 // the request item that was forwarded
	// edited is set by the response tripper if the response goes on edited. It
	// is atomic because capture's save can run while the tripper is returning.
	edited atomic.Bool
}

// Messages for edits Intercept can't send.
const (
	editVersionOnly = "Intercept sends HTTP/1.1, the only version ProxyForge speaks to websites."
	editHeadChange  = "Changing the method to or from HEAD can't be delivered back to the browser. Use Repeater for that."
	editDestination = "The destination can't be changed in Intercept. Use Repeater to send it somewhere else."
	editConnect     = "CONNECT opens a tunnel rather than sending a request, so Intercept can't send it. Use Repeater for that."
	editHeaderOrder = "Header names are sent in Go's standard capitalisation and order, which may differ from how they were typed. To send exact bytes, use Repeater."
)

// buildEdited turns the head and body the user submitted for item into the
// request to forward in its place, with the result describing how it will be
// sent. It reads nothing from the original body and changes neither item nor
// item.req, so a request it builds can be thrown away unread.
//
// The destination never changes: the request goes to the original scheme, host
// and port, as HTTP/1.1, whatever the Host line says. Anything Go's sender would
// refuse, or alter silently, is rejected here with a message naming the line.
func (item *pausedItem) buildEdited(head, bodyB64 string) (*http.Request, *ForwardResult, error) {
	res := &ForwardResult{Edited: true, Notes: []string{}}
	note := func(format string, args ...any) { res.Notes = append(res.Notes, fmt.Sprintf(format, args...)) }

	// The version is checked first so that HTTP/1.0 and HTTP/2 get Intercept's
	// own message rather than Repeater's.
	if parts := strings.Split(firstHeadLine(head), " "); len(parts) == 3 && parts[2] != "HTTP/1.1" {
		return nil, nil, fmt.Errorf("The version is %q. %s", parts[2], editVersionOnly)
	}
	method, target, version, lines, err := parseHead(head)
	if err != nil {
		return nil, nil, err
	}
	if version != "HTTP/1.1" {
		return nil, nil, fmt.Errorf("The version is %q. %s", version, editVersionOnly)
	}

	// The method. goproxy and Go frame the browser's response by checking for
	// exactly "HEAD", so the comparison is case-sensitive, as methods are.
	if !goValidMethod(method) {
		return nil, nil, fmt.Errorf("Line 1: %q is not a valid HTTP method.", method)
	}
	if strings.EqualFold(method, http.MethodConnect) {
		return nil, nil, fmt.Errorf("Line 1: %s", editConnect)
	}
	if (method == http.MethodHead) != (item.req.Method == http.MethodHead) {
		return nil, nil, fmt.Errorf("Line 1: %s", editHeadChange)
	}
	if method != http.MethodHead && strings.EqualFold(method, http.MethodHead) {
		note("Methods are case-sensitive: %q is not HEAD, and most websites won't treat it as HEAD.", method)
	}

	// The target: origin-form only, so the destination can't change.
	switch {
	case target == "*" && method == http.MethodOptions:
	case target == "*":
		return nil, nil, fmt.Errorf("Line 1: the target \"*\" can only be used with OPTIONS.")
	case !strings.HasPrefix(target, "/"):
		return nil, nil, fmt.Errorf("Line 1: the target %q is not a path. %s", target, editDestination)
	}
	if strings.Contains(target, "#") {
		return nil, nil, fmt.Errorf("Line 1: the target %q contains \"#\". A fragment is never sent to websites; remove it.", target)
	}
	typed, err := url.ParseRequestURI(target)
	if err != nil || typed.Scheme != "" || typed.Host != "" {
		return nil, nil, fmt.Errorf("Line 1: the target %q is not a valid path and query. Check its %%-escapes.", target)
	}
	orig := item.req.URL
	u := &url.URL{
		Scheme:     orig.Scheme,
		Host:       orig.Host,
		Path:       typed.Path,
		RawPath:    typed.RawPath,
		RawQuery:   typed.RawQuery,
		ForceQuery: typed.ForceQuery,
	}

	// The headers, one Add per line. Host, Content-Length and Transfer-Encoding
	// are taken out: Go writes the Host line from req.Host and the framing from
	// the body actually sent. Trailer and any User-Agent after the first are
	// taken out too, because Go never sends them, so History never records them.
	header := http.Header{}
	hostAt, hostValue := 0, ""
	var typedLengths []string
	typedTE, typedTrailer, userAgents := false, false, 0
	for i, h := range lines {
		lineNo := i + 2
		if !goValidHeaderName(h.name) {
			return nil, nil, fmt.Errorf("Line %d: %q is not a valid header name.", lineNo, h.name)
		}
		if !goValidHeaderValue(h.value) {
			return nil, nil, fmt.Errorf("Line %d: the value of %s contains a control character.", lineNo, h.name)
		}
		switch http.CanonicalHeaderKey(h.name) {
		case "Host":
			if hostAt != 0 {
				return nil, nil, fmt.Errorf("Line %d is a second Host line (the first is line %d). A request can have only one Host.", lineNo, hostAt)
			}
			if h.value == "" || !goValidHost(h.value) {
				return nil, nil, fmt.Errorf("Line %d: %q is not a Host value that can be sent. Use a host name or address, optionally with :port.", lineNo, h.value)
			}
			hostAt, hostValue = lineNo, h.value
			continue
		case "Content-Length":
			typedLengths = append(typedLengths, h.value)
			continue
		case "Transfer-Encoding":
			typedTE = true
			continue
		case "Trailer":
			typedTrailer = true
			continue
		case "User-Agent":
			userAgents++
			if userAgents > 1 {
				continue
			}
		}
		header.Add(h.name, h.value)
	}

	// The body.
	readOnly := item.bodyReadOnly()
	var data []byte
	var length int64
	var sentCoding string // the Content-Encoding the bytes sent are actually in
	if readOnly {
		// Always the original bytes, as the browser framed them.
		length = item.req.ContentLength
		sentCoding = strings.Join(item.req.Header.Values("Content-Encoding"), ",")
	} else {
		submitted, err := base64.StdEncoding.DecodeString(bodyB64)
		if err != nil {
			return nil, nil, fmt.Errorf("The body is not valid base64: %v.", err)
		}
		shown, err := base64.StdEncoding.DecodeString(item.view.Body)
		if err != nil {
			return nil, nil, err
		}
		if bytes.Equal(normalizeLineBreaks(submitted), normalizeLineBreaks(shown)) {
			// Unchanged text: the exact bytes shown, never rebuilt from the text.
			data = shown
		} else {
			data = submitted
			switch item.view.LineBreaks {
			case lineBreaksCRLF:
				data = restoreCRLF(data)
			case lineBreaksMixed:
				note("The original body mixed line-break styles, so the edited body was sent with the line breaks as typed.")
			}
		}
		length = int64(len(data))
	}

	ctx := context.WithValue(item.req.Context(), interceptEditedKey{}, true)
	var body io.Reader
	if !readOnly {
		body = bytes.NewReader(data) // an empty body becomes http.NoBody
	}
	req, err := http.NewRequestWithContext(ctx, method, "/", body)
	if err != nil {
		return nil, nil, err
	}
	req.URL = u
	req.Header = header
	req.RemoteAddr = item.req.RemoteAddr
	if readOnly {
		req.Body = restoreBody(item.req, item.held).Body
		req.ContentLength = length
		req.GetBody = nil
	}

	// The Host line.
	if hostAt != 0 {
		req.Host = hostValue
		res.HostHeader = hostValue
		res.HostMismatch = !sameHost(hostValue, item.view.Scheme, item.view.Host, item.view.Port)
		if res.HostMismatch {
			note("The Host header (%s) names a different host than the destination (%s). The request still went to the destination.", hostValue, orig.Host)
		}
	} else {
		req.Host = "" // Go writes the destination's
		res.HostGenerated = true
		res.HostHeader = orig.Host
		note("There was no Host line, so the destination's (%s) was sent.", orig.Host)
	}

	// The User-Agent line. Without one Go would add its own; an empty value makes
	// it send none.
	switch {
	case userAgents == 0:
		header["User-Agent"] = []string{""}
		note("There was no User-Agent line, so none was sent.")
	case userAgents > 1:
		note("Only the first User-Agent line was sent: Go sends one User-Agent.")
	}
	if typedTrailer {
		note("The Trailer line was left out: Go sends it only with trailers, and this request has none.")
	}

	// Framing.
	res.SentChunked = length < 0
	for _, v := range typedLengths {
		if res.SentChunked || v != strconv.FormatInt(length, 10) {
			res.ContentLengthIgnored = true
		}
	}
	switch {
	case res.ContentLengthIgnored && res.SentChunked:
		note("The Content-Length line was ignored: the body was sent in chunks.")
	case res.ContentLengthIgnored:
		note("The Content-Length line was ignored: Content-Length: %d was sent, the length of the body actually sent.", length)
	}
	if typedTE {
		note("The Transfer-Encoding line was ignored: how the body is framed is decided from the body actually sent.")
	}
	if res.SentChunked {
		note("The body was sent in chunks (Transfer-Encoding: chunked), as the browser sent it, because its total size isn't known.")
	}

	// Content-Encoding is sent as typed; this only warns.
	if length != 0 && normalizeCoding(strings.Join(header.Values("Content-Encoding"), ",")) != normalizeCoding(sentCoding) {
		res.EncodingMismatch = true
		if sentCoding == "" {
			note("The Content-Encoding header says the body is compressed, but it was sent uncompressed.")
		} else {
			note("The Content-Encoding header doesn't match the body, which was sent as the browser encoded it (%s).", sentCoding)
		}
	}

	note(editHeaderOrder)
	return req, res, nil
}

// firstHeadLine is the request line of a submitted head, split as parseHead splits it.
func firstHeadLine(head string) string {
	first, _, _ := strings.Cut(head, "\n")
	return strings.TrimSuffix(first, "\r")
}

// The checks below mirror, by hand, what Go's client refuses before sending a
// request (Transport.roundTrip and Request.write in net/http), so an edit Go
// would refuse, or change silently, is rejected while the request is still paused.

// goValidMethod mirrors net/http's validMethod: a token.
func goValidMethod(method string) bool { return isToken(method) }

// goValidHeaderName mirrors httpguts.ValidHeaderFieldName: a token. isToken
// accepts exactly the tchar bytes of its table.
func goValidHeaderName(name string) bool { return isToken(name) }

// goValidHeaderValue mirrors httpguts.ValidHeaderFieldValue: no control byte
// other than tab (space is not a control byte).
func goValidHeaderValue(value string) bool {
	for i := 0; i < len(value); i++ {
		if b := value[i]; (b < ' ' && b != '\t') || b == 0x7f {
			return false
		}
	}
	return true
}

// goValidHost mirrors httpguts.ValidHostHeader's byte table. Request.write
// replaces a Host value failing it with an empty Host rather than refusing it.
func goValidHost(host string) bool {
	for i := 0; i < len(host); i++ {
		b := host[i]
		switch {
		case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z', '0' <= b && b <= '9':
		case strings.IndexByte("!$%&()*+,-.:;=['_]~", b) >= 0:
		default:
			return false
		}
	}
	return true
}
