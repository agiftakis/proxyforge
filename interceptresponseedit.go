package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Messages for edits Intercept can't send back to the browser.
const (
	editResponseVersionOnly = "Intercept sends HTTP/1.1, the only version ProxyForge speaks to browsers."
	editResponseHeaderOrder = "Header names are sent in Go's standard capitalisation and order, which may differ from how they were typed."
)

// parseStatusHead parses a status line and headers typed by the user: the
// response sibling of parseHead, with its error messages.
func parseStatusHead(head string) (version string, code int, reason string, headers []headerLine, err error) {
	lines := strings.Split(head, "\n")
	for i, line := range lines {
		lines[i] = strings.TrimSuffix(line, "\r")
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "", 0, "", nil, fmt.Errorf("The response is empty. It needs a status line such as \"HTTP/1.1 200 OK\".")
	}

	version, rest, ok := strings.Cut(lines[0], " ")
	codeText, reasonText, _ := strings.Cut(rest, " ")
	if !ok || codeText == "" {
		return "", 0, "", nil, fmt.Errorf("The status line %q must be a version, a status code and a reason separated by single spaces, such as \"HTTP/1.1 200 OK\".", lines[0])
	}
	code, cerr := strconv.Atoi(codeText)
	if cerr != nil {
		return "", 0, "", nil, fmt.Errorf("Line 1: %q is not a status code.", codeText)
	}

	for n, line := range lines[1:] {
		lineNo := n + 2
		if strings.TrimSpace(line) == "" {
			return "", 0, "", nil, fmt.Errorf("Line %d is blank. Headers can't contain blank lines; the body goes in the body field.", lineNo)
		}
		if line[0] == ' ' || line[0] == '\t' {
			return "", 0, "", nil, fmt.Errorf("Line %d starts with a space. Continuation lines aren't supported; put each header on one line.", lineNo)
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return "", 0, "", nil, fmt.Errorf("Line %d (%q) is not a header: it has no colon.", lineNo, line)
		}
		if !isToken(name) {
			return "", 0, "", nil, fmt.Errorf("Line %d: %q is not a valid header name.", lineNo, name)
		}
		value = strings.Trim(value, " \t")
		if strings.ContainsFunc(value, func(r rune) bool { return (r < ' ' && r != '\t') || r == 0x7f }) {
			return "", 0, "", nil, fmt.Errorf("Line %d: the value of %s contains a control character.", lineNo, name)
		}
		headers = append(headers, headerLine{name, value})
	}
	return version, code, reasonText, headers, nil
}

// unchangedResponse reports whether a submitted head and body are what was
// shown, by unchanged's rules: line-break style and trailing blank lines aside,
// and a read-only body is not compared.
func (item *pausedItem) unchangedResponse(head, bodyB64 string) (bool, error) {
	if normalizeHead(head) != normalizeHead(item.respView.Head) {
		return false, nil
	}
	if item.respBodyReadOnly() {
		return true, nil
	}
	submitted, err := base64.StdEncoding.DecodeString(bodyB64)
	if err != nil {
		return false, fmt.Errorf("The body is not valid base64: %v.", err)
	}
	shown, err := base64.StdEncoding.DecodeString(item.respView.Body)
	if err != nil {
		return false, err
	}
	return bytes.Equal(normalizeLineBreaks(submitted), normalizeLineBreaks(shown)), nil
}

// buildResponseEdited turns the head and body the user submitted for item into
// the response to send to the browser in its place, with the result describing
// how it will be sent. It changes neither item nor the held response, so a
// response it builds can be thrown away unread — buildEdited's discipline, for
// responses. Anything Go's server would refuse, or alter silently, is rejected
// here with a message naming the line, while the response is still paused.
func (item *pausedItem) buildResponseEdited(head, bodyB64 string) (*http.Response, *ResponseForwardResult, error) {
	res := &ResponseForwardResult{Edited: true, Notes: []string{}}
	note := func(format string, args ...any) { res.Notes = append(res.Notes, fmt.Sprintf(format, args...)) }

	// The version is checked first so that HTTP/1.0 and HTTP/2 get Intercept's
	// own message rather than the parser's.
	if parts := strings.SplitN(firstHeadLine(head), " ", 2); len(parts) == 2 && parts[0] != "HTTP/1.1" {
		return nil, nil, fmt.Errorf("The version is %q. %s", parts[0], editResponseVersionOnly)
	}
	version, code, reason, lines, err := parseStatusHead(head)
	if err != nil {
		return nil, nil, err
	}
	if version != "HTTP/1.1" {
		return nil, nil, fmt.Errorf("The version is %q. %s", version, editResponseVersionOnly)
	}
	switch {
	case code >= 100 && code < 200:
		return nil, nil, fmt.Errorf("Line 1: %d is a 1xx status. A final response can't be 1xx: the browser would wait for the real response to follow.", code)
	case code < 200 || code > 999:
		return nil, nil, fmt.Errorf("Line 1: %d is not a status code ProxyForge can send. Use a code from 200 to 999.", code)
	}
	if reason == "" {
		reason = http.StatusText(code)
	}

	// The headers, one Add per line. Content-Length, Transfer-Encoding and
	// Trailer are taken out and decided from the body actually sent. Hop-by-hop
	// headers are passed through: Go's server handles Connection itself.
	header := http.Header{}
	var typedLengths []string
	typedTE, typedTrailer := false, false
	for i, h := range lines {
		lineNo := i + 2
		if !goValidHeaderName(h.name) {
			return nil, nil, fmt.Errorf("Line %d: %q is not a valid header name.", lineNo, h.name)
		}
		if !goValidHeaderValue(h.value) {
			return nil, nil, fmt.Errorf("Line %d: the value of %s contains a control character.", lineNo, h.name)
		}
		switch http.CanonicalHeaderKey(h.name) {
		case "Content-Length":
			typedLengths = append(typedLengths, h.value)
			continue
		case "Transfer-Encoding":
			typedTE = true
			continue
		case "Trailer":
			typedTrailer = true
			continue
		}
		header.Add(h.name, h.value)
	}

	// The body, by buildEdited's rules: a read-only body is always the original
	// bytes; an unchanged submission sends the exact bytes shown; an edited CRLF
	// body gets its CRLF back.
	readOnly := item.respBodyReadOnly()
	var data []byte
	var sentCoding string // the Content-Encoding the bytes sent are actually in
	if readOnly {
		data = item.respHeld.data
		sentCoding = strings.Join(item.resp.Header.Values("Content-Encoding"), ",")
	} else {
		submitted, err := base64.StdEncoding.DecodeString(bodyB64)
		if err != nil {
			return nil, nil, fmt.Errorf("The body is not valid base64: %v.", err)
		}
		shown, err := base64.StdEncoding.DecodeString(item.respView.Body)
		if err != nil {
			return nil, nil, err
		}
		if bytes.Equal(normalizeLineBreaks(submitted), normalizeLineBreaks(shown)) {
			data = shown
		} else {
			data = submitted
			switch item.respView.LineBreaks {
			case lineBreaksCRLF:
				data = restoreCRLF(data)
			case lineBreaksMixed:
				note("The original body mixed line-break styles, so the edited body was sent with the line breaks as typed.")
			}
		}
	}

	// A 204 or 304 response can't have a body: Go would write a Content-Length
	// for a body those statuses forbid.
	if (code == http.StatusNoContent || code == http.StatusNotModified) && len(data) > 0 {
		return nil, nil, fmt.Errorf("Line 1: a %d response can't have a body, but the body holds %d bytes. Clear the body, or choose a status that allows one.", code, len(data))
	}

	// A shallow copy of the held response, reframed from the body actually sent:
	// Go's server frames from ContentLength, so the browser receives exactly the
	// edited body. Trailers are not carried through a pause.
	out := *item.resp
	out.StatusCode = code
	out.Status = strings.TrimSpace(fmt.Sprintf("%d %s", code, reason))
	out.Proto = "HTTP/1.1"
	out.ProtoMajor = 1
	out.ProtoMinor = 1
	out.Header = header
	out.Body = io.NopCloser(bytes.NewReader(data))
	out.ContentLength = int64(len(data))
	out.TransferEncoding = nil
	out.Trailer = nil

	// Framing.
	for _, v := range typedLengths {
		if v != strconv.FormatInt(int64(len(data)), 10) {
			res.ContentLengthIgnored = true
		}
	}
	if res.ContentLengthIgnored {
		note("The Content-Length line was ignored: Content-Length: %d was sent, the length of the body actually sent.", len(data))
	}
	if typedTE {
		note("The Transfer-Encoding line was ignored: how the body is framed is decided from the body actually sent.")
	}
	if typedTrailer {
		note("The Trailer line was left out: trailers aren't carried through a pause.")
	}

	// Content-Encoding is sent as typed; this only warns.
	if len(data) != 0 && normalizeCoding(strings.Join(header.Values("Content-Encoding"), ",")) != normalizeCoding(sentCoding) {
		res.EncodingMismatch = true
		if sentCoding == "" {
			note("The Content-Encoding header says the body is compressed, but it was sent uncompressed.")
		} else {
			note("The Content-Encoding header doesn't match the body, which was sent as the website encoded it (%s).", sentCoding)
		}
	}

	note(editResponseHeaderOrder)
	return &out, res, nil
}
