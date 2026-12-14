package main

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// maxHeldBody is how much of a paused request's body Intercept shows. Longer
// bodies are shown cut short, read-only, and forwarded whole.
const maxHeldBody = 1 << 20 // 1 MiB

// heldBody is the start of a request body, read before the request is paused.
type heldBody struct {
	// data is what was read: the whole body, or maxHeldBody+1 bytes of a longer
	// one, so that "exactly 1 MiB" and "more than 1 MiB" can be told apart.
	data []byte
	// complete means data is the whole body.
	complete bool
}

// shown is the part of the body Intercept displays: at most maxHeldBody bytes.
func (h heldBody) shown() []byte {
	return h.data[:min(len(h.data), maxHeldBody)]
}

// holdBody reads the start of req's body: all of it if it is 1 MiB or less,
// otherwise the first 1 MiB and one byte more. It does not change req.
//
// The read blocks until the body ends or passes 1 MiB, exactly as the proxy would
// wait for the same bytes with Intercept off. There is deliberately no helper
// goroutine and no read deadline. The known limit: a browser that stalls partway
// through an upload does not appear in the Intercept queue until its body
// arrives. It holds up only its own request, never anyone else's.
//
// On an error, what was read is returned with it, so the request can carry on
// with the same bytes and fail the same way it would have with Intercept off.
func holdBody(req *http.Request) (heldBody, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return heldBody{complete: true}, nil
	}
	data, err := io.ReadAll(io.LimitReader(req.Body, maxHeldBody+1))
	return heldBody{data: data, complete: err == nil && len(data) <= maxHeldBody}, err
}

// restoreBody returns a shallow copy of req whose body is the bytes already held
// followed by the rest of the original stream. ContentLength and
// TransferEncoding stay exactly as the browser sent them, so a chunked body stays
// chunked. req itself (which goproxy keeps as ctx.Req) is left untouched.
func restoreBody(req *http.Request, held heldBody) *http.Request {
	if req.Body == nil || req.Body == http.NoBody {
		return req
	}
	out := req.WithContext(req.Context())
	out.Body = &restoredBody{
		Reader: io.MultiReader(bytes.NewReader(held.data), req.Body),
		orig:   req.Body,
	}
	return out
}

// restoredBody reads the held bytes, then the rest of the original body. Closing
// it closes the original body.
type restoredBody struct {
	io.Reader
	orig io.Closer
}

func (b *restoredBody) Close() error { return b.orig.Close() }

// interceptView rebuilds a live request for display, using the same core as
// Repeater. It reports false if the request can't be shown (a scheme other than
// http or https, or an invalid port); such requests are never paused.
func interceptView(req *http.Request, held heldBody) (RawRequest, bool) {
	u := req.URL
	if u == nil || u.Host == "" {
		return RawRequest{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return RawRequest{}, false
	}
	port := defaultPort(scheme)
	if p := u.Port(); p != "" {
		var err error
		if port, err = strconv.Atoi(p); err != nil || port < 1 || port > 65535 {
			return RawRequest{}, false
		}
	}
	hostLine := req.Host
	if hostLine == "" {
		hostLine = u.Host
	}

	shown := held.shown()
	size := int64(len(shown))
	sizeKnown := true
	if !held.complete {
		if req.ContentLength >= 0 {
			size = req.ContentLength
		} else {
			size, sizeKnown = int64(len(held.data)), false
		}
	}

	raw := rebuildCore(rebuildSource{
		id:       0, // not from History
		method:   req.Method,
		url:      u.String(),
		u:        u,
		scheme:   scheme,
		port:     port,
		hostLine: hostLine,
		header:   req.Header,
		body:     shown,
		bodySize: size,
		partial:  !held.complete,
	})
	if !held.complete {
		if sizeKnown {
			raw.Notes = append(raw.Notes, fmt.Sprintf(
				"Only the first %d bytes of this %d-byte body are shown, exactly as received. The body can't be edited; forwarding sends the whole original body.",
				len(shown), size))
		} else {
			raw.Notes = append(raw.Notes,
				fmt.Sprintf("Only the first %d bytes of this body are shown, exactly as received; total size unknown (the browser sent it in chunks).", len(shown)),
				"The browser sent this body in chunks (Transfer-Encoding: chunked), so the head has no Content-Length line. Forwarding sends the whole original body, still in chunks. The body can't be edited.")
		}
	}
	return *raw, true
}
