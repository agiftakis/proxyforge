package main

import (
	"net/http"
	"path"
	"strings"
)

// staticExtensions are the file extensions SkipStaticFiles lets through without
// pausing: images, stylesheets, scripts, source maps, fonts and media.
var staticExtensions = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "avif": true,
	"ico": true, "svg": true, "bmp": true, "css": true, "js": true, "mjs": true,
	"map": true, "woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true,
	"mp4": true, "webm": true, "mp3": true, "wav": true,
}

// interceptEligible reports whether Intercept may pause req under settings s. It
// only looks at the request; whether Intercept is on is checked by the caller.
//
// Never paused: CONNECT requests (anywhere, including inside a tunnel), WebSocket
// upgrades, static files when SkipStaticFiles is on, and hosts that match none of
// HostFilter's comma-separated fragments when HostFilter is set.
func interceptEligible(req *http.Request, s InterceptSettings) bool {
	if strings.EqualFold(req.Method, http.MethodConnect) {
		return false
	}
	if headerHasToken(req.Header, "Upgrade", "websocket") {
		return false
	}
	if s.SkipStaticFiles {
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(req.URL.Path)), ".")
		if staticExtensions[ext] {
			return false
		}
	}
	if s.HostFilter != "" && !hostMatchesFilter(req.URL.Hostname(), s.HostFilter) {
		return false
	}
	return true
}

// hostMatchesFilter reports whether any non-empty, trimmed comma-separated fragment
// of filter is a case-insensitive substring of host.
func hostMatchesFilter(host, filter string) bool {
	host = strings.ToLower(host)
	for fragment := range strings.SplitSeq(filter, ",") {
		fragment = strings.ToLower(strings.TrimSpace(fragment))
		if fragment != "" && strings.Contains(host, fragment) {
			return true
		}
	}
	return false
}

// headerHasToken reports whether any comma-separated value of the named header is
// token, ignoring case and surrounding spaces.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), token) {
				return true
			}
		}
	}
	return false
}
