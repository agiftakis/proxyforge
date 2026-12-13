package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/elazarl/goproxy"
)

// generatedHeader marks responses that ProxyForge made itself rather than relayed
// from a website, so the History detail view shows where they came from.
const generatedHeader = "X-ProxyForge-Generated"

// upstream sends the proxy's requests on to websites. It holds two transports,
// identical except that one verifies website certificates and the other doesn't,
// and picks one per request from a flag. Certificate checks are on unless the
// user turns them off; the setting is never saved, so every launch starts with
// them on.
//
// Every request the proxy forwards goes through RoundTrip: plain HTTP, requests
// decrypted from HTTPS tunnels, and WebSocket upgrades, whose 101 response body
// is the upgraded connection.
type upstream struct {
	verifying *http.Transport
	insecure  *http.Transport
	ignore    atomic.Bool // true: ignore certificate errors
}

// goproxyTransport returns the transport goproxy's proxy server is built with,
// which the proxy used for every request before this setting existed.
func goproxyTransport() *http.Transport {
	return goproxy.NewProxyHttpServer().Tr
}

// newUpstream clones base twice, changing only the TLS settings and the
// environment proxy, so dial timeouts, keep-alives and idle limits stay as they
// are. base itself is not modified.
func newUpstream(base *http.Transport) *upstream {
	clone := func(skipVerify bool) *http.Transport {
		t := base.Clone()
		// Connect directly. HTTP_PROXY, HTTPS_PROXY and NO_PROXY are never read.
		t.Proxy = nil
		t.TLSClientConfig = &tls.Config{InsecureSkipVerify: skipVerify}
		// HTTP/1.1 only, as goproxy's transport has always been (a non-nil
		// TLSClientConfig without ForceAttemptHTTP2 disables HTTP/2). Stated
		// explicitly so a TLS change can't turn HTTP/2 on as a side effect.
		t.Protocols = new(http.Protocols)
		t.Protocols.SetHTTP1(true)
		t.DisableCompression = forwarding.DisableCompression
		return t
	}
	return &upstream{verifying: clone(false), insecure: clone(true)}
}

// ignoringCertErrors reports whether certificate checks are off.
func (u *upstream) ignoringCertErrors() bool { return u.ignore.Load() }

// setIgnoreCertErrors turns certificate checks off (true) or on (false). Idle
// connections on both transports are closed, so no connection opened under the
// old setting is reused under the new one.
func (u *upstream) setIgnoreCertErrors(ignore bool) {
	old := u.ignore.Swap(ignore)
	u.verifying.CloseIdleConnections()
	u.insecure.CloseIdleConnections()
	if old != ignore {
		if ignore {
			log.Print("upstream certificate checks turned OFF: the proxy will connect to websites with invalid certificates")
		} else {
			log.Print("upstream certificate checks turned ON")
		}
	}
}

// transport returns the transport for the current setting.
func (u *upstream) transport() *http.Transport {
	if u.ignore.Load() {
		return u.insecure
	}
	return u.verifying
}

// RoundTrip forwards req. If the website's certificate fails verification, it
// returns a 502 response made by ProxyForge explaining why, instead of an error.
// Every other failure is returned unchanged.
func (u *upstream) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := u.transport().RoundTrip(req)
	if err != nil {
		if reason, ok := certificateFailure(err); ok {
			return certificateFailureResponse(req, reason), nil
		}
		return nil, err
	}
	return resp, nil
}

// certificateFailure reports whether err is a failure to verify a website's
// certificate and, if so, the reason in plain words. Other TLS failures, DNS
// errors, refused connections and timeouts are not certificate failures.
func certificateFailure(err error) (string, bool) {
	var verifyErr *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var system x509.SystemRootsError
	switch {
	case errors.As(err, &unknownAuthority):
		return "it is signed by an authority this computer doesn't trust (it may be self-signed)", true
	case errors.As(err, &hostname):
		return fmt.Sprintf("it is not valid for the name %q", hostname.Host), true
	case errors.As(err, &invalid):
		switch invalid.Reason {
		case x509.Expired:
			return "it has expired or is not valid yet", true
		case x509.NotAuthorizedToSign:
			return "it was signed by a certificate that isn't allowed to sign others", true
		case x509.IncompatibleUsage:
			return "it isn't valid for securing websites", true
		default:
			return "it isn't valid: " + invalid.Error(), true
		}
	case errors.As(err, &system):
		return "this computer's trusted certificate list couldn't be loaded", true
	case errors.As(err, &verifyErr):
		return "it failed verification: " + verifyErr.Err.Error(), true
	}
	return "", false
}

// certificateFailureResponse is the plain-text 502 sent to the client when a
// website's certificate fails verification.
func certificateFailureResponse(req *http.Request, reason string) *http.Response {
	host := req.URL.Host
	body := fmt.Sprintf(
		"ProxyForge did not connect to %s: the website's certificate failed verification.\n\n"+
			"Reason: %s.\n\n"+
			"ProxyForge checks website certificates by default. To connect anyway, turn on "+
			"\"Ignore upstream certificate errors\" in the ProxyForge sidebar.\n\n"+
			"This response was generated by ProxyForge, not by the website.\n",
		host, reason)
	header := http.Header{}
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Length", strconv.Itoa(len(body)))
	// Set directly, not with Set, so the name keeps its exact spelling on the wire
	// and in History.
	header[generatedHeader] = []string{"upstream-certificate-failed"}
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

// dialDirect opens TCP connections directly, never through an environment proxy.
// goproxy otherwise builds its CONNECT dialer from HTTPS_PROXY.
func dialDirect(network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.Dial(network, addr)
}
