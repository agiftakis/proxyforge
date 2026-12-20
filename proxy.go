package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"

	"github.com/elazarl/goproxy"
)

// proxyAddr is loopback only, so the proxy is never reachable from the network.
const proxyAddr = "127.0.0.1:8080"

// StartProxy runs the intercepting proxy, logging each HTTP and HTTPS request to
// standard output and saving it with its response. It blocks while serving, so
// call it in its own goroutine. Failures are logged rather than taking down the app.
//
// store may be nil, in which case traffic is relayed but not saved. onSaved is
// called with each saved row and must not block. up forwards requests to websites.
// icpt pauses requests while Intercept is on.
func StartProxy(store *trafficStore, up *upstream, icpt *InterceptService, onSaved func(*exchange)) {
	// Without our own CA the proxy must not start: goproxy would otherwise fall
	// back to its built-in CA, whose private key is public.
	ca, caPath, err := loadOrCreateCA()
	if err != nil {
		log.Printf("proxy not started: %v", err)
		return
	}
	log.Printf("proxy CA certificate: %s", caPath)

	if err := http.ListenAndServe(proxyAddr, newProxy(ca, store, up, onSaved, icpt)); err != nil {
		log.Printf("proxy stopped: %v", err)
	}
}

// newProxy builds the intercepting proxy. Every request it forwards, including
// WebSocket upgrades, goes to the website through up. If icpt is nil, nothing is
// ever paused.
func newProxy(ca *tls.Certificate, store *trafficStore, up *upstream, onSaved func(*exchange), icpt *InterceptService) *goproxy.ProxyHttpServer {
	proxy := goproxy.NewProxyHttpServer()
	forwarding.applyTo(proxy)

	// goproxy reads HTTPS_PROXY into its CONNECT dialer and HTTP_PROXY,
	// HTTPS_PROXY and NO_PROXY into its transport. Replace both: the proxy always
	// connects directly. Tr is never used to send requests (every request goes
	// through up, below); it is set to the verifying transport so nothing can
	// fall back to goproxy's own.
	proxy.ConnectDial = dialDirect
	proxy.ConnectDialWithReq = nil
	proxy.Tr = up.verifying

	// Intercept every HTTPS tunnel using a per-host certificate signed by our CA.
	mitm := &goproxy.ConnectAction{
		Action:    goproxy.ConnectMitm,
		TLSConfig: goproxy.TLSConfigFromCA(ca),
	}
	proxy.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		return mitm, host
	})

	// Response pausing wraps the forwarder, so a marked response is held inside
	// capture (which records the response the browser actually got), never in
	// an OnResponse hook. Without a store it still applies, through forward.
	var relay http.RoundTripper = up
	if icpt != nil {
		relay = newResponsePauseTripper(icpt, up)
	}
	forward := goproxy.RoundTripperFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Response, error) {
		return relay.RoundTrip(req)
	})

	// On MITM, each decrypted request's ProxyCtx copies UserData from the CONNECT's
	// ctx, so nothing may ever set tunnel-level UserData: it would leak into every
	// request of the tunnel.

	// Intercept runs first, so a paused request is captured only once it is
	// forwarded, and a dropped one is never captured.
	if icpt != nil {
		proxy.OnRequest().DoFunc(icpt.handle)
	}

	// Runs for plain HTTP requests and for those decrypted from HTTPS tunnels.
	proxy.OnRequest().DoFunc(func(req *http.Request, ctx *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		fmt.Printf("[PROXY] %s %s\n", req.Method, req.URL)
		if store != nil {
			ctx.RoundTripper = captureRoundTripper(store, onSaved, req, relay)
		} else {
			ctx.RoundTripper = forward
		}
		return req, nil
	})

	return proxy
}
