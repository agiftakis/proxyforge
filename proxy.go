package main

import (
	"fmt"
	"log"
	"net/http"

	"github.com/elazarl/goproxy"
)

// proxyAddr is loopback only, so the proxy is never reachable from the network.
const proxyAddr = "127.0.0.1:8080"

// StartProxy runs the intercepting proxy, logging each HTTP and HTTPS request to
// standard output. It blocks while serving, so call it in its own goroutine.
// Failures are logged rather than taking down the app.
func StartProxy() {
	// Without our own CA the proxy must not start: goproxy would otherwise fall
	// back to its built-in CA, whose private key is public.
	ca, caPath, err := loadOrCreateCA()
	if err != nil {
		log.Printf("proxy not started: %v", err)
		return
	}
	log.Printf("proxy CA certificate: %s", caPath)

	proxy := goproxy.NewProxyHttpServer()

	// Intercept every HTTPS tunnel using a per-host certificate signed by our CA.
	mitm := &goproxy.ConnectAction{
		Action:    goproxy.ConnectMitm,
		TLSConfig: goproxy.TLSConfigFromCA(ca),
	}
	proxy.OnRequest().HandleConnectFunc(func(host string, _ *goproxy.ProxyCtx) (*goproxy.ConnectAction, string) {
		return mitm, host
	})

	// Runs for plain HTTP requests and for those decrypted from HTTPS tunnels.
	proxy.OnRequest().DoFunc(func(req *http.Request, _ *goproxy.ProxyCtx) (*http.Request, *http.Response) {
		fmt.Printf("[PROXY] %s %s\n", req.Method, req.URL)
		return req, nil
	})

	if err := http.ListenAndServe(proxyAddr, proxy); err != nil {
		log.Printf("proxy stopped: %v", err)
	}
}
