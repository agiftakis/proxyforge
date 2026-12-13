package main

import "github.com/elazarl/goproxy"

// forwardingSettings are the settings that decide what the proxy forwards to
// websites. StartProxy applies them to the proxy, and Repeater's request rebuild
// reads them, so a rebuilt request carries exactly the headers the proxy forwarded.
type forwardingSettings struct {
	// KeepAcceptEncoding keeps the client's Accept-Encoding, so compressed bodies
	// are relayed and stored exactly as the website sent them.
	KeepAcceptEncoding bool
	// KeepHeader, if true, would forward proxy-only headers (Proxy-Connection,
	// Connection and the headers it names, and so on) instead of removing them.
	KeepHeader bool
	// DisableCompression stops the transport adding its own Accept-Encoding and
	// transparently decompressing, which would change what is stored.
	DisableCompression bool
}

// forwarding is the one definition of these settings.
var forwarding = forwardingSettings{
	KeepAcceptEncoding: true,
	KeepHeader:         false,
	DisableCompression: true,
}

// applyTo sets the goproxy settings on p.
func (f forwardingSettings) applyTo(p *goproxy.ProxyHttpServer) {
	p.KeepAcceptEncoding = f.KeepAcceptEncoding
	p.KeepHeader = f.KeepHeader
}

// forwardingProxy returns a goproxy server carrying only these settings, for
// goproxy helpers that read them from a ProxyCtx.
func (f forwardingSettings) forwardingProxy() *goproxy.ProxyHttpServer {
	p := &goproxy.ProxyHttpServer{}
	f.applyTo(p)
	return p
}
