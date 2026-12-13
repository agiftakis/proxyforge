package main

// ProxyService exposes the proxy's settings to the frontend.
type ProxyService struct {
	upstream *upstream
}

// IgnoringUpstreamCertErrors reports whether the proxy is ignoring invalid
// website certificates. It is false at every launch.
func (s *ProxyService) IgnoringUpstreamCertErrors() bool {
	return s.upstream.ignoringCertErrors()
}

// SetIgnoreUpstreamCertErrors turns the proxy's website certificate checks off
// (true) or back on (false), and returns the new setting. It is not saved.
func (s *ProxyService) SetIgnoreUpstreamCertErrors(ignore bool) bool {
	s.upstream.setIgnoreCertErrors(ignore)
	return s.upstream.ignoringCertErrors()
}
