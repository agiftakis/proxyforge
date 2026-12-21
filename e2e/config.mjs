// The one place the kit's ports are defined. Everything else reads them from here.
export const ports = {
  // Fixed by the app: proxyAddr in proxy.go. run.mjs checks the two agree.
  proxy: 8080,
  // The WebView's DevTools port, enabled only in the overlay test build.
  debug: 9333,
  // The local test target server (e2e/targetsrv): plain HTTP and self-signed HTTPS.
  target: 18099,
  targetTls: 18443,
};

/** Ports the kit opens or needs free before it starts. */
export const requiredFreePorts = [ports.proxy, ports.debug, ports.target, ports.targetTls];

export const host = "127.0.0.1";
export const targetUrl = `http://${host}:${ports.target}`;

/** The suites, run in this order. */
export const suites = ["repeater-core.mjs", "repeater-framing.mjs", "intercept-request.mjs", "intercept-response.mjs", "intruder-core.mjs", "proxy-upstream.mjs", "scanner-core.mjs", "scanner-active-core.mjs"];
