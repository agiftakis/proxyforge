# End-to-end tests

These tests drive the real ProxyForge window, the way a person would, and check
what actually goes over the network. They complement the Go unit tests
(`go test ./...`), which test the backend on its own.

## What they test

- **Proxy History:** captured requests appear live, the detail view works, and
  clearing all traffic works.
- **Repeater, end to end:**
  - "Send to Repeater", editing, and Send and Ctrl+Enter.
  - The target receives exactly the edited request.
  - Unedited bodies, and bodies edited then changed back, are sent byte for byte.
  - CRLF line breaks are restored correctly.
  - Hostile HTML in a response is shown as text and never runs.
- **Errors and cancelling:** DNS failure, connection refused, TLS errors, and the
  "Ignore TLS errors" toggle. Cancel and Esc stop a hanging send, and the UI
  recovers afterwards.
- **Warnings:** incomplete, binary and compressed bodies, encoding mismatch, Host
  mismatch, and responses that end early. WebSocket rows explain why they can't be
  sent.
- **The proxy's "Ignore upstream certificate errors" switch:**
  - It is off at launch, so a website with a self-signed certificate gets
    ProxyForge's own plain-text 502, marked with `X-ProxyForge-Generated`, and
    History records it.
  - Turning the switch on lets the request through and shows the warning in the
    sidebar and Proxy History. Turning it off again refuses the website again.
  - These tests send HTTPS with curl trusting only the run's own ProxyForge CA
    (`--cacert`, never `-k`). They also pass `--ssl-no-revoke`, because Windows
    can't look up revocation for certificates from a local CA; curl still checks
    the chain and the host name.
- **Repeater's helper notes:**
  - The live Content-Length and Transfer-Encoding notes.
  - The confirmation shown before an edited Repeater request is replaced.
- **Intercept (requests):**
  - With Intercept off, a request through the proxy passes straight through.
  - Turning Intercept on pauses the next request: curl waits, the request sits in
    the queue with a ticking countdown, and History has no row for it yet.
  - Forward sends it on unchanged, and the target receives it exactly as sent.
  - Editing the path, a header and the body, then forwarding with Ctrl+Enter,
    sends the edited request to the target, and History marks the row "edited".
  - Drop answers the client with ProxyForge's own 502 (`intercept-dropped`): the
    target never receives the request and History never records it.
  - Forward all, after its confirmation, releases every paused request.
  - "Send to Repeater" opens a copy labelled "from Intercept" in Repeater while
    the original stays paused.
  - The suite turns Intercept off again and leaves the queue empty.
- **Intercept (responses):**
  - Forwarding a request the ordinary way never pauses its response.
  - "Forward, then pause response" holds the response on its way back: curl
    waits, the response sits in the queue with a "response" tag, its status code
    and a ticking countdown, and History has no row for the exchange yet.
  - Forward sends the response on to the browser exactly as the target sent it.
  - Editing the status line, a header and the body, then forwarding with
    Ctrl+Enter, delivers the edits to the browser, and History's detail view
    shows the edited response.
  - Drop answers the browser with ProxyForge's own 502
    (`intercept-response-dropped`): the request did reach the target, and
    History *does* record the exchange — the opposite of a dropped request.
  - A response over the 1 MiB held-body cap and an event stream pass straight
    through instead of pausing, each with a notice saying why.
  - The suite turns Intercept off again and leaves the queue empty.
- **Intruder:**
  - All four attack types (Sniper, Battering Ram, Pitchfork, Cluster Bomb)
    send against the target server, and what the target received is checked
    request by request: payload placement, defaults in the positions a Sniper
    isn't walking, zipping and combinations.
  - The live count preview matches each type's maths before anything is sent.
  - A marker in the Host header's value is refused in the count preview, with
    the reason on show.
  - An attack over 10,000 requests asks for confirmation carrying the exact
    count; cancelling the dialog sends nothing.
  - Stop, with sends hanging at the target, ends the run: no new sends start
    afterwards.
  - Results stay in memory: a control request proves History is loading, and
    no Intruder request ever appears there.
  - The CRLF rule has no UI scenario — payloads are typed one per line, so a
    line break can't be part of a typed payload — and is covered by the Go
    engine tests instead.

## Before you run it

1. **Windows only.** The tests drive the app's WebView2 window.
2. **Node 22 or newer.** Check with `node --version`. Nothing is installed from npm
   for these tests; they use only what comes with Node.
3. **Run `npm install` once in the `frontend` folder**, if you haven't already. The
   runner builds the frontend but never installs anything itself.
4. **Close ProxyForge.** The tests need these ports free on 127.0.0.1:

   | Port  | Used by                                                |
   |-------|--------------------------------------------------------|
   | 8080  | the test app's proxy (the same port the real app uses) |
   | 9333  | the test app's window, for driving it                  |
   | 18099 | the local test server (plain HTTP)                     |
   | 18443 | the local test server (self-signed HTTPS)              |

   If any of them is busy, the runner stops and tells you which one. It never
   stops a program it didn't start. The ports are defined in `e2e/config.mjs`.

## Run it

From the repo root, in PowerShell or Git Bash:

```
node e2e/run.mjs
```

The run takes a few minutes. The test app's window opens and is brought to the
front, because Windows stops drawing a minimized window. Leave it alone while the
tests run.

The runner prints every `PASS` / `FAIL` line, then a total. It exits with code 0
when everything passes and 1 otherwise.

## Safety

- **Your real app data is never touched.** The test app runs with its app-data folder
  pointed at a temporary folder, so it gets its own throwaway `traffic.db` and CA.
  The runner checks this before any test runs.
- **Nothing reaches the internet.** All test traffic goes to a small local server
  (`e2e/targetsrv`) on 127.0.0.1. One test looks up a `.invalid` hostname to
  check the DNS error message; that name never exists by design.
- **The window-driving port exists only in the test build.**
  - At each run, the runner makes a copy of the current `main.go` in the temp folder,
    adding two lines marked `E2E-ONLY` that turn the port on. The test build swaps
    that copy in for `main.go` with a Go build overlay. `main.go` itself is never
    changed, and the test build can't drift from the real one.
  - Before every run, the runner checks that the real source doesn't enable the
    port anywhere.
  - Once the app is up, it checks that every port listens on 127.0.0.1 only.
- **The real app never includes this code.** `e2e/` is not imported by the app, and
  the test copy of `main.go` only ever exists in the temp folder.

The `E2E-ONLY` lines are added straight after this line of `main.go`:

```go
app := application.New(application.Options{
```

If that line is renamed or removed, or `main.go` starts setting its own `Windows:`
options, the runner stops before building and says what to update in
`e2e/lib/overlay.mjs`.

## Where the output goes

Everything the runner builds or writes goes in a new temporary folder named
`proxyforge-e2e-…` in your user temp directory:

- the test app and test server
- their logs (`app.log`, `targetsrv.log`)
- the requests the test server received (`received.jsonl`)
- screenshots (`shot-*.png`)
- the test app's throwaway data

**If everything passes,** the folder is deleted. **If anything fails,** it is kept
and its path is printed at the end, so you can look at the logs and screenshots.

The only thing written inside the repo is `frontend/dist`, the normal frontend
build output, which git already ignores.

## Files

| Path | What it is |
|---|---|
| `run.mjs` | The one command. Checks the Node version, then starts `lib/runner.mjs`. |
| `config.mjs` | The ports and the list of suites. |
| `lib/runner.mjs` | Safety checks, builds, starts and stops processes, runs the suites. |
| `lib/overlay.mjs` | Makes the test build's copy of `main.go`, with the two `E2E-ONLY` lines that turn on the window-driving port. |
| `lib/cdp.mjs` | A small client that drives the window through the WebView's DevTools port. |
| `lib/helpers.mjs` | Shared test helpers: sending traffic, reading what the server got, UI actions. |
| `suites/repeater-core.mjs` | History regression and Repeater end to end. |
| `suites/repeater-framing.mjs` | Content-Length / Transfer-Encoding notes and the replace confirmation. |
| `suites/intercept-request.mjs` | Intercept for requests: pausing, forwarding, editing, dropping, Forward all and Send to Repeater. |
| `suites/intercept-response.mjs` | Intercept for responses: pausing a response on its way back, forwarding, editing, dropping, and the too-large and event-stream pass-throughs. |
| `suites/intruder-core.mjs` | Intruder: the four attack types with placement checked at the target, the live count, the Host marker rule, the over-10,000 confirmation, Stop, and results staying out of History. |
| `suites/proxy-upstream.mjs` | The proxy's upstream certificate switch, its 502 and its warnings. |
| `suites/scanner-core.mjs` | Passive scanner: findings from deliberately misconfigured HTTP and HTTPS pages, dedupe counts, cookie values never stored, the example link into History, backfill idempotence, and findings surviving a reload. |
| `targetsrv/` | The local test server (Go, its own `package main`). |
