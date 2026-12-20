# ProxyForge

**Intercept. Replay. Fuzz. Scan.**

ProxyForge is a free, local-first HTTP intercepting proxy for penetration testers, now in development. Capture HTTP/HTTPS traffic, read it in a live history table, inspect request and response detail, pause and edit live traffic in Intercept, and resend requests in Repeater — with Intruder and scanning on the roadmap.

By [PeachTree Apps](https://github.com/agiftakis). Free and open source under the MIT license.

Landing page: https://www.proxyforge.run

> **Status: in development (v0.3.0).** There is no public installer yet. The proxy core, SQLite traffic persistence, live traffic UI, Repeater, and Intercept (requests and responses) are built and verified end to end; Intruder and the scanner are still to come.

## Working now (in development builds)

- **Intercepting proxy** — HTTP and HTTPS traffic capture on `127.0.0.1:8080`
- **HTTPS interception** — a per-install certificate authority generated on your own machine; never a shared key
- **Traffic history** — requests and responses persisted to a local SQLite database, with a live history table and request/response detail panel; exchanges edited in Intercept are marked
- **Repeater** — resend a captured request with edits, with byte-exact body handling, TLS verification toggle, and cancellation
- **Proxy upstream** — chain through an upstream proxy, with a per-launch switch to ignore upstream certificate errors (off by default; failures return a clear ProxyForge 502)
- **Intercept** — pause live requests, edit them, then forward or drop them (forward all / drop all, auto-drop countdown, send to Repeater); per request, forward and pause its response instead, then edit, forward, or drop the response — a dropped response is recorded in History as a ProxyForge 502

## Planned

- **Intruder** — automated fuzzing of request parameters
- **Scanner** — passive and active scanning powered by the [Nuclei](https://github.com/projectdiscovery/nuclei) engine plus ported [ZAP](https://www.zaproxy.org/) scan rules
- **Signed Windows installer** — free, hosted on GitHub Releases

## Tech stack

| Layer | Technology |
|---|---|
| Engine | Go |
| Proxy core | [goproxy](https://github.com/elazarl/goproxy) |
| Desktop shell | [Wails v3](https://wails.io/) (WebView2 on Windows) |
| Interface | React + TypeScript |
| Storage | SQLite (local file) |
| Scanner (planned) | Nuclei library + ported ZAP rules |

## Security by design

- **100% local** — your traffic stays on your machine
- **Per-install certificate** — each installation generates its own unique CA key; no shared key is shipped
- **Localhost only** — the proxy binds to `127.0.0.1`

## Roadmap

1. **Proxy engine** — intercepting proxy, HTTPS interception, SQLite storage, live traffic table, request/response detail view *(done)*
2. **Repeater** — plus proxy upstream chaining *(done)*
3. **Intercept** — pause, edit, forward and drop live requests and responses *(done)*
4. **Intruder**
5. **Passive scanner**
6. **Active scanner** — Nuclei + ZAP rules
7. **Signed Windows installer** + download website (installer hosted on GitHub Releases)

**Planned enhancement (added 2026-12-20):** hex (byte-exact) editing in Intercept and Repeater, plus a "hold anyway" override for responses over the 1 MiB pause cap — so binary bodies such as images can be paused and edited byte for byte, Burp-style, instead of passing through. Until then, oversized and binary responses are never trapped: they pass through untouched with a notice.

## License

ProxyForge is free software, licensed under the [MIT License](LICENSE).

## Disclaimer

ProxyForge is a security testing tool. **Only test systems you own or are explicitly authorized to test.** The author is not responsible for misuse.
