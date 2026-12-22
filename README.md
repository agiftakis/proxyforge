# ProxyForge

**Intercept. Replay. Fuzz. Scan.**

ProxyForge is a free, local-first HTTP intercepting proxy for penetration testers. Capture HTTP/HTTPS traffic, read it in a live history table, inspect request and response detail, pause and edit live traffic in Intercept, resend requests in Repeater, fuzz request parameters in Intruder, passively scan what you captured for common security mistakes — and run active scans against hosts you are authorized to test.

By [PeachTree Apps](https://github.com/agiftakis). Free and open source under the MIT license.

Landing page: https://www.proxyforge.run

> **Status: v0.6.0 — available now.** ProxyForge is free to download as a Windows installer from [GitHub Releases](https://github.com/agiftakis/proxyforge/releases). The proxy core, SQLite traffic persistence, live traffic UI, Repeater, Intercept (requests and responses), Intruder, the passive scanner and the active scanner are built and verified end to end on Windows — 337 automated end-to-end checks plus a full hands-on pass.

## Install

Download `proxyforge-amd64-installer.exe` from the [latest release](https://github.com/agiftakis/proxyforge/releases) and run it. Windows 10/11, x64.

**The installer is not code-signed — yet.** Code-signing certificates cost hundreds of dollars a year, and ProxyForge is a free project by a small independent studio; that money is not being spent, so the tool can stay free. Windows SmartScreen will therefore say the publisher is unknown and may block the first run: click **More info**, then **Run anyway**. SmartScreen shows that warning for any new unsigned download — it is not a malware detection.

Don't take our word for the file: download only from this repository's Releases page, and check the SHA-256 checksum published in the release notes against your download:

```
certutil -hashfile proxyforge-amd64-installer.exe SHA256
```

Uninstalling offers to delete ProxyForge's local data (traffic database, settings, CA key) and reminds you how to remove the ProxyForge CA from the Windows trust store if you added it.

## Working now

- **Intercepting proxy** — HTTP and HTTPS traffic capture on `127.0.0.1:8080`
- **HTTPS interception** — a per-install certificate authority generated on your own machine; never a shared key
- **Traffic history** — requests and responses persisted to a local SQLite database, with a live history table and request/response detail panel; exchanges edited in Intercept are marked
- **Repeater** — resend a captured request with edits, with byte-exact body handling, TLS verification toggle, and cancellation
- **Proxy upstream** — chain through an upstream proxy, with a per-launch switch to ignore upstream certificate errors (off by default; failures return a clear ProxyForge 502)
- **Intercept** — pause live requests, edit them, then forward or drop them (forward all / drop all, auto-drop countdown, send to Repeater); per request, forward and pause its response instead, then edit, forward, or drop the response — a dropped response is recorded in History as a ProxyForge 502
- **Intruder** — automated fuzzing of request parameters: §...§ payload positions in the request line, headers and body (never the Host header value), Sniper, Battering Ram, Pitchfork and Cluster Bomb attacks, list and number-range payload sets with URL/form encoding, an exact live request count with an extra confirmation above 10,000, concurrency/rate/delay controls, pause and stop (stop cancels sends in flight), and results kept in memory only — never written to the traffic database — with CSV export
- **Passive scanner** — twelve hand-written Go rules over traffic already captured (missing security headers, cookie flags, dangerous CORS combinations, version banners, cacheable sensitive responses, password fields over plain HTTP, mixed content), run live as traffic is saved and on demand over existing history. Findings persist in the traffic database, deduplicated by host, rule and subject with counts and an example exchange; cookie values are never stored. The scanner only ever reads — it sends nothing
- **Active scanner** — active scanning powered by the [Nuclei](https://github.com/projectdiscovery/nuclei) engine (v3.11.1, MIT), run as a child process against a single host you name — typed in, or taken from a captured exchange with its session headers. The engine is **not bundled**: on first use the app downloads the pinned official release, verifies the download and the binary against SHA-256 checksums built into the app, and installs it openly in the app-data folder with the Nuclei license alongside; if it later goes missing, the rest of the app is unaffected and the Scanner screen says so and offers to fetch it again. Templates are a curated subset of nuclei-templates v10.5.4 — 11,235 HTTP templates with denial-of-service, intrusive and fuzzing templates excluded and default-login templates present but off unless you opt in for a scan — frozen into the app: templates are never downloaded or updated at runtime, engine update checks and interactsh/OAST are disabled in every run, and scan traffic never passes through ProxyForge's own proxy. Every scan is counted from the templates before it starts, and an estimate over 10,000 requests needs an explicit confirmation, enforced by the service, not just the dialog. Findings share the passive scanner's list and store, marked active with the template's own severity; the template and the matched address are recorded — payload values and raw traffic are never stored

## Tech stack

| Layer | Technology |
|---|---|
| Engine | Go |
| Proxy core | [goproxy](https://github.com/elazarl/goproxy) |
| Desktop shell | [Wails v3](https://wails.io/) (WebView2 on Windows) |
| Interface | React + TypeScript |
| Storage | SQLite (local file) |
| Passive scanner | Hand-written Go rules over captured traffic |
| Active scanner | Nuclei v3.11.1 engine (child process, downloaded and checksum-verified on first use) + curated frozen templates |

## Security by design

- **100% local** — your traffic stays on your machine
- **Per-install certificate** — each installation generates its own unique CA key; no shared key is shipped
- **Localhost only** — the proxy binds to `127.0.0.1`

## Roadmap

1. **Proxy engine** — intercepting proxy, HTTPS interception, SQLite storage, live traffic table, request/response detail view *(done)*
2. **Repeater** — plus proxy upstream chaining *(done)*
3. **Intercept** — pause, edit, forward and drop live requests and responses *(done)*
4. **Intruder** — §...§ payload positions, four attack types, payload sets, live counts, memory-only results *(done)*
5. **Passive scanner** — hand-written Go rules over captured traffic; sends nothing *(done)*
6. **Active scanner** — Nuclei engine with a curated, frozen template subset; counted before it runs, findings beside the passive ones *(done)*
7. **Windows installer** + download website (installer hosted on GitHub Releases) *(done — the installer is unsigned; code signing is a possible later step)*

**Planned enhancement (added 2026-12-20):** hex (byte-exact) editing in Intercept and Repeater, plus a "hold anyway" override for responses over the 1 MiB pause cap — so binary bodies such as images can be paused and edited byte for byte, Burp-style, instead of passing through. Until then, oversized and binary responses are never trapped: they pass through untouched with a notice.

## License

ProxyForge is free software, licensed under the [MIT License](LICENSE).

## Disclaimer

ProxyForge is a security testing tool. **Only test systems you own or are explicitly authorized to test.** The author is not responsible for misuse.
