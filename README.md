# ProxyForge

**Intercept. Replay. Fuzz. Scan.**

ProxyForge is a free, local-first HTTP intercepting proxy for penetration testers, now in development. Capture HTTP/HTTPS traffic, read it in a live history table, and inspect request and response detail — with Repeater, Intruder, and scanning on the roadmap.

By [PeachTree Apps](https://github.com/agiftakis). Free and open source under the MIT license.

Landing page: https://proxyforge.vercel.app

> **Status: in development.** There is no public installer yet. The proxy core, SQLite traffic persistence, and live traffic UI are built and running locally; Repeater, Intruder, and the scanner are still to come.

## Working now (in development builds)

- **Intercepting proxy** — HTTP and HTTPS traffic capture on `127.0.0.1:8080`
- **HTTPS interception** — a per-install certificate authority generated on your own machine; never a shared key
- **Traffic history** — requests and responses persisted to a local SQLite database, with a live history table and request/response detail panel

## Planned

- **Repeater** — resend and tweak requests by hand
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

1. **Proxy engine** — intercepting proxy, HTTPS interception, SQLite storage, live traffic table, request/response detail view *(in progress)*
2. **Repeater**
3. **Intruder**
4. **Passive scanner**
5. **Active scanner** — Nuclei + ZAP rules
6. **Signed Windows installer** + download website (installer hosted on GitHub Releases)

## License

ProxyForge is free software, licensed under the [MIT License](LICENSE).

## Disclaimer

ProxyForge is a security testing tool. **Only test systems you own or are explicitly authorized to test.** The author is not responsible for misuse.
