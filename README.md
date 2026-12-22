# RenoAdblock

**RenoAdblock** is a fast, cross-platform (**Windows, macOS, Linux**) desktop ad-blocking and privacy shield written **100% in Rust** with a GPU-accelerated **iced** GUI, **1-click self-updater**, and native installers (`.deb`, Windows `Setup.exe`, macOS `.dmg`).

Designed to bring **AdGuard Desktop-class** local protection with zero cloud telemetry and zero Electron/WebView overhead, RenoAdblock filters ads, trackers, telemetry, tracking URL parameters, cosmetic & dynamic ExtendedCSS ad slots, `$$` HTML elements, WebSocket trackers, and CNAME-cloaked trackers directly on your machine.

---

## Features

### AdGuard-Grade Filter Engine (`reno-engine`)
- **Curated Filter Subscriptions** built in + background auto-updates:
  - **EasyList**, **EasyPrivacy**
  - **AdGuard Base Filter**, **AdGuard Tracking Protection**, **AdGuard Annoyances**
  - **Peter Lowe's Ad & Tracking List**, **URLHaus Malware**, **OISD Small**, **ABPVN (Vietnamese)**
  - **Bundled Offline Starter Shield** (instant protection on first launch)
  - Custom remote `https://...` URLs or local `.txt` filter files
- **Full ABP / uBlock Origin / AdGuard / Hosts Syntax**:
  - Network rules (`||domain^`, wildcards `*`, separators `^`, `|prefix`, `/regex/`)
  - Modifiers: `$third-party`/`$first-party`, `$domain=`, `$denyallow=`, `$method=`, resource types (`$script`, `$image`, `$xhr`, `$subdocument`, `$ping`, `$websocket`, `$document`, ...), `$important`, `$badfilter`, `$empty`, `$match-case`, `@@` exceptions (including `$stealth` exemptions)
  - **`$redirect` & `$redirect-rule` Surrogates (25+ built in)**: Drop-in stubs for `googlesyndication-adsbygoogle`, `googletagservices-gpt`, `google-analytics-analytics`, `google-analytics-ga`, `googletagmanager-gtm`, `google-ima3`, `amazon-apstag`, `fb-fbevents`, `prebid`, `criteo`, `taboola`, `outbrain`, `hotjar`, `clarity`, `sentry`, `scorecardresearch-beacon`, `doubleclick-instream-ad-status`, `prevent-bab`, `popads-dummy`, `noopvast-2.0`, `noopvmap-1.0`, `1x1-transparent.gif`, `2x2-transparent.png`, `noopjs`, `noopcss`, `noopframe`
  - **`$$` / `$@$` HTML Element Filtering**: Strips matching ad/anti-adblock `<script>`, `<div>`, `<iframe>` tags directly from HTML before the browser parses them
  - **`$csp=`** Content-Security-Policy header injection + **Strict CSP Nonce Compatibility** (reuses page `'nonce-...'` or injects a fresh cryptographic nonce without weakening CSP with `'unsafe-inline'`)
  - **`$replace=/regex/replacement/flags`** live HTML/JS/JSON response body rewriting
  - **`$responseheader=`** tracking response header stripping
  - **`$removeparam=`** exact, negated, and regex query-parameter stripping
  - **Cosmetic CSS (`##`, `#@#`, `#$#`, `:style()`)** + **Procedural ExtendedCSS** (`:has-text()`, `:contains()`, `:upward()`, `:matches-css()`, `:xpath()`, `:remove()`, `:-abp-has()`) with live `MutationObserver`
  - **45+ AdGuard/uBO Scriptlets** injected at the **very start of `<head>`** (before page scripts!): `json-prune` (with wildcard/array paths), `json-prune-fetch-response`, `json-prune-xhr-response`, reactive `set-constant` (`ytInitialPlayerResponse.*` trapping), `abort-on-property-read`, `abort-on-property-write`, `abort-current-inline-script`, `remove-node-text`, `spoof-css`, `set-attr`, `prevent-element-src-loading`, `prevent-refresh`, `strip-fetch-query-parameter`, `replace-fetch-response`, `xml-prune` (VAST/VMAP), `m3u-prune` (HLS), `prevent-setTimeout`, `prevent-setInterval`, `prevent-addEventListener`, `prevent-fetch`, `prevent-xhr`, `prevent-window-open`, `noeval`, `remove-attr`, `remove-class`, `nowebrtc`, `no-floc`, `hide-in-shadow-dom`, and more

### Zero-Buffer Streaming HTTP/1.1 + HTTP/2 + WebSocket MITM Proxy (`reno-proxy` + `reno-tls`)
- **ECDSA P-384 (SHA-384) Root CA & 45-Day Short-Lived Leaf Certs**: Generated uniquely per machine (`0600` key permissions on Unix; strictly verified upstream via `rustls` + `webpki-roots`), fully future-proof for Chrome/Edge/Apple **2027+ CA & short-lived certificate policies** (with 1-click upgrade from legacy P-256 CAs).
- **Zero-Buffer Streaming Architecture**: Streams large binary downloads, MP4/HLS video, `206 Partial Content`, `HEAD`/`204`/`304`, and **Server-Sent Events (`text/event-stream`)** incrementally with zero buffering delay, while transforming HTML/text cleanly across **`gzip`, `deflate`, `br` (Brotli), and `zstd` (Zstandard)**.
- **Full WebSocket (`ws://` & `wss://`) Support**: Evaluates `$websocket` block rules and relays allowed RFC 6455 upgrades seamlessly through HTTPS MITM.
- **Per-App Attribution & Per-App Filtering (No Kernel Driver Required)**: Automatically identifies local process names on Linux (`/proc`), Windows (`GetExtendedTcpTable`), and macOS (`lsof`), displays app badges in the Filtering Log, and supports 1-click app bypass or browser-only filtering mode.
- **HTTP/3 (QUIC) Downgrade + Optional Transparent Linux Mode**: Automatically strips `Alt-Svc` (`h3`/`quic`) headers, includes optional OS firewall UDP/443 toggle, dynamic `/proxy.pac` + `/__reno_status` endpoints, and optional Linux `nftables` transparent `SO_ORIGINAL_DST` + TLS SNI interception (`packaging/linux/transparent-redirect.sh`).
- **Auto-Learning Cert-Pinning Bypass** & **Stealth Mode** (60+ tracking URL params, `Sec-GPC`, `DNT`, 3P Referer/Cookie blocking, 1P self-destructing Cookie TTL, Client Hints masking, WebRTC guard, beacon blocking — honoring allowlist & `$stealth` exceptions).

### Local DNS Blocker & CNAME Cloaking Defense
- Local UDP DNS server (`127.0.0.1:5353`) with TTL LRU cache.
- Encrypted **DNS-over-HTTPS (DoH)**: Cloudflare (`1.1.1.1`), Quad9 (`9.9.9.9`), AdGuard DNS, Google DNS.
- **CNAME Cloaking Defense**: Inspects upstream CNAME chains and blocks first-party aliases pointing to hidden tracker domains.

### Native Desktop UX, 1-Click Self-Updater & OS Integration (`reno-app` + `reno-platform`)
- **Friendly `iced 0.14` (`wgpu`) UI**: Shield Dark & Trust Light themes, cached SVG icons, bilingual **English / Tiếng Việt**, real-time 60s traffic chart, live Filtering Log with 1-click Block/Allow/Bypass-App, interactive URL Rule Tester, and config backup export.
- **1-Click Self-Updater**: Checks GitHub Releases automatically, verifies cryptographic `SHA256SUMS.txt`, atomically overwrites the installed package/binary (`.deb`/`.tar.gz`, Windows `Setup.exe`/portable `.zip`, macOS `.tar.gz`/`.app`), and restarts RenoAdblock cleanly.
- **Native System Tray & Background Protection**: Minimizes cleanly to background/tray on close (`ksni` StatusNotifierItem on Linux; native tray on Windows & macOS), single-instance wakeup lock, explicit Quit button, plus headless daemon mode (`--headless`).

---

## Automated E2E Testing & CI Verification

Every commit and release runs two full E2E suites in GitHub Actions:
1. **Deterministic Full-Stack Offline E2E Matrix** (`crates/reno-proxy/tests/e2e_comprehensive.rs` on Linux, macOS, Windows): verifies HTTP methods (`HEAD`/`204`/`304`/`206`), live SSE streaming, 8.5 MB binary SHA-256 streaming, 10-stream multiplexed HTTP/2 MITM, HTTPS `$redirect` surrogates, strict CSP nonce reuse/injection, Brotli + `$$` HTML filtering, `Accept-Encoding` negotiation, `Alt-Svc` downgrade, `ws://` & `wss://` WebSocket echo + `$websocket` blocking, cert-pinning auto-bypass, Stealth + `$stealth` exemptions, Per-App attribution & bypass, DNS + CNAME uncloaking, `/proxy.pac`, and kill-switch.
2. **Live Real-Internet E2E Scorecard** (`RENO_LIVE_E2E=1 cargo test -p reno-proxy --test e2e_live_internet -- --nocapture`): downloads live EasyList, EasyPrivacy, AdGuard Base, Peter Lowe, and ABPVN, tests 10 real websites/APIs for reachability & non-breakage, tests 10 real ad/tracker endpoints for 100% blocking/surrogate rate, tests live DoH DNS, and publishes a full Markdown scorecard in GitHub Actions Summary.

---

## Downloads & Native Installers

Pre-built installers + `SHA256SUMS.txt` for all 3 platforms are published automatically in **GitHub Releases**:

| Platform | Installer | Portable |
|---|---|---|
| **Windows (x64)** | `RenoAdblock-1.1.0-Windows-x64-Setup.exe` (Inno Setup) | `RenoAdblock-1.1.0-Windows-x64-Portable.zip` |
| **macOS (Apple Silicon)** | `RenoAdblock-1.1.0-macOS-arm64.dmg` (`RenoAdblock.app`) | `RenoAdblock-1.1.0-macOS-arm64.tar.gz` |
| **Linux (Debian / Ubuntu)** | `renoadblock_1.1.0_amd64.deb` | `RenoAdblock-1.1.0-Linux-x64.tar.gz` |

### Install `.deb` on Debian / Ubuntu
```bash
sudo apt install ./renoadblock_1.1.0_amd64.deb libnss3-tools
```

---

## Build & Test from Source

### Prerequisites
- Rust stable toolchain (`rustc >= 1.88`, `cargo`)
- On Linux: `libxkbcommon-dev`, `libwayland-dev`, `libx11-dev`, `libfontconfig1-dev`, `dpkg-dev`

### Run, Test, or Package Locally
```bash
# Run desktop app
cargo run --release -p reno-app

# Run headless daemon (CLI / server)
cargo run --release -p reno-app -- --headless

# Run all unit & comprehensive offline E2E tests
cargo test --workspace

# Run live real-internet E2E benchmark & scorecard
RENO_LIVE_E2E=1 cargo test -p reno-proxy --test e2e_live_internet -- --nocapture

# Build Debian/Ubuntu .deb package (Linux)
cargo build --release -p reno-app
./packaging/linux/build-deb.sh 1.1.0 target/release/renoadblock

# Build macOS .dmg installer (macOS)
cargo build --release -p reno-app
./packaging/macos/build-dmg.sh 1.1.0 target/release/renoadblock

# Build Windows Setup.exe (Windows with Inno Setup 6)
cargo build --release -p reno-app
iscc /DAppVersion=1.1.0 packaging\windows\renoadblock.iss
```

See [packaging/windows/SIGNING.md](packaging/windows/SIGNING.md) for SignPath open-source code signing and Windows interception architecture details.

---

## License

MIT License — see [LICENSE](LICENSE).
