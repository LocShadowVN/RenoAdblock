# RenoAdblock

**RenoAdblock** is a fast, cross-platform (**Windows, macOS, Linux**) desktop ad-blocking and privacy shield written **100% in Rust** with a friendly, accessible **iced** desktop UI.

Designed to bring **AdGuard Desktop-level** local protection with zero cloud telemetry and zero native C/Electron bloat, RenoAdblock filters ads, trackers, telemetry, tracking URL parameters, cosmetic ad slots, and CNAME-cloaked trackers directly on your machine.

---

## Key Features

### AdGuard-Grade Filter Engine (`reno-engine`)
- **Industry-Standard Filter Subscriptions** out of the box:
  - **EasyList** & **EasyPrivacy**
  - **AdGuard Base Filter**, **AdGuard Tracking Protection**, **AdGuard Annoyances**
  - **Peter Lowe's Ad & Tracking List**
  - **URLHaus Malicious URL Blocklist**
  - **OISD Small** & **ABPVN (Vietnamese)**
  - **Bundled Offline Starter Shield** (works immediately on first launch)
  - Add any custom remote `https://...` subscription URL or local `.txt` filter file
- **Full ABP / AdGuard / Hosts Syntax Support**:
  - Domain anchors (`||ads.example.com^`), wildcards (`*`), separators (`^`), URL prefixes (`|https://...`), regex (`/pattern/`)
  - Modifiers: `$third-party`/`$first-party`, `$domain=...`, `$script`, `$image`, `$stylesheet`, `$xhr`, `$subdocument`, `$ping`, `$websocket`, `$media`, `$font`, `$document`, `$important`, `$badfilter`, `$empty`, `$match-case`
  - Exception rules (`@@...`, `$document`, `$elemhide`, `$generichide`)
  - **AdGuard `$removeparam`** query-parameter stripping (exact, negated, and regex)
  - **Cosmetic Element Hiding (`##`, `#@#`)**, extended CSS (`#$#`, `:style()`), and safe anti-adblock/privacy scriptlets (`##+js(...)`, `#%#//scriptlet(...)`)
  - Hosts format (`0.0.0.0 domain.com`, `127.0.0.1 domain.com`) and plain domain lists

### Local HTTP/HTTPS MITM & SNI Proxy (`reno-proxy` + `reno-tls`)
- **Zero-Config SNI/Domain Blocking** immediately blocks ad/tracker domains on HTTPS `CONNECT` even before trusting a certificate.
- **Full HTTPS Deep Filtering (MITM)**: Generates a unique, per-device **ECDSA P-256 X.509v3 Root CA** locally (`0600` private key permissions on Unix; strictly verified upstream via `rustls` + `webpki-roots`), enabling sub-path filtering, `$removeparam`, Stealth Mode, and HTML cosmetic/scriptlet injection.
- **Smart Blocked Stubs**: Neutralizes blocked images with a 1x1 transparent GIF, blocked scripts/CSS with clean empty comments, and blocked pages with a clear shield block page.
- **HTTPS Bypass List**: Pre-configured bypass list for cert-pinned / OS-update domains, customizable in UI.

### Stealth Mode Privacy Shield
- Strips 60+ tracking URL parameters (`utm_*`, `fbclid`, `gclid`, `msclkid`, `igshid`, `mc_eid`, etc.)
- Sends **Global Privacy Control (`Sec-GPC: 1`)** & **Do-Not-Track (`DNT: 1`)**
- Hides cross-domain `Referer` headers
- Blocks third-party `Cookie` & `Set-Cookie` headers
- Strips tracking headers (`X-Client-Data`, `X-Forwarded-For`, `Via`, 3p `X-Requested-With`)
- Masks browser Client Hints (`Sec-CH-UA*`) and optional custom `User-Agent`
- Blocks WebRTC IP leaks & Topics/FLoC APIs via HTML scriptlets
- Blocks background `ping` / `navigator.sendBeacon` telemetry

### Built-in Local DNS Blocker & CNAME Uncloaking
- Local UDP DNS listener (`127.0.0.1:5353` by default) with TTL LRU cache
- Encrypted **DNS-over-HTTPS (DoH)** upstreams: Cloudflare (`1.1.1.1`), Quad9 (`9.9.9.9`), AdGuard DNS, Google DNS
- **CNAME Cloaking Defense**: Inspects upstream DNS answer chains and blocks first-party aliases pointing to hidden third-party trackers (e.g. `metrics.shop.com -> CNAME tracker.omtrdc.net`)
- Configurable `0.0.0.0`/`::` or `NXDOMAIN` sinkhole mode

### Friendly Cross-Platform Desktop UI (`reno-app` — `iced 0.14`)
- **Shield Dark** & **Trust Light** themes with WCAG >=4.5:1 contrast and geometric SVG icons
- Bilingual interface: **English** and **Tiếng Việt**
- **Dashboard**: Hero master shield toggle, 4 KPI cards, live 60-second streaming traffic chart, top blocked domains
- **Filter Lists**: Category filter, search, 1-click update all, custom URL subscriptions
- **Privacy Shield**: Granular Stealth Mode controls with plain-language descriptions
- **Filtering Log**: Live request inspector with 1-click **Block** / **Allow** actions
- **Rules & Tester**: Custom user rules editor, allowlist manager, and interactive URL rule tester
- **DNS & HTTPS**: One-click OS Root CA installer, proxy port config, DoH & CNAME settings
- **Cross-Platform OS Integration** (`reno-platform`): System proxy toggle, Root CA trust helper, and launch-at-startup for Windows, macOS, and Linux

---

## Workspace Structure

```text
RenoAdblock/
├── Cargo.toml                 # Workspace definition
├── crates/
│   ├── reno-core/             # Config (TOML), filter catalog, stats, ring-buffered log
│   ├── reno-engine/           # EasyList / EasyPrivacy / AdGuard / Hosts / Cosmetic engine
│   ├── reno-tls/              # Pure-Rust RFC 5280 X.509v3 Root CA & cached leaf signer
│   ├── reno-proxy/            # HTTP/HTTPS MITM proxy, Stealth Mode, HTML injector, DNS/DoH server
│   ├── reno-platform/         # Windows / macOS / Linux system proxy, CA install, autostart
│   └── reno-app/              # Cross-platform iced 0.14 desktop UI + headless CLI mode
├── design-system/             # Persisted UI design tokens (MASTER.md)
├── spec/                      # Architecture specification
└── .github/workflows/ci.yml   # Windows, macOS, and Linux CI/CD build & test matrix
```

---

## Quick Start

### Prerequisites
- Rust stable toolchain (`rustc >= 1.88`, `cargo`)
- On Linux: `libxkbcommon-dev`, `libwayland-dev`, `libx11-dev`, `libfontconfig1-dev`

### Run Desktop App
```bash
cargo run --release -p reno-app
```

### Run Headless Proxy/DNS Mode (CLI / Server)
```bash
cargo run --release -p reno-app -- --headless
```

### Run Full Test Suite
```bash
cargo test --workspace
```

---

## HTTPS Deep Filtering Setup

1. Launch **RenoAdblock** and open **DNS & HTTPS**.
2. Click **Install Root CA**:
   - **Windows**: Installs into Current User Trusted Root store via `certutil -user -addstore Root` (no Administrator prompt needed).
   - **macOS**: Installs into your login Keychain via `security add-trusted-cert`.
   - **Linux**: Installs into Chromium/Chrome/Brave NSS database (`~/.pki/nssdb`) automatically, and displays copyable system-wide (`update-ca-certificates` / `trust extract-compat`) and Firefox instructions.
3. Click **Enable System Proxy** on the Dashboard (or point any browser/app to `127.0.0.1:8888`).
4. Click **Update All Enabled** in **Filter Lists** to download full EasyList, EasyPrivacy, and AdGuard rulesets.

---

## License

MIT License — see [LICENSE](LICENSE).
