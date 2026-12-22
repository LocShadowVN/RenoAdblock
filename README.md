# RenoAdblock

**RenoAdblock** is a fast, cross-platform (**Windows, macOS, Linux**) desktop ad-blocking and privacy shield written **100% in Rust** with a friendly **iced** GUI and native installers (`.deb`, Windows `Setup.exe`, macOS `.dmg`).

Designed to bring **AdGuard Desktop-class** local protection with zero cloud telemetry and zero Electron/WebView overhead, RenoAdblock filters ads, trackers, telemetry, tracking URL parameters, cosmetic & dynamic ExtendedCSS ad slots, and CNAME-cloaked trackers directly on your machine.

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
  - Modifiers: `$third-party`/`$first-party`, `$domain=`, `$denyallow=`, `$method=`, resource types (`$script`, `$image`, `$xhr`, `$subdocument`, `$ping`, `$websocket`, `$document`, ...), `$important`, `$badfilter`, `$empty`, `$match-case`, `@@` exceptions
  - **`$redirect` & `$redirect-rule` Surrogates**: Built-in drop-in stubs for `googlesyndication-adsbygoogle`, `google-analytics-analytics`, `google-analytics-ga`, `googletagmanager-gtm`, `google-ima3`, `amazon-apstag`, `scorecardresearch-beacon`, `doubleclick-instream-ad-status`, `prevent-bab`, `popads-dummy`, `1x1-transparent.gif`, `2x2-transparent.png`, `noopjs`, `noopcss`, `noopframe`
  - **`$csp=`** Content-Security-Policy header injection (blocks inline popunders & ad scripts)
  - **`$replace=/regex/replacement/flags`** live HTML/JS/JSON response body rewriting
  - **`$responseheader=`** tracking response header stripping
  - **`$removeparam=`** exact, negated, and regex query-parameter stripping
  - **Cosmetic CSS (`##`, `#@#`, `#$#`, `:style()`)** + **Procedural ExtendedCSS** (`:has-text()`, `:contains()`, `:upward()`, `:matches-css()`, `:xpath()`, `:remove()`, `:-abp-has()`) with live `MutationObserver`
  - **30+ AdGuard/uBO Scriptlets** (`json-prune`, `json-prune-fetch-response`, `json-prune-xhr-response`, `abort-on-property-read`, `abort-on-property-write`, `abort-current-inline-script`, `set-constant`, `prevent-setTimeout`, `prevent-setInterval`, `prevent-addEventListener`, `prevent-fetch`, `prevent-xhr`, `prevent-window-open`, `noeval`, `remove-attr`, `remove-class`, `nowebrtc`, `no-floc`, `hide-in-shadow-dom`, ...)

### HTTP/1.1 + HTTP/2 MITM Proxy & Stealth Mode (`reno-proxy` + `reno-tls`)
- **HTTP/2 (ALPN `h2`) & HTTP/1.1** on both browser-facing MITM and upstream connections.
- **Full Decompression (`gzip`, `deflate`, `br` Brotli, `zstd` Zstandard)** for reliable `$replace`, cosmetic CSS, ExtendedCSS, and scriptlet injection on modern CDNs.
- **Pure-Rust ECDSA P-256 X.509v3 Root CA** generated uniquely per machine (`0600` key permissions on Unix; strictly verified upstream via `rustls` + `webpki-roots`).
- **Auto-Learning Cert-Pinning Bypass**: Automatically detects apps that reject custom CAs (banking, Discord, Steam, etc.) and bypasses them smoothly on retry.
- **Stealth Mode**: 60+ tracking URL parameters stripped (`utm_*`, `fbclid`, `gclid`, `msclkid`, ...), `Sec-GPC: 1`, `DNT: 1`, cross-site `Referer` hiding, third-party `Cookie`/`Set-Cookie` blocking, optional **self-destructing first-party cookies (TTL)**, Client Hints (`Sec-CH-UA*`) & tracking header stripping, WebRTC IP leak guard, and ping/beacon blocking.

### Local DNS Blocker & CNAME Cloaking Defense
- Local UDP DNS server (`127.0.0.1:5353`) with TTL LRU cache.
- Encrypted **DNS-over-HTTPS (DoH)**: Cloudflare (`1.1.1.1`), Quad9 (`9.9.9.9`), AdGuard DNS, Google DNS.
- **CNAME Cloaking Defense**: Inspects upstream CNAME chains and blocks first-party aliases pointing to hidden tracker domains.

### Native Desktop UX & OS Integration (`reno-app` + `reno-platform`)
- **Friendly `iced 0.14` UI**: Shield Dark & Trust Light themes, crisp vector SVG icons, bilingual **English / Tiếng Việt**, real-time 60s traffic chart, live Filtering Log with 1-click Block/Allow, interactive URL Rule Tester, and config backup export.
- **Native System Tray**: Minimize to tray on close (`ksni` StatusNotifierItem on Linux; native tray on Windows & macOS) + headless daemon mode (`--headless`).
- **One-Click OS & Browser Setup**:
  - System Proxy toggle (Windows Registry + WinINet refresh, macOS `networksetup`, Linux GNOME/KDE)
  - Automatic Root CA installation into Windows Root Store, macOS Keychain, Linux Chromium/Chrome/Brave NSS DB, **and Firefox profiles / Enterprise `policies.json`**
  - Launch at OS startup & background scheduled filter list auto-updates

---

## Downloads & Native Installers

Pre-built installers for all 3 platforms are produced automatically in **GitHub Releases** and **GitHub Actions Artifacts**:

| Platform | Installer | Portable |
|---|---|---|
| **Windows (x64)** | `RenoAdblock-1.0.0-Windows-x64-Setup.exe` (Inno Setup) | `RenoAdblock-1.0.0-Windows-x64-Portable.zip` |
| **macOS (Apple Silicon / Intel)** | `RenoAdblock-1.0.0-macOS-*.dmg` (`RenoAdblock.app`) | `RenoAdblock-1.0.0-macOS-*.tar.gz` |
| **Linux (Debian / Ubuntu)** | `renoadblock_1.0.0_amd64.deb` | `RenoAdblock-1.0.0-Linux-x64.tar.gz` |

### Install `.deb` on Debian / Ubuntu
```bash
sudo apt install ./renoadblock_1.0.0_amd64.deb
```

---

## Build from Source

### Prerequisites
- Rust stable toolchain (`rustc >= 1.88`, `cargo`)
- On Linux: `libxkbcommon-dev`, `libwayland-dev`, `libx11-dev`, `libfontconfig1-dev`, `dpkg-dev`

### Run or Package Locally
```bash
# Run desktop app
cargo run --release -p reno-app

# Run headless daemon (CLI / server)
cargo run --release -p reno-app -- --headless

# Run all unit & end-to-end tests
cargo test --workspace

# Build Debian/Ubuntu .deb package (Linux)
cargo build --release -p reno-app
./packaging/linux/build-deb.sh 1.0.0 target/release/renoadblock

# Build macOS .dmg installer (macOS)
cargo build --release -p reno-app
./packaging/macos/build-dmg.sh 1.0.0 target/release/renoadblock

# Build Windows Setup.exe (Windows with Inno Setup 6)
cargo build --release -p reno-app
iscc /DAppVersion=1.0.0 packaging\windows\renoadblock.iss
```

---

## License

MIT License — see [LICENSE](LICENSE).
