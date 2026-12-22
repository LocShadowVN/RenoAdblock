# Windows Code Signing & Interception Architecture Guide

## 1. User-Mode Binary & Installer Signing (SignPath.io Open Source)
RenoAdblock ships unsigned user-mode binaries (`renoadblock.exe` and `RenoAdblock-*-Windows-x64-Setup.exe`) in default CI builds. To eliminate Windows SmartScreen warnings for end users, open-source projects can apply for free code signing via [SignPath Foundation](https://signpath.org/):

1. Apply at `https://signpath.org/apply` referencing `https://github.com/LocShadowVN/RenoAdblock` (MIT license).
2. Configure a SignPath Project + Signing Policy triggered only from protected `v*` tags in GitHub Actions.
3. Add `SIGNPATH_API_TOKEN`, `SIGNPATH_ORG_ID`, and `SIGNPATH_PROJECT_SLUG` secrets to the GitHub repository and submit `dist/RenoAdblock-*-Windows-x64-Setup.exe` & `target/release/renoadblock.exe` before publishing `SHA256SUMS.txt`.

## 2. Why RenoAdblock Uses User-Mode Per-App Interception Instead of an Unsigned Kernel Driver
- **SignPath.io signs user-mode executables and installers only** — Windows 10/11 **disallows loading unsigned or standard-signed `.sys` kernel-mode drivers** (including WFP kernel callouts). Kernel drivers require a paid EV Code Signing Certificate + Microsoft Partner Center Hardware Attestation Signing.
- Instead of risking BSODs or requiring users to enable Test Signing Mode, RenoAdblock achieves AdGuard-style **Per-App Attribution & Per-App Filtering** cleanly in user-mode with zero admin privileges:
  - Uses Win32 `iphlpapi.dll!GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) + `QueryFullProcessImageNameW` to identify every local client application connecting to the proxy.
  - Combines System Proxy + PAC (`/proxy.pac`) + `Alt-Svc` HTTP/3 downgrade + optional `netsh advfirewall` UDP/443 QUIC block.
  - On Linux, full transparent capture of proxy-ignoring apps is available via `packaging/linux/transparent-redirect.sh` (`nftables` REDIRECT + `SO_ORIGINAL_DST` + TLS SNI peeking) with zero custom kernel modules.
