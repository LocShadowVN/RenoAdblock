# Windows Code Signing & Interception Architecture Guide

## 1. User-Mode Binary & Installer Signing (Future SignPath.io / SHA-256)
RenoAdblock ships unsigned user-mode binaries (`renoadblock.exe` and `RenoAdblock-*-Windows-x64-Setup.exe`) in early releases, verified by cryptographic **`SHA256SUMS.txt`** published on every GitHub Release (checked automatically by RenoAdblock's 1-click self-updater).

Once the repository grows an established community/userbase (required by [SignPath Foundation](https://signpath.org/) for free OSS signing), user-mode Windows binaries and the Inno Setup installer can be enrolled for Authenticode signing on protected `v*` release tags to remove Windows SmartScreen prompts.

## 2. Why RenoAdblock Uses User-Mode Per-App Interception Instead of an Unsigned Kernel Driver
- **SignPath.io signs user-mode executables and installers only** — Windows 10/11 **disallows loading unsigned or standard-signed `.sys` kernel-mode drivers** (including WFP kernel callouts). Kernel drivers require a paid EV Code Signing Certificate + Microsoft Partner Center Hardware Attestation Signing.
- Instead of risking BSODs or requiring users to enable Test Signing Mode, RenoAdblock achieves AdGuard-style **Per-App Attribution & Per-App Filtering** cleanly in user-mode with zero admin privileges:
  - Uses Win32 `iphlpapi.dll!GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) + `QueryFullProcessImageNameW` to identify every local client application connecting to the proxy.
  - Combines System Proxy + PAC (`/proxy.pac`) + `Alt-Svc` HTTP/3 downgrade + optional `netsh advfirewall` UDP/443 QUIC block.
  - On Linux, full transparent capture of proxy-ignoring apps is available via `packaging/linux/transparent-redirect.sh` (`nftables` REDIRECT + `SO_ORIGINAL_DST` + TLS SNI peeking) with zero custom kernel modules.
