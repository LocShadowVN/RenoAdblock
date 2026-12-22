pub mod firefox_ca;
pub mod firewall;
pub mod process;
pub mod tray;
pub mod updater;

pub use firefox_ca::{install_firefox_root_ca, FirefoxCaStatus};
pub use firewall::{set_quic_udp_443_block, FirewallReport};
pub use process::{resolve_local_client_app, ClientAppInfo};
pub use tray::{TrayCommand, TrayHandle};
pub use updater::{
    check_for_app_update, download_and_install_update, extract_expected_sha256, is_newer_version,
    parse_semver, select_release_asset, verify_sha256, AppUpdateInfo, ReleaseAssetInfo,
    UpdateInstallKind, UpdateInstallPlan,
};

use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("OS command failed: {0}")]
    Command(String),
    #[error("Unsupported environment: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone)]
pub struct SystemProxyReport {
    pub enabled: bool,
    pub endpoint: String,
    pub message: String,
    pub shell_snippet: String,
}

#[derive(Debug, Clone)]
pub struct CaInstallReport {
    pub installed_automatically: bool,
    pub summary: String,
    pub manual_steps: String,
}

pub fn platform_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "Windows"
    }
    #[cfg(target_os = "macos")]
    {
        "macOS"
    }
    #[cfg(target_os = "linux")]
    {
        "Linux"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        "Desktop"
    }
}

pub fn proxy_env_snippet(host: &str, port: u16) -> String {
    #[cfg(target_os = "windows")]
    {
        format!("$env:HTTP_PROXY=\"http://{host}:{port}\"; $env:HTTPS_PROXY=\"http://{host}:{port}\"")
    }
    #[cfg(not(target_os = "windows"))]
    {
        format!("export http_proxy=http://{host}:{port} https_proxy=http://{host}:{port} no_proxy=localhost,127.0.0.1")
    }
}

pub fn open_path_in_file_manager(path: &Path) -> Result<(), PlatformError> {
    open::that(path).map_err(|e| PlatformError::Command(e.to_string()))
}

/// Checks whether the OS system HTTP/HTTPS proxy is currently pointing at `host:port`.
pub fn is_system_proxy_active(host: &str, port: u16) -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = std::process::Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
            .output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("manual")
        {
            let h_ok = std::process::Command::new("gsettings")
                .args(["get", "org.gnome.system.proxy.http", "host"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains(host))
                .unwrap_or(false);
            let p_ok = std::process::Command::new("gsettings")
                .args(["get", "org.gnome.system.proxy.http", "port"])
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == port.to_string())
                .unwrap_or(false);
            if h_ok && p_ok {
                return true;
            }
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        let port_str = port.to_string();
        for svc in list_macos_services() {
            if let Ok(out) = std::process::Command::new("networksetup")
                .args(["-getwebproxy", &svc])
                .output()
                && out.status.success()
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                if txt.contains("Enabled: Yes")
                    && txt.contains(host)
                    && txt.contains(&port_str)
                {
                    return true;
                }
            }
        }
        false
    }

    #[cfg(target_os = "windows")]
    {
        let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        let enabled = std::process::Command::new("reg")
            .args(["query", key, "/v", "ProxyEnable"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("0x1"))
            .unwrap_or(false);
        if !enabled {
            return false;
        }
        let endpoint = format!("{host}:{port}");
        std::process::Command::new("reg")
            .args(["query", key, "/v", "ProxyServer"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains(&endpoint))
            .unwrap_or(false)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = (host, port);
        false
    }
}

/// Checks whether `RenoAdblock Local Root CA` is installed in the OS or browser trust store.
pub fn is_root_ca_trusted() -> bool {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/usr/local/share/ca-certificates/renoadblock-root-ca.crt").exists()
            || Path::new("/etc/ca-certificates/trust-source/anchors/renoadblock-root-ca.crt")
                .exists()
        {
            return true;
        }
        if let Some(home) = dirs::home_dir() {
            let nssdb = home.join(".pki/nssdb");
            if nssdb.exists() {
                let db_arg = format!("sql:{}", nssdb.display());
                if run_cmd(
                    "certutil",
                    &["-d", &db_arg, "-L", "-n", "RenoAdblock Local Root CA"],
                ) {
                    return true;
                }
            }
        }
        for profile in firefox_ca::discover_firefox_profiles() {
            let db_arg = format!("sql:{}", profile.display());
            if run_cmd(
                "certutil",
                &["-d", &db_arg, "-L", "-n", "RenoAdblock Local Root CA"],
            ) {
                return true;
            }
        }
        false
    }

    #[cfg(target_os = "macos")]
    {
        let keychain = dirs::home_dir()
            .map(|h| h.join("Library/Keychains/login.keychain-db"))
            .unwrap_or_else(|| std::path::PathBuf::from("login.keychain-db"));
        std::process::Command::new("security")
            .args([
                "find-certificate",
                "-c",
                "RenoAdblock Local Root CA",
                &keychain.to_string_lossy(),
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("certutil")
            .args(["-user", "-verifystore", "Root", "RenoAdblock Local Root CA"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        false
    }
}

pub fn enable_system_proxy(host: &str, port: u16) -> Result<SystemProxyReport, PlatformError> {
    let endpoint = format!("{host}:{port}");
    let snippet = proxy_env_snippet(host, port);

    #[cfg(target_os = "linux")]
    {
        enable_linux_proxy(host, port, &endpoint, &snippet)
    }

    #[cfg(target_os = "macos")]
    {
        enable_macos_proxy(host, port, &endpoint, &snippet)
    }

    #[cfg(target_os = "windows")]
    {
        enable_windows_proxy(host, port, &endpoint, &snippet)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(PlatformError::Unsupported(
            "System proxy auto-configuration is only supported on Windows, macOS, and Linux."
                .to_string(),
        ))
    }
}

pub fn disable_system_proxy() -> Result<SystemProxyReport, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        disable_linux_proxy()
    }

    #[cfg(target_os = "macos")]
    {
        disable_macos_proxy()
    }

    #[cfg(target_os = "windows")]
    {
        disable_windows_proxy()
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok(SystemProxyReport {
            enabled: false,
            endpoint: String::new(),
            message: "System proxy disabled.".to_string(),
            shell_snippet: String::new(),
        })
    }
}

pub fn install_root_ca(cert_pem_path: &Path) -> Result<CaInstallReport, PlatformError> {
    if !cert_pem_path.exists() {
        return Err(PlatformError::Command(format!(
            "Certificate file not found: {}",
            cert_pem_path.display()
        )));
    }

    #[cfg(target_os = "windows")]
    {
        install_ca_windows(cert_pem_path)
    }

    #[cfg(target_os = "macos")]
    {
        install_ca_macos(cert_pem_path)
    }

    #[cfg(target_os = "linux")]
    {
        install_ca_linux(cert_pem_path)
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok(CaInstallReport {
            installed_automatically: false,
            summary: "Export and import the Root CA manually in your browser trust store."
                .to_string(),
            manual_steps: cert_pem_path.display().to_string(),
        })
    }
}

pub fn set_launch_at_startup(enabled: bool) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()?;

    #[cfg(target_os = "linux")]
    {
        let dir = dirs::config_dir()
            .ok_or_else(|| PlatformError::Unsupported("No XDG config dir".into()))?
            .join("autostart");
        let file = dir.join("renoadblock.desktop");
        if enabled {
            std::fs::create_dir_all(&dir)?;
            let desktop = format!(
                "[Desktop Entry]\nType=Application\nName=RenoAdblock\nComment=Local Ad & Privacy Shield\nExec=\"{}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n",
                exe.display()
            );
            std::fs::write(file, desktop)?;
        } else if file.exists() {
            std::fs::remove_file(file)?;
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let dir = dirs::home_dir()
            .ok_or_else(|| PlatformError::Unsupported("No HOME dir".into()))?
            .join("Library/LaunchAgents");
        let file = dir.join("dev.renoadblock.app.plist");
        if enabled {
            std::fs::create_dir_all(&dir)?;
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>dev.renoadblock.app</string><key>ProgramArguments</key><array><string>{}</string></array><key>RunAtLoad</key><true/></dict></plist>\n",
                exe.display()
            );
            std::fs::write(file, plist)?;
        } else if file.exists() {
            std::fs::remove_file(file)?;
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        let reg_key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        if enabled {
            let status = Command::new("reg")
                .args([
                    "add",
                    reg_key,
                    "/v",
                    "RenoAdblock",
                    "/t",
                    "REG_SZ",
                    "/d",
                    &format!("\"{}\"", exe.display()),
                    "/f",
                ])
                .status()?;
            if !status.success() {
                return Err(PlatformError::Command("Failed to add startup registry key".into()));
            }
        } else {
            let _ = Command::new("reg")
                .args(["delete", reg_key, "/v", "RenoAdblock", "/f"])
                .status();
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = (enabled, exe);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn run_cmd(bin: &str, args: &[&str]) -> bool {
    std::process::Command::new(bin)
        .args(args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn enable_linux_proxy(
    host: &str,
    port: u16,
    endpoint: &str,
    snippet: &str,
) -> Result<SystemProxyReport, PlatformError> {
    let port_str = port.to_string();
    let mut configured = Vec::new();

    // GNOME / GTK desktop environments
    if run_cmd("gsettings", &["set", "org.gnome.system.proxy", "mode", "manual"]) {
        let _ = run_cmd("gsettings", &["set", "org.gnome.system.proxy.http", "host", host]);
        let _ = run_cmd("gsettings", &["set", "org.gnome.system.proxy.http", "port", &port_str]);
        let _ = run_cmd("gsettings", &["set", "org.gnome.system.proxy.https", "host", host]);
        let _ = run_cmd("gsettings", &["set", "org.gnome.system.proxy.https", "port", &port_str]);
        let _ = run_cmd(
            "gsettings",
            &[
                "set",
                "org.gnome.system.proxy",
                "ignore-hosts",
                "['localhost', '127.0.0.0/8', '::1']",
            ],
        );
        configured.push("GNOME");
    }

    // KDE Plasma 6 / 5
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if run_cmd(
            kwrite,
            &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "1"],
        ) {
            let proxy_url = format!("http://{host}:{port}");
            let _ = run_cmd(
                kwrite,
                &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpProxy", &proxy_url],
            );
            let _ = run_cmd(
                kwrite,
                &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "httpsProxy", &proxy_url],
            );
            configured.push("KDE");
            break;
        }
    }

    let message = if configured.is_empty() {
        format!(
            "No GNOME/KDE session detected. Configure browser proxy to {endpoint} or export shell variables."
        )
    } else {
        format!(
            "System proxy enabled on {} ({endpoint}).",
            configured.join(" + ")
        )
    };

    Ok(SystemProxyReport {
        enabled: !configured.is_empty(),
        endpoint: endpoint.to_string(),
        message,
        shell_snippet: snippet.to_string(),
    })
}

#[cfg(target_os = "linux")]
fn disable_linux_proxy() -> Result<SystemProxyReport, PlatformError> {
    let _ = run_cmd("gsettings", &["set", "org.gnome.system.proxy", "mode", "none"]);
    for kwrite in ["kwriteconfig6", "kwriteconfig5"] {
        if run_cmd(
            kwrite,
            &["--file", "kioslaverc", "--group", "Proxy Settings", "--key", "ProxyType", "0"],
        ) {
            break;
        }
    }
    Ok(SystemProxyReport {
        enabled: false,
        endpoint: String::new(),
        message: "Linux system proxy restored to direct connection.".to_string(),
        shell_snippet: "unset http_proxy https_proxy".to_string(),
    })
}

#[cfg(target_os = "linux")]
fn install_ca_linux(cert_pem_path: &Path) -> Result<CaInstallReport, PlatformError> {
    let mut notes = Vec::new();
    let mut installed = false;

    // 1. User-level NSS database (Chrome, Chromium, Brave, Edge, Vivaldi) — requires NO sudo!
    if let Some(home) = dirs::home_dir() {
        let nssdb = home.join(".pki/nssdb");
        if !nssdb.exists() && std::fs::create_dir_all(&nssdb).is_ok() {
            let db_arg = format!("sql:{}", nssdb.display());
            let _ = run_cmd("certutil", &["-d", &db_arg, "-N", "--empty-password"]);
        }
        if nssdb.exists() {
            let db_arg = format!("sql:{}", nssdb.display());
            let cert_str = cert_pem_path.to_string_lossy().to_string();
            let ok = run_cmd(
                "certutil",
                &[
                    "-d",
                    &db_arg,
                    "-A",
                    "-t",
                    "CT,C,C",
                    "-n",
                    "RenoAdblock Local Root CA",
                    "-i",
                    &cert_str,
                ],
            );
            if ok {
                installed = true;
                notes.push("Installed into Chromium/Chrome NSS trust store (~/.pki/nssdb).".to_string());
            }
        }
    }

    // 2. Automatic Firefox / LibreWolf profiles + Enterprise Policies
    let ff = firefox_ca::install_firefox_root_ca(cert_pem_path);
    if ff.profiles_installed > 0 {
        installed = true;
        notes.push(format!(
            "Installed into {} Firefox profile(s) automatically.",
            ff.profiles_installed
        ));
    }
    if ff.policies_written {
        installed = true;
        notes.push("Configured Firefox Enterprise Policies (policies.json).".to_string());
    }

    let cert_disp = cert_pem_path.display();
    let manual = format!(
        "System-wide Linux trust (Debian/Ubuntu):\n  sudo cp \"{cert_disp}\" /usr/local/share/ca-certificates/renoadblock-root-ca.crt && sudo update-ca-certificates\n\
         Fedora/Arch:\n  sudo cp \"{cert_disp}\" /etc/ca-certificates/trust-source/anchors/ && sudo trust extract-compat"
    );

    let summary = if installed {
        notes.join(" ")
    } else {
        "Certificate ready. Import into browser or run the system trust command below.".to_string()
    };

    Ok(CaInstallReport {
        installed_automatically: installed,
        summary,
        manual_steps: manual,
    })
}

#[cfg(target_os = "macos")]
fn list_macos_services() -> Vec<String> {
    let out = std::process::Command::new("networksetup")
        .arg("-listallnetworkservices")
        .output();
    let Ok(output) = out else {
        return vec!["Wi-Fi".to_string()];
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .skip(1)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*'))
        .map(ToString::to_string)
        .collect()
}

#[cfg(target_os = "macos")]
fn enable_macos_proxy(
    host: &str,
    port: u16,
    endpoint: &str,
    snippet: &str,
) -> Result<SystemProxyReport, PlatformError> {
    let port_str = port.to_string();
    let services = list_macos_services();
    let mut updated = 0usize;
    for svc in &services {
        let ok1 = std::process::Command::new("networksetup")
            .args(["-setwebproxy", svc, host, &port_str])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let ok2 = std::process::Command::new("networksetup")
            .args(["-setsecurewebproxy", svc, host, &port_str])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        let _ = std::process::Command::new("networksetup")
            .args(["-setproxybypassdomains", svc, "localhost", "127.0.0.1", "::1"])
            .status();
        if ok1 && ok2 {
            updated += 1;
        }
    }
    Ok(SystemProxyReport {
        enabled: updated > 0,
        endpoint: endpoint.to_string(),
        message: format!("Configured macOS Web & Secure Web Proxy on {updated} network service(s)."),
        shell_snippet: snippet.to_string(),
    })
}

#[cfg(target_os = "macos")]
fn disable_macos_proxy() -> Result<SystemProxyReport, PlatformError> {
    for svc in list_macos_services() {
        let _ = std::process::Command::new("networksetup")
            .args(["-setwebproxystate", &svc, "off"])
            .status();
        let _ = std::process::Command::new("networksetup")
            .args(["-setsecurewebproxystate", &svc, "off"])
            .status();
    }
    Ok(SystemProxyReport {
        enabled: false,
        endpoint: String::new(),
        message: "macOS system proxy disabled across network services.".to_string(),
        shell_snippet: "unset http_proxy https_proxy".to_string(),
    })
}

#[cfg(target_os = "macos")]
fn install_ca_macos(cert_pem_path: &Path) -> Result<CaInstallReport, PlatformError> {
    let keychain = dirs::home_dir()
        .map(|h| h.join("Library/Keychains/login.keychain-db"))
        .unwrap_or_else(|| std::path::PathBuf::from("login.keychain-db"));
    let output = std::process::Command::new("security")
        .args([
            "add-trusted-cert",
            "-r",
            "trustRoot",
            "-k",
            &keychain.to_string_lossy(),
            &cert_pem_path.to_string_lossy(),
        ])
        .output()?;
    let ff = firefox_ca::install_firefox_root_ca(cert_pem_path);
    let installed = output.status.success() || ff.profiles_installed > 0 || ff.policies_written;
    let mut parts = Vec::new();
    if output.status.success() {
        parts.push("Installed RenoAdblock Root CA into your macOS login keychain.".to_string());
    } else {
        parts.push(format!(
            "macOS keychain: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if ff.profiles_installed > 0 || ff.policies_written {
        parts.push(format!(
            "Firefox trust configured ({} profile(s)).",
            ff.profiles_installed
        ));
    }
    Ok(CaInstallReport {
        installed_automatically: installed,
        summary: parts.join(" "),
        manual_steps: format!(
            "Open Keychain Access -> import \"{}\" -> Trust -> Always Trust.",
            cert_pem_path.display()
        ),
    })
}

#[cfg(target_os = "windows")]
fn enable_windows_proxy(
    host: &str,
    port: u16,
    endpoint: &str,
    snippet: &str,
) -> Result<SystemProxyReport, PlatformError> {
    use std::process::Command;
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let status1 = Command::new("reg")
        .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f"])
        .status()?;
    let status2 = Command::new("reg")
        .args(["add", key, "/v", "ProxyServer", "/t", "REG_SZ", "/d", endpoint, "/f"])
        .status()?;
    let _ = Command::new("reg")
        .args([
            "add",
            key,
            "/v",
            "ProxyOverride",
            "/t",
            "REG_SZ",
            "/d",
            "localhost;127.0.0.1;<local>",
            "/f",
        ])
        .status();
    notify_windows_inet_change();

    if !status1.success() || !status2.success() {
        return Err(PlatformError::Command(
            "Failed to write Windows Internet Settings proxy registry keys".into(),
        ));
    }
    Ok(SystemProxyReport {
        enabled: true,
        endpoint: endpoint.to_string(),
        message: format!("Windows system proxy enabled ({host}:{port})."),
        shell_snippet: snippet.to_string(),
    })
}

#[cfg(target_os = "windows")]
fn disable_windows_proxy() -> Result<SystemProxyReport, PlatformError> {
    use std::process::Command;
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let _ = Command::new("reg")
        .args(["add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f"])
        .status();
    notify_windows_inet_change();
    Ok(SystemProxyReport {
        enabled: false,
        endpoint: String::new(),
        message: "Windows system proxy disabled.".to_string(),
        shell_snippet: String::new(),
    })
}

#[cfg(target_os = "windows")]
fn notify_windows_inet_change() {
    let script = r#"
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class WinInet {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);
}
"@
[WinInet]::InternetSetOption([IntPtr]::Zero, 39, [IntPtr]::Zero, 0) | Out-Null
[WinInet]::InternetSetOption([IntPtr]::Zero, 37, [IntPtr]::Zero, 0) | Out-Null
"#;
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", script])
        .status();
}

#[cfg(target_os = "windows")]
fn install_ca_windows(cert_pem_path: &Path) -> Result<CaInstallReport, PlatformError> {
    let output = std::process::Command::new("certutil")
        .args(["-user", "-addstore", "Root", &cert_pem_path.to_string_lossy()])
        .output()?;
    let ff = firefox_ca::install_firefox_root_ca(cert_pem_path);
    let installed = output.status.success() || ff.profiles_installed > 0 || ff.policies_written;
    let mut parts = Vec::new();
    if output.status.success() {
        parts.push("Installed RenoAdblock Root CA into Windows Current User Trusted Root store.".to_string());
    } else {
        parts.push(format!(
            "certutil returned: {}",
            String::from_utf8_lossy(&output.stdout).trim()
        ));
    }
    if ff.profiles_installed > 0 || ff.policies_written {
        parts.push(format!(
            "Firefox trust configured ({} profile(s)).",
            ff.profiles_installed
        ));
    }
    Ok(CaInstallReport {
        installed_automatically: installed,
        summary: parts.join(" "),
        manual_steps: format!(
            "Double-click \"{}\" -> Install Certificate -> Current User -> Trusted Root Certification Authorities.",
            cert_pem_path.display()
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_platform_snippet_and_name() {
        assert!(!platform_name().is_empty());
        let snip = proxy_env_snippet("127.0.0.1", 8888);
        assert!(snip.contains("127.0.0.1:8888"));
    }
}
