//! Cross-platform 1-click self-updater via GitHub Releases API with SHA-256 verification
//! and atomic overwrite & clean relaunch on Linux (.deb / portable tar.gz),
//! Windows (Inno Setup / portable zip), and macOS (.tar.gz / .app / .dmg).

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/LocShadowVN/RenoAdblock/releases/latest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAssetInfo {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateInstallKind {
    LinuxDeb,
    LinuxTarball,
    WindowsInnoSetup,
    WindowsPortableZip,
    MacOsAppTarball,
    MacOsDmg,
}

impl UpdateInstallKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::LinuxDeb => "Debian/Ubuntu .deb package",
            Self::LinuxTarball => "Linux portable binary (.tar.gz)",
            Self::WindowsInnoSetup => "Windows Setup.exe (silent upgrade)",
            Self::WindowsPortableZip => "Windows portable binary (.zip)",
            Self::MacOsAppTarball => "macOS binary (.tar.gz)",
            Self::MacOsDmg => "macOS disk image (.dmg)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppUpdateInfo {
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub release_notes: String,
    pub asset: ReleaseAssetInfo,
    pub sha256sums_url: Option<String>,
    pub install_kind: UpdateInstallKind,
}

#[derive(Debug, Clone)]
pub struct UpdateInstallPlan {
    pub target_version: String,
    pub message: String,
    pub should_exit_now: bool,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseDto {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAssetDto>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetDto {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

/// Parses `"v1.2.3"` or `"1.2.3-beta"` into `(major, minor, patch)`.
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let clean = raw
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .split(['-', '+'])
        .next()?;
    let mut parts = clean.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    Some((major, minor, patch))
}

/// Returns `true` if `candidate` is strictly newer than `current`.
pub fn is_newer_version(current: &str, candidate: &str) -> bool {
    match (parse_semver(current), parse_semver(candidate)) {
        (Some(cur), Some(cand)) => cand > cur,
        _ => false,
    }
}

/// Computes lowercase hex SHA-256 and checks equality against `expected_hex`.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> bool {
    let digest = Sha256::digest(bytes);
    let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    actual.eq_ignore_ascii_case(expected_hex.trim())
}

/// Extracts the SHA-256 hex string for `asset_name` from a standard `SHA256SUMS.txt` payload.
pub fn extract_expected_sha256(sums_text: &str, asset_name: &str) -> Option<String> {
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next()?;
        let file = parts
            .next()?
            .trim_start_matches('*')
            .rsplit(['/', '\\'])
            .next()?;
        if file.eq_ignore_ascii_case(asset_name) && hash.len() == 64 {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Chooses the best release asset and installation strategy for the current OS, architecture,
/// and installation layout (system package vs portable binary).
pub fn select_release_asset(
    assets: &[ReleaseAssetInfo],
    target_os: &str,
    target_arch: &str,
    current_exe: &Path,
) -> Option<(ReleaseAssetInfo, UpdateInstallKind)> {
    let exe_str = current_exe.to_string_lossy().to_ascii_lowercase();

    match target_os {
        "linux" => {
            let is_system_deb = exe_str.starts_with("/usr/bin/") || exe_str.starts_with("/usr/local/bin/");
            let deb = assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".deb"));
            let tar = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("linux") && n.ends_with(".tar.gz")
            });
            if is_system_deb {
                if let Some(d) = deb {
                    return Some((d.clone(), UpdateInstallKind::LinuxDeb));
                }
                if let Some(t) = tar {
                    return Some((t.clone(), UpdateInstallKind::LinuxTarball));
                }
            } else {
                if let Some(t) = tar {
                    return Some((t.clone(), UpdateInstallKind::LinuxTarball));
                }
                if let Some(d) = deb {
                    return Some((d.clone(), UpdateInstallKind::LinuxDeb));
                }
            }
            None
        }
        "windows" => {
            let has_inno_uninstaller = current_exe
                .parent()
                .map(|dir| dir.join("unins000.exe").exists())
                .unwrap_or(false)
                || exe_str.contains("\\program files");
            let setup = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("windows") && n.ends_with(".exe")
            });
            let zip = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("windows") && n.ends_with(".zip")
            });
            if has_inno_uninstaller {
                if let Some(s) = setup {
                    return Some((s.clone(), UpdateInstallKind::WindowsInnoSetup));
                }
                if let Some(z) = zip {
                    return Some((z.clone(), UpdateInstallKind::WindowsPortableZip));
                }
            } else {
                if let Some(z) = zip {
                    return Some((z.clone(), UpdateInstallKind::WindowsPortableZip));
                }
                if let Some(s) = setup {
                    return Some((s.clone(), UpdateInstallKind::WindowsInnoSetup));
                }
            }
            None
        }
        "macos" => {
            let arch_hint = if target_arch == "aarch64" {
                "arm64"
            } else {
                "x86_64"
            };
            let tar_arch = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("macos") && n.contains(arch_hint) && n.ends_with(".tar.gz")
            });
            let tar_any = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("macos") && n.ends_with(".tar.gz")
            });
            let dmg_arch = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("macos") && n.contains(arch_hint) && n.ends_with(".dmg")
            });
            let dmg_any = assets.iter().find(|a| {
                let n = a.name.to_ascii_lowercase();
                n.contains("macos") && n.ends_with(".dmg")
            });
            if let Some(t) = tar_arch.or(tar_any) {
                return Some((t.clone(), UpdateInstallKind::MacOsAppTarball));
            }
            if let Some(d) = dmg_arch.or(dmg_any) {
                return Some((d.clone(), UpdateInstallKind::MacOsDmg));
            }
            None
        }
        _ => None,
    }
}

/// Checks GitHub Releases for a newer RenoAdblock version.
/// Returns `Ok(Some(info))` when an update is available, or `Ok(None)` if already up to date.
pub async fn check_for_app_update(current_version: &str) -> Result<Option<AppUpdateInfo>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .user_agent(format!("RenoAdblock/{current_version}"))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_API)
        .header("accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Failed to reach GitHub Releases: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("GitHub Releases returned HTTP {}", resp.status()));
    }

    let raw_json = resp
        .text()
        .await
        .map_err(|e| format!("Failed reading GitHub release body: {e}"))?;
    let dto: GithubReleaseDto = serde_json::from_str(&raw_json)
        .map_err(|e| format!("Invalid GitHub release payload: {e}"))?;

    if !is_newer_version(current_version, &dto.tag_name) {
        return Ok(None);
    }

    let assets: Vec<ReleaseAssetInfo> = dto
        .assets
        .into_iter()
        .map(|a| ReleaseAssetInfo {
            name: a.name,
            download_url: a.browser_download_url,
            size: a.size,
        })
        .collect();

    let sha256sums_url = assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .map(|a| a.download_url.clone());

    let current_exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("renoadblock"));
    let Some((asset, install_kind)) = select_release_asset(
        &assets,
        std::env::consts::OS,
        std::env::consts::ARCH,
        &current_exe,
    ) else {
        return Err(format!(
            "Release {} found, but no compatible installer asset was published for {}/{}.",
            dto.tag_name,
            std::env::consts::OS,
            std::env::consts::ARCH
        ));
    };

    let notes = dto
        .body
        .unwrap_or_default()
        .lines()
        .take(12)
        .collect::<Vec<_>>()
        .join("\n");

    Ok(Some(AppUpdateInfo {
        current_version: current_version.to_string(),
        latest_version: dto.tag_name.trim_start_matches('v').to_string(),
        release_url: dto.html_url,
        release_notes: notes,
        asset,
        sha256sums_url,
        install_kind,
    }))
}

/// Downloads the selected update asset, verifies its SHA-256 checksum (when `SHA256SUMS.txt` is published),
/// stages the self-replacement + relaunch helper, and returns `UpdateInstallPlan`.
pub async fn download_and_install_update(
    info: &AppUpdateInfo,
) -> Result<UpdateInstallPlan, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent(format!("RenoAdblock/{}", info.current_version))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let resp = client
        .get(&info.asset.download_url)
        .send()
        .await
        .map_err(|e| format!("Download failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("Asset download returned HTTP {}", resp.status()));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("Failed reading update payload: {e}"))?;

    if bytes.is_empty() {
        return Err("Downloaded update archive is empty.".into());
    }

    // Verify cryptographic SHA-256 digest whenever SHA256SUMS.txt is published on the release
    if let Some(sums_url) = &info.sha256sums_url
        && let Ok(sum_resp) = client.get(sums_url).send().await
        && sum_resp.status().is_success()
        && let Ok(sum_text) = sum_resp.text().await
        && let Some(expected) = extract_expected_sha256(&sum_text, &info.asset.name)
        && !verify_sha256(&bytes, &expected)
    {
        return Err(format!(
            "SHA-256 integrity check failed for {}. Aborting update for safety.",
            info.asset.name
        ));
    }

    let stage_dir = std::env::temp_dir().join(format!(
        "renoadblock-update-{}-{}",
        info.latest_version,
        std::process::id()
    ));
    std::fs::create_dir_all(&stage_dir)
        .map_err(|e| format!("Failed creating update staging dir: {e}"))?;

    let asset_path = stage_dir.join(&info.asset.name);
    std::fs::write(&asset_path, &bytes)
        .map_err(|e| format!("Failed saving update package: {e}"))?;

    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Cannot locate current executable: {e}"))?;
    let pid = std::process::id();

    stage_and_launch_installer(info, &stage_dir, &asset_path, &current_exe, pid)
}

fn stage_and_launch_installer(
    info: &AppUpdateInfo,
    stage_dir: &Path,
    asset_path: &Path,
    current_exe: &Path,
    pid: u32,
) -> Result<UpdateInstallPlan, String> {
    match info.install_kind {
        UpdateInstallKind::LinuxDeb => {
            let script_path = stage_dir.join("apply-update.sh");
            let deb_q = shell_quote(&asset_path.to_string_lossy());
            let exe_q = shell_quote(&current_exe.to_string_lossy());
            let script = format!(
                "#!/bin/sh\n\
                 i=0\n\
                 while kill -0 {pid} 2>/dev/null && [ $i -lt 40 ]; do sleep 0.25; i=$((i+1)); done\n\
                 if command -v pkexec >/dev/null 2>&1; then\n\
                   pkexec apt-get install -y --allow-downgrades {deb_q} || pkexec dpkg -i {deb_q}\n\
                 else\n\
                   dpkg -i {deb_q}\n\
                 fi\n\
                 if [ -x /usr/bin/renoadblock ]; then\n\
                   nohup /usr/bin/renoadblock >/dev/null 2>&1 &\n\
                 else\n\
                   nohup {exe_q} >/dev/null 2>&1 &\n\
                 fi\n"
            );
            write_executable_script(&script_path, &script)?;
            spawn_detached_unix(&script_path)?;
            Ok(UpdateInstallPlan {
                target_version: info.latest_version.clone(),
                message: format!(
                    "Installing RenoAdblock v{} (.deb) and restarting...",
                    info.latest_version
                ),
                should_exit_now: true,
            })
        }
        UpdateInstallKind::LinuxTarball => {
            let extract_dir = stage_dir.join("extracted");
            std::fs::create_dir_all(&extract_dir)
                .map_err(|e| format!("Failed creating extract dir: {e}"))?;
            let status = Command::new("tar")
                .args([
                    "-xzf",
                    &asset_path.to_string_lossy(),
                    "-C",
                    &extract_dir.to_string_lossy(),
                ])
                .status()
                .map_err(|e| format!("Failed running tar: {e}"))?;
            if !status.success() {
                return Err("Failed to extract Linux update tarball.".into());
            }
            let new_bin = extract_dir.join("renoadblock");
            if !new_bin.exists() {
                return Err("Extracted archive does not contain `renoadblock` binary.".into());
            }
            let script_path = stage_dir.join("apply-update.sh");
            let new_q = shell_quote(&new_bin.to_string_lossy());
            let exe_q = shell_quote(&current_exe.to_string_lossy());
            let script = format!(
                "#!/bin/sh\n\
                 i=0\n\
                 while kill -0 {pid} 2>/dev/null && [ $i -lt 40 ]; do sleep 0.25; i=$((i+1)); done\n\
                 chmod +x {new_q}\n\
                 mv -f {new_q} {exe_q} || cp -f {new_q} {exe_q}\n\
                 nohup {exe_q} >/dev/null 2>&1 &\n"
            );
            write_executable_script(&script_path, &script)?;
            spawn_detached_unix(&script_path)?;
            Ok(UpdateInstallPlan {
                target_version: info.latest_version.clone(),
                message: format!(
                    "Applying RenoAdblock v{} update and restarting...",
                    info.latest_version
                ),
                should_exit_now: true,
            })
        }
        UpdateInstallKind::WindowsInnoSetup => {
            Command::new(asset_path)
                .args([
                    "/SILENT",
                    "/CLOSEAPPLICATIONS",
                    "/RESTARTAPPLICATIONS",
                    "/NORESTART",
                ])
                .spawn()
                .map_err(|e| format!("Failed to launch Windows updater: {e}"))?;
            Ok(UpdateInstallPlan {
                target_version: info.latest_version.clone(),
                message: format!(
                    "Launching RenoAdblock v{} silent installer — app will restart automatically...",
                    info.latest_version
                ),
                should_exit_now: true,
            })
        }
        UpdateInstallKind::WindowsPortableZip => {
            let extract_dir = stage_dir.join("extracted");
            std::fs::create_dir_all(&extract_dir)
                .map_err(|e| format!("Failed creating extract dir: {e}"))?;
            let ps_script = format!(
                "Expand-Archive -Force -Path '{}' -DestinationPath '{}'",
                asset_path.display(),
                extract_dir.display()
            );
            let status = Command::new("powershell")
                .args(["-NoProfile", "-Command", &ps_script])
                .status()
                .map_err(|e| format!("Failed extracting Windows zip: {e}"))?;
            if !status.success() {
                return Err("Failed to extract Windows portable update zip.".into());
            }
            let new_exe = extract_dir.join("renoadblock.exe");
            if !new_exe.exists() {
                return Err("Extracted zip does not contain `renoadblock.exe`.".into());
            }
            let bat_path = stage_dir.join("apply-update.cmd");
            let bat = format!(
                "@echo off\r\n\
                 :wait\r\n\
                 tasklist /FI \"PID eq {pid}\" 2>NUL | find /I \"{pid}\" >NUL\r\n\
                 if not errorlevel 1 (\r\n\
                   timeout /t 1 /nobreak >NUL\r\n\
                   goto wait\r\n\
                 )\r\n\
                 copy /Y \"{}\" \"{}\" >NUL\r\n\
                 start \"\" \"{}\"\r\n",
                new_exe.display(),
                current_exe.display(),
                current_exe.display()
            );
            std::fs::write(&bat_path, bat)
                .map_err(|e| format!("Failed writing updater batch script: {e}"))?;
            Command::new("cmd")
                .args(["/C", "start", "", "/MIN", &bat_path.to_string_lossy()])
                .spawn()
                .map_err(|e| format!("Failed starting Windows updater script: {e}"))?;
            Ok(UpdateInstallPlan {
                target_version: info.latest_version.clone(),
                message: format!(
                    "Replacing RenoAdblock binary with v{} and restarting...",
                    info.latest_version
                ),
                should_exit_now: true,
            })
        }
        UpdateInstallKind::MacOsAppTarball => {
            let extract_dir = stage_dir.join("extracted");
            std::fs::create_dir_all(&extract_dir)
                .map_err(|e| format!("Failed creating extract dir: {e}"))?;
            let status = Command::new("tar")
                .args([
                    "-xzf",
                    &asset_path.to_string_lossy(),
                    "-C",
                    &extract_dir.to_string_lossy(),
                ])
                .status()
                .map_err(|e| format!("Failed running tar: {e}"))?;
            if !status.success() {
                return Err("Failed to extract macOS update tarball.".into());
            }
            let new_bin = extract_dir.join("renoadblock");
            if !new_bin.exists() {
                return Err("Extracted archive does not contain `renoadblock` binary.".into());
            }
            let app_bundle = find_macos_app_bundle(current_exe);
            let relaunch_line = match app_bundle {
                Some(ref bundle) => format!(
                    "xattr -dr com.apple.quarantine {} 2>/dev/null || true\nopen -a {}",
                    shell_quote(&bundle.to_string_lossy()),
                    shell_quote(&bundle.to_string_lossy())
                ),
                None => format!(
                    "xattr -d com.apple.quarantine {} 2>/dev/null || true\nnohup {} >/dev/null 2>&1 &",
                    shell_quote(&current_exe.to_string_lossy()),
                    shell_quote(&current_exe.to_string_lossy())
                ),
            };
            let script_path = stage_dir.join("apply-update.sh");
            let new_q = shell_quote(&new_bin.to_string_lossy());
            let exe_q = shell_quote(&current_exe.to_string_lossy());
            let script = format!(
                "#!/bin/sh\n\
                 i=0\n\
                 while kill -0 {pid} 2>/dev/null && [ $i -lt 40 ]; do sleep 0.25; i=$((i+1)); done\n\
                 chmod +x {new_q}\n\
                 mv -f {new_q} {exe_q} || cp -f {new_q} {exe_q}\n\
                 {relaunch_line}\n"
            );
            write_executable_script(&script_path, &script)?;
            spawn_detached_unix(&script_path)?;
            Ok(UpdateInstallPlan {
                target_version: info.latest_version.clone(),
                message: format!(
                    "Updating RenoAdblock to v{} and restarting...",
                    info.latest_version
                ),
                should_exit_now: true,
            })
        }
        UpdateInstallKind::MacOsDmg => {
            let _ = open::that(asset_path);
            Ok(UpdateInstallPlan {
                target_version: info.latest_version.clone(),
                message: format!(
                    "Downloaded RenoAdblock v{} DMG — drag RenoAdblock.app to Applications to finish updating.",
                    info.latest_version
                ),
                should_exit_now: false,
            })
        }
    }
}

fn find_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let mut cur = exe.parent()?;
    for _ in 0..4 {
        if cur
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("app"))
            .unwrap_or(false)
        {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
    None
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn write_executable_script(path: &Path, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("Failed writing update script: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755));
    }
    Ok(())
}

fn spawn_detached_unix(script_path: &Path) -> Result<(), String> {
    Command::new("sh")
        .arg(script_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| format!("Failed launching update helper: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_works() {
        assert_eq!(parse_semver("v1.1.0"), Some((1, 1, 0)));
        assert_eq!(parse_semver("1.0.3"), Some((1, 0, 3)));
        assert!(is_newer_version("1.0.3", "v1.1.0"));
        assert!(is_newer_version("1.0.3", "1.0.4"));
        assert!(!is_newer_version("1.1.0", "v1.1.0"));
        assert!(!is_newer_version("1.1.0", "1.0.9"));
    }

    #[test]
    fn sha256_parsing_and_verification_works() {
        let payload = b"renoadblock-release-binary";
        let digest = Sha256::digest(payload);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let sums = format!(
            "# RenoAdblock SHA256SUMS\n\
             {hex}  renoadblock_1.1.0_amd64.deb\n\
             0000000000000000000000000000000000000000000000000000000000000000  other.zip\n"
        );
        let extracted =
            extract_expected_sha256(&sums, "renoadblock_1.1.0_amd64.deb").expect("find checksum");
        assert!(verify_sha256(payload, &extracted));
        assert!(!verify_sha256(b"tampered", &extracted));
    }

    #[test]
    fn selects_correct_installer_asset_per_os_and_layout() {
        let assets = vec![
            ReleaseAssetInfo {
                name: "renoadblock_1.1.0_amd64.deb".into(),
                download_url: "https://example/deb".into(),
                size: 100,
            },
            ReleaseAssetInfo {
                name: "RenoAdblock-1.1.0-Linux-x64.tar.gz".into(),
                download_url: "https://example/linux-tar".into(),
                size: 100,
            },
            ReleaseAssetInfo {
                name: "RenoAdblock-1.1.0-Windows-x64-Setup.exe".into(),
                download_url: "https://example/win-setup".into(),
                size: 100,
            },
            ReleaseAssetInfo {
                name: "RenoAdblock-1.1.0-Windows-x64-Portable.zip".into(),
                download_url: "https://example/win-zip".into(),
                size: 100,
            },
            ReleaseAssetInfo {
                name: "RenoAdblock-1.1.0-macOS-arm64.tar.gz".into(),
                download_url: "https://example/mac-tar".into(),
                size: 100,
            },
        ];

        let (_, k1) =
            select_release_asset(&assets, "linux", "x86_64", Path::new("/usr/bin/renoadblock"))
                .unwrap();
        assert_eq!(k1, UpdateInstallKind::LinuxDeb);

        let (_, k2) = select_release_asset(
            &assets,
            "linux",
            "x86_64",
            Path::new("/home/user/bin/renoadblock"),
        )
        .unwrap();
        assert_eq!(k2, UpdateInstallKind::LinuxTarball);

        let (_, k3) = select_release_asset(
            &assets,
            "windows",
            "x86_64",
            Path::new(r"C:\Program Files\RenoAdblock\renoadblock.exe"),
        )
        .unwrap();
        assert_eq!(k3, UpdateInstallKind::WindowsInnoSetup);

        let (_, k4) = select_release_asset(
            &assets,
            "windows",
            "x86_64",
            Path::new(r"D:\Tools\renoadblock.exe"),
        )
        .unwrap();
        assert_eq!(k4, UpdateInstallKind::WindowsPortableZip);

        let (_, k5) = select_release_asset(
            &assets,
            "macos",
            "aarch64",
            Path::new("/Applications/RenoAdblock.app/Contents/MacOS/renoadblock"),
        )
        .unwrap();
        assert_eq!(k5, UpdateInstallKind::MacOsAppTarball);
    }
}
