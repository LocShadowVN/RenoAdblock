//! Automatic Firefox / LibreWolf Root CA trust installation across Linux, macOS, and Windows.
//! Patches every discovered Firefox NSS `cert9.db` profile (zero admin required) and writes
//! Enterprise `policies.json` when distribution paths are writable.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct FirefoxCaStatus {
    pub profiles_found: usize,
    pub profiles_installed: usize,
    pub policies_written: bool,
}

pub fn install_firefox_root_ca(cert_pem_path: &Path) -> FirefoxCaStatus {
    let mut status = FirefoxCaStatus::default();
    let profiles = discover_firefox_profiles();
    status.profiles_found = profiles.len();

    let cert_str = cert_pem_path.to_string_lossy().to_string();
    for profile in &profiles {
        let db_arg = format!("sql:{}", profile.display());
        let ok = Command::new("certutil")
            .args([
                "-d",
                &db_arg,
                "-A",
                "-t",
                "C,,",
                "-n",
                "RenoAdblock Local Root CA",
                "-i",
                &cert_str,
            ])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            status.profiles_installed += 1;
        }
    }

    // Attempt Enterprise Policies `policies.json` where writable (covers Firefox on Windows/macOS/Linux)
    for policy_dir in candidate_policy_dirs() {
        if write_firefox_policy(&policy_dir, cert_pem_path).is_ok() {
            status.policies_written = true;
            break;
        }
    }

    status
}

pub fn discover_firefox_profiles() -> Vec<PathBuf> {
    let mut bases = Vec::new();
    if let Some(home) = dirs::home_dir() {
        #[cfg(target_os = "linux")]
        {
            bases.push(home.join(".mozilla/firefox"));
            bases.push(home.join("snap/firefox/common/.mozilla/firefox"));
            bases.push(home.join(".var/app/org.mozilla.firefox/.mozilla/firefox"));
            bases.push(home.join(".librewolf"));
        }
        #[cfg(target_os = "macos")]
        {
            bases.push(home.join("Library/Application Support/Firefox/Profiles"));
            bases.push(home.join("Library/Application Support/LibreWolf/Profiles"));
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(roaming) = dirs::config_dir() {
                bases.push(roaming.join("Mozilla\\Firefox\\Profiles"));
                bases.push(roaming.join("LibreWolf\\Profiles"));
            }
            let _ = home;
        }
    }

    let mut profiles = Vec::new();
    for base in bases {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && p.join("cert9.db").exists() {
                profiles.push(p);
            }
        }
    }
    profiles
}

fn candidate_policy_dirs() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        vec![
            PathBuf::from("/etc/firefox/policies"),
            PathBuf::from("/usr/lib/firefox/distribution"),
            PathBuf::from("/usr/lib64/firefox/distribution"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        vec![PathBuf::from(
            "/Applications/Firefox.app/Contents/Resources/distribution",
        )]
    }
    #[cfg(target_os = "windows")]
    {
        vec![
            PathBuf::from(r"C:\Program Files\Mozilla Firefox\distribution"),
            PathBuf::from(r"C:\Program Files (x86)\Mozilla Firefox\distribution"),
        ]
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

fn write_firefox_policy(dir: &Path, cert_pem_path: &Path) -> Result<(), std::io::Error> {
    if !dir.parent().map(|p| p.exists()).unwrap_or(false) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "Firefox distribution parent missing",
        ));
    }
    fs::create_dir_all(dir)?;
    let policy_file = dir.join("policies.json");

    let mut root: serde_json::Value = if policy_file.exists() {
        fs::read_to_string(&policy_file)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_else(|| serde_json::json!({}))
    } else {
        serde_json::json!({})
    };

    let cert_str = cert_pem_path.to_string_lossy().to_string();
    let policies = root
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("invalid JSON"))?
        .entry("policies")
        .or_insert_with(|| serde_json::json!({}));
    let certs = policies
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("invalid policies"))?
        .entry("Certificates")
        .or_insert_with(|| serde_json::json!({}));
    let certs_obj = certs
        .as_object_mut()
        .ok_or_else(|| std::io::Error::other("invalid Certificates"))?;
    certs_obj.insert("ImportEnterpriseRoots".into(), serde_json::json!(true));
    let install_arr = certs_obj
        .entry("Install")
        .or_insert_with(|| serde_json::json!([]));
    if let Some(arr) = install_arr.as_array_mut()
        && !arr.iter().any(|v| v.as_str() == Some(cert_str.as_str()))
    {
        arr.push(serde_json::Value::String(cert_str));
    }

    let formatted = serde_json::to_string_pretty(&root).map_err(std::io::Error::other)?;
    fs::write(policy_file, formatted)
}
