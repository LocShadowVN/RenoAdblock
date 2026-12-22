//! Optional OS firewall helper to block outbound QUIC (UDP/443), forcing browsers
//! to negotiate HTTP/2 over TCP through RenoAdblock instead of bypassing via HTTP/3.

use crate::PlatformError;

#[derive(Debug, Clone)]
pub struct FirewallReport {
    pub enabled: bool,
    pub message: String,
    pub manual_cmd: String,
}

pub fn set_quic_udp_443_block(enable: bool) -> Result<FirewallReport, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        set_quic_linux(enable)
    }
    #[cfg(target_os = "windows")]
    {
        set_quic_windows(enable)
    }
    #[cfg(target_os = "macos")]
    {
        set_quic_macos(enable)
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        Err(PlatformError::Unsupported(format!(
            "QUIC firewall toggle ({enable}) unsupported on this platform"
        )))
    }
}

#[cfg(target_os = "linux")]
fn set_quic_linux(enable: bool) -> Result<FirewallReport, PlatformError> {
    use std::process::Command;

    let cmd = if enable {
        "nft add table inet renoadblock_quic && nft 'add chain inet renoadblock_quic output { type filter hook output priority 0; policy accept; }' && nft add rule inet renoadblock_quic output udp dport 443 reject"
    } else {
        "nft delete table inet renoadblock_quic"
    };

    if let Ok(out) = Command::new("pkexec").args(["sh", "-c", cmd]).output()
        && out.status.success()
    {
        return Ok(FirewallReport {
            enabled: enable,
            message: if enable {
                "Blocked outbound UDP/443 (QUIC) via nftables — browsers now route cleanly over HTTP/2."
                    .into()
            } else {
                "Removed RenoAdblock UDP/443 (QUIC) nftables rule.".into()
            },
            manual_cmd: format!("sudo sh -c \"{cmd}\""),
        });
    }

    Ok(FirewallReport {
        enabled: false,
        message: "Administrator permission required to change nftables UDP/443 rule. Run the command below manually if needed."
            .into(),
        manual_cmd: format!("sudo sh -c \"{cmd}\""),
    })
}

#[cfg(target_os = "windows")]
fn set_quic_windows(enable: bool) -> Result<FirewallReport, PlatformError> {
    use std::process::Command;

    let rule_name = "RenoAdblock Block QUIC UDP 443";
    let args: Vec<&str> = if enable {
        vec![
            "advfirewall",
            "firewall",
            "add",
            "rule",
            "name=RenoAdblock Block QUIC UDP 443",
            "dir=out",
            "action=block",
            "protocol=UDP",
            "remoteport=443",
        ]
    } else {
        vec![
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            "name=RenoAdblock Block QUIC UDP 443",
        ]
    };

    let manual_cmd = format!("netsh {}", args.join(" "));
    if let Ok(out) = Command::new("netsh").args(&args).output()
        && out.status.success()
    {
        return Ok(FirewallReport {
            enabled: enable,
            message: if enable {
                format!("Added Windows Firewall rule '{rule_name}'.")
            } else {
                format!("Removed Windows Firewall rule '{rule_name}'.")
            },
            manual_cmd,
        });
    }

    Ok(FirewallReport {
        enabled: false,
        message: "Run RenoAdblock (or Terminal) as Administrator to modify Windows Firewall UDP/443 rules."
            .into(),
        manual_cmd,
    })
}

#[cfg(target_os = "macos")]
fn set_quic_macos(enable: bool) -> Result<FirewallReport, PlatformError> {
    let manual_cmd = if enable {
        "echo 'block drop out quick proto udp from any to any port 443' | sudo pfctl -a renoadblock_quic -f - && sudo pfctl -E"
    } else {
        "sudo pfctl -a renoadblock_quic -F all"
    };
    Ok(FirewallReport {
        enabled: false,
        message: "macOS pf firewall requires sudo. Alt-Svc HTTP/3 downgrade is already active automatically inside RenoAdblock."
            .into(),
        manual_cmd: manual_cmd.to_string(),
    })
}
