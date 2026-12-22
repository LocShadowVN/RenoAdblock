use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Language {
    #[default]
    English,
    Vietnamese,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum FilterCategory {
    Ads,
    Privacy,
    Annoyances,
    Security,
    Regional,
    Custom,
}

impl FilterCategory {
    pub fn label(self, lang: Language) -> &'static str {
        match (self, lang) {
            (Self::Ads, Language::English) => "Ad Blocking",
            (Self::Ads, Language::Vietnamese) => "Chặn quảng cáo",
            (Self::Privacy, Language::English) => "Privacy & Trackers",
            (Self::Privacy, Language::Vietnamese) => "Quyền riêng tư",
            (Self::Annoyances, Language::English) => "Annoyances",
            (Self::Annoyances, Language::Vietnamese) => "Phiền toái",
            (Self::Security, Language::English) => "Security & Malware",
            (Self::Security, Language::Vietnamese) => "Bảo mật & Mã độc",
            (Self::Regional, Language::English) => "Regional",
            (Self::Regional, Language::Vietnamese) => "Khu vực",
            (Self::Custom, Language::English) => "Custom",
            (Self::Custom, Language::Vietnamese) => "Tùy chỉnh",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilterSubscription {
    pub id: String,
    pub name: String,
    pub description: String,
    pub url: String,
    pub category: FilterCategory,
    pub enabled: bool,
    #[serde(default)]
    pub builtin: bool,
    #[serde(default)]
    pub rule_count: usize,
    #[serde(default)]
    pub last_updated: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_error: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AppFilterMode {
    #[default]
    AllExceptBypassed,
    OnlyIncluded,
}

fn default_app_include_list() -> Vec<String> {
    vec![
        "firefox".to_string(),
        "firefox-esr".to_string(),
        "chrome".to_string(),
        "chromium".to_string(),
        "brave".to_string(),
        "msedge".to_string(),
        "vivaldi".to_string(),
        "opera".to_string(),
        "safari".to_string(),
        "zen".to_string(),
        "librewolf".to_string(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub bind_addr: String,
    pub port: u16,
    pub https_filtering: bool,
    pub auto_system_proxy: bool,
    #[serde(default = "default_true")]
    pub http2_enabled: bool,
    #[serde(default = "default_true")]
    pub auto_pinning_bypass: bool,
    #[serde(default = "default_true")]
    pub strip_alt_svc_http3: bool,
    #[serde(default)]
    pub block_quic_udp_443: bool,
    #[serde(default)]
    pub transparent_port: u16,
    #[serde(default)]
    pub app_filter_mode: AppFilterMode,
    #[serde(default)]
    pub app_bypass_list: Vec<String>,
    #[serde(default = "default_app_include_list")]
    pub app_include_list: Vec<String>,
    pub https_bypass_domains: Vec<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1".to_string(),
            port: 8888,
            // Start in safe SNI/Domain mode until the user installs & trusts the local Root CA
            https_filtering: false,
            auto_system_proxy: false,
            http2_enabled: true,
            auto_pinning_bypass: true,
            strip_alt_svc_http3: true,
            block_quic_udp_443: false,
            transparent_port: 0,
            app_filter_mode: AppFilterMode::AllExceptBypassed,
            app_bypass_list: Vec::new(),
            app_include_list: default_app_include_list(),
            https_bypass_domains: default_https_bypass_domains(),
        }
    }
}

impl ProxyConfig {
    /// Returns `true` if traffic from `app_name` should bypass HTTPS MITM & filtering.
    pub fn should_bypass_app(&self, app_name: Option<&str>) -> bool {
        let Some(raw) = app_name else {
            return false;
        };
        let norm = normalize_app_name(raw);
        if norm.is_empty() {
            return false;
        }
        match self.app_filter_mode {
            AppFilterMode::AllExceptBypassed => self
                .app_bypass_list
                .iter()
                .any(|entry| app_name_matches(&norm, entry)),
            AppFilterMode::OnlyIncluded => !self
                .app_include_list
                .iter()
                .any(|entry| app_name_matches(&norm, entry)),
        }
    }
}

pub fn normalize_app_name(name: &str) -> String {
    let trimmed = name.trim().to_ascii_lowercase();
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&trimmed);
    base.strip_suffix(".exe").unwrap_or(base).to_string()
}

fn app_name_matches(norm_app: &str, rule: &str) -> bool {
    let r = normalize_app_name(rule);
    if r.is_empty() {
        return false;
    }
    norm_app == r || norm_app.starts_with(&format!("{r}-")) || norm_app.starts_with(&format!("{r}."))
}

pub fn default_https_bypass_domains() -> Vec<String> {
    vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "apple.com".to_string(),
        "icloud.com".to_string(),
        "windowsupdate.com".to_string(),
        "update.microsoft.com".to_string(),
        "ocsp.digicert.com".to_string(),
        "ocsp.pki.goog".to_string(),
        "accounts.google.com".to_string(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DnsUpstream {
    #[default]
    CloudflareDoH,
    Quad9DoH,
    AdGuardDoH,
    GoogleDoH,
    CustomUdp(String),
    CustomDoH(String),
}

impl DnsUpstream {
    pub fn display_name(&self) -> String {
        match self {
            Self::CloudflareDoH => "Cloudflare DoH (1.1.1.1)".to_string(),
            Self::Quad9DoH => "Quad9 DoH (9.9.9.9)".to_string(),
            Self::AdGuardDoH => "AdGuard DNS DoH".to_string(),
            Self::GoogleDoH => "Google DoH (8.8.8.8)".to_string(),
            Self::CustomUdp(addr) => format!("Custom UDP ({addr})"),
            Self::CustomDoH(url) => format!("Custom DoH ({url})"),
        }
    }

    pub fn doh_url(&self) -> Option<&str> {
        match self {
            Self::CloudflareDoH => Some("https://1.1.1.1/dns-query"),
            Self::Quad9DoH => Some("https://9.9.9.9/dns-query"),
            Self::AdGuardDoH => Some("https://dns.adguard-dns.com/dns-query"),
            Self::GoogleDoH => Some("https://8.8.8.8/dns-query"),
            Self::CustomDoH(url) => Some(url.as_str()),
            Self::CustomUdp(_) => None,
        }
    }

    pub fn udp_fallback(&self) -> &str {
        match self {
            Self::CloudflareDoH => "1.1.1.1:53",
            Self::Quad9DoH => "9.9.9.9:53",
            Self::AdGuardDoH => "94.140.14.14:53",
            Self::GoogleDoH => "8.8.8.8:53",
            Self::CustomUdp(addr) => addr.as_str(),
            Self::CustomDoH(_) => "1.1.1.1:53",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DnsBlockMode {
    #[default]
    ZeroIp,
    NxDomain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsConfig {
    pub enabled: bool,
    pub bind_addr: String,
    pub port: u16,
    pub upstream: DnsUpstream,
    pub block_cname_cloaking: bool,
    pub block_mode: DnsBlockMode,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: "127.0.0.1".to_string(),
            port: 5353,
            upstream: DnsUpstream::CloudflareDoH,
            block_cname_cloaking: true,
            block_mode: DnsBlockMode::ZeroIp,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StealthConfig {
    pub enabled: bool,
    pub strip_tracking_params: bool,
    pub send_dnt: bool,
    pub send_gpc: bool,
    pub hide_referrer_third_party: bool,
    pub block_third_party_cookies: bool,
    pub strip_tracking_headers: bool,
    pub mask_client_hints: bool,
    pub mask_user_agent: bool,
    pub custom_user_agent: String,
    pub block_webrtc_leak: bool,
    pub cosmetic_filtering: bool,
    #[serde(default = "default_true")]
    pub extended_css: bool,
    pub block_beacons: bool,
    /// Optional self-destructing first-party cookie cap in minutes (0 = disabled).
    #[serde(default)]
    pub cookie_ttl_minutes: u32,
}

impl Default for StealthConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strip_tracking_params: true,
            send_dnt: true,
            send_gpc: true,
            hide_referrer_third_party: true,
            block_third_party_cookies: true,
            strip_tracking_headers: true,
            mask_client_hints: true,
            mask_user_agent: false,
            custom_user_agent:
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                    .to_string(),
            block_webrtc_leak: true,
            cosmetic_filtering: true,
            extended_css: true,
            block_beacons: true,
            cookie_ttl_minutes: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiConfig {
    pub theme: ThemeMode,
    pub language: Language,
    pub launch_at_startup: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub auto_update_filters: bool,
    pub auto_update_hours: u32,
    #[serde(default = "default_true")]
    pub auto_check_app_updates: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            language: Language::English,
            launch_at_startup: false,
            minimize_to_tray: true,
            auto_update_filters: true,
            auto_update_hours: 24,
            auto_check_app_updates: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    pub protection_enabled: bool,
    pub proxy: ProxyConfig,
    pub dns: DnsConfig,
    pub stealth: StealthConfig,
    pub ui: UiConfig,
    pub subscriptions: Vec<FilterSubscription>,
    pub allowlist: Vec<String>,
    pub user_rules: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            protection_enabled: true,
            proxy: ProxyConfig::default(),
            dns: DnsConfig::default(),
            stealth: StealthConfig::default(),
            ui: UiConfig::default(),
            subscriptions: default_subscriptions(),
            allowlist: Vec::new(),
            user_rules: default_user_rules_template().to_string(),
        }
    }
}

pub fn default_user_rules_template() -> &'static str {
    "! RenoAdblock Custom User Rules (EasyList / AdGuard / Hosts syntax)\n\
     ! Examples:\n\
     ! ||ads.example.com^\n\
     ! @@||trusted-site.com^$document\n\
     ! example.com##.sponsored-banner\n\
     ! ||tracker.example.net^$removeparam=ref_id\n"
}

pub fn default_subscriptions() -> Vec<FilterSubscription> {
    vec![
        FilterSubscription {
            id: "renoadblock-starter".to_string(),
            name: "RenoAdblock Built-in Shield".to_string(),
            description: "Curated offline protection for major ad networks, trackers, telemetry, cosmetic elements, and URL parameters.".to_string(),
            url: "builtin://starter".to_string(),
            category: FilterCategory::Ads,
            enabled: true,
            builtin: true,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "easylist".to_string(),
            name: "EasyList".to_string(),
            description: "Primary filter list that removes most adverts from international webpages, including unwanted frames, images and objects.".to_string(),
            url: "https://easylist.to/easylist/easylist.txt".to_string(),
            category: FilterCategory::Ads,
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "easyprivacy".to_string(),
            name: "EasyPrivacy".to_string(),
            description: "Blocks web trackers, analytics scripts, web bugs, and telemetry collectors across the web.".to_string(),
            url: "https://easylist.to/easylist/easyprivacy.txt".to_string(),
            category: FilterCategory::Privacy,
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "adguard-base".to_string(),
            name: "AdGuard Base Filter".to_string(),
            description: "AdGuard's comprehensive English ad-blocking ruleset with modern anti-circumvention filters.".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/2_without_easylist.txt".to_string(),
            category: FilterCategory::Ads,
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "adguard-tracking".to_string(),
            name: "AdGuard Tracking Protection (Full)".to_string(),
            description: "Extra-large 500k+ rule list of online counters, analytics, and $removeparam strippers (optional, uses more RAM).".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/3.txt".to_string(),
            category: FilterCategory::Privacy,
            enabled: false,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "adguard-annoyances".to_string(),
            name: "AdGuard Annoyances".to_string(),
            description: "Blocks irritating elements including cookie notices, third-party widgets, and in-page popups.".to_string(),
            url: "https://filters.adtidy.org/extension/ublock/filters/14.txt".to_string(),
            category: FilterCategory::Annoyances,
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "peter-lowe".to_string(),
            name: "Peter Lowe's Ad & Tracking List".to_string(),
            description: "High-precision curated list of ad servers and tracking domains with minimal false positives.".to_string(),
            url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext".to_string(),
            category: FilterCategory::Privacy,
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "urlhaus-malware".to_string(),
            name: "URLHaus Malicious Domain Blocklist".to_string(),
            description: "Protects against active malware distribution, phishing, and malicious payload hosts.".to_string(),
            url: "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt".to_string(),
            category: FilterCategory::Security,
            enabled: true,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "abpvn".to_string(),
            name: "ABPVN List (Vietnamese)".to_string(),
            description: "Specialized ad and tracker filter list for Vietnamese websites and news portals.".to_string(),
            url: "https://raw.githubusercontent.com/abpvn/abpvn/master/filter/abpvn.txt".to_string(),
            category: FilterCategory::Regional,
            enabled: false,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
        FilterSubscription {
            id: "oisd-small".to_string(),
            name: "OISD Small (All-in-One)".to_string(),
            description: "Broad domain-level blocklist prioritizing compatibility and low breakage across apps.".to_string(),
            url: "https://small.oisd.nl/".to_string(),
            category: FilterCategory::Ads,
            enabled: false,
            builtin: false,
            rule_count: 0,
            last_updated: None,
            last_error: None,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml() {
        let cfg = AppConfig::default();
        let encoded = toml::to_string_pretty(&cfg).expect("serialize config");
        let decoded: AppConfig = toml::from_str(&encoded).expect("deserialize config");
        assert_eq!(cfg, decoded);
        assert!(decoded.subscriptions.iter().any(|s| s.id == "easyprivacy"));
        assert!(decoded.subscriptions.iter().any(|s| s.id == "easylist"));
        assert!(decoded.subscriptions.iter().any(|s| s.id == "adguard-tracking"));
    }

    #[test]
    fn dns_upstream_endpoints_are_valid() {
        assert_eq!(
            DnsUpstream::CloudflareDoH.doh_url(),
            Some("https://1.1.1.1/dns-query")
        );
        assert_eq!(DnsUpstream::CustomUdp("1.0.0.1:53".into()).doh_url(), None);
        assert_eq!(
            DnsUpstream::CustomUdp("1.0.0.1:53".into()).udp_fallback(),
            "1.0.0.1:53"
        );
    }
}
