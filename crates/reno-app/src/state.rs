use crate::i18n::tr;
use crate::single_instance::{self, SingleInstanceGuard, WakeupReceiver};
use chrono::Utc;
use iced::widget::text_editor;
use iced::Task;
use reno_core::{
    normalize_app_name, AppConfig, AppFilterMode, AppPaths, DnsBlockMode, DnsUpstream,
    FilterCategory, FilterSubscription, Language, LogFilter, RequestLogEntry, StatsSnapshot,
    TelemetryHub, ThemeMode,
};
use reno_engine::{
    FilterEngine, FilterEngineBuilder, FilterUpdateResult, FilterUpdater, ResourceType, TestReport,
    BUILTIN_STARTER_RULES,
};
use reno_platform::{
    AppUpdateInfo, CaInstallReport, FirewallReport, SystemProxyReport, TrayCommand, TrayHandle,
    UpdateInstallPlan,
};
use reno_proxy::{ProtectionService, ServiceStatus};
use reno_tls::CertAuthority;
use std::sync::mpsc::Receiver;
use std::sync::Arc;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Dashboard,
    Filters,
    Stealth,
    Log,
    Rules,
    Network,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterCategoryTab {
    All,
    Ads,
    Privacy,
    Annoyances,
    Security,
    Regional,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsUpstreamChoice {
    CloudflareDoH,
    Quad9DoH,
    AdGuardDoH,
    GoogleDoH,
}

impl DnsUpstreamChoice {
    pub const ALL: &'static [Self] = &[
        Self::CloudflareDoH,
        Self::Quad9DoH,
        Self::AdGuardDoH,
        Self::GoogleDoH,
    ];

    pub fn from_upstream(u: &DnsUpstream) -> Self {
        match u {
            DnsUpstream::Quad9DoH => Self::Quad9DoH,
            DnsUpstream::AdGuardDoH => Self::AdGuardDoH,
            DnsUpstream::GoogleDoH => Self::GoogleDoH,
            _ => Self::CloudflareDoH,
        }
    }

    pub fn into_upstream(self) -> DnsUpstream {
        match self {
            Self::CloudflareDoH => DnsUpstream::CloudflareDoH,
            Self::Quad9DoH => DnsUpstream::Quad9DoH,
            Self::AdGuardDoH => DnsUpstream::AdGuardDoH,
            Self::GoogleDoH => DnsUpstream::GoogleDoH,
        }
    }
}

impl std::fmt::Display for DnsUpstreamChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CloudflareDoH => write!(f, "Cloudflare DoH (1.1.1.1)"),
            Self::Quad9DoH => write!(f, "Quad9 DoH (9.9.9.9)"),
            Self::AdGuardDoH => write!(f, "AdGuard DNS DoH"),
            Self::GoogleDoH => write!(f, "Google DoH (8.8.8.8)"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TesterResourceChoice {
    Script,
    Document,
    Image,
    XmlHttpRequest,
    Stylesheet,
    Subdocument,
}

impl TesterResourceChoice {
    pub const ALL: &'static [Self] = &[
        Self::Script,
        Self::Document,
        Self::Image,
        Self::XmlHttpRequest,
        Self::Stylesheet,
        Self::Subdocument,
    ];

    pub fn to_resource_type(self) -> ResourceType {
        match self {
            Self::Script => ResourceType::Script,
            Self::Document => ResourceType::Document,
            Self::Image => ResourceType::Image,
            Self::XmlHttpRequest => ResourceType::XmlHttpRequest,
            Self::Stylesheet => ResourceType::Stylesheet,
            Self::Subdocument => ResourceType::Subdocument,
        }
    }
}

impl std::fmt::Display for TesterResourceChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_resource_type().label())
    }
}

#[derive(Debug, Clone)]
pub enum AppUpdateState {
    Idle,
    Checking,
    UpToDate,
    Available(AppUpdateInfo),
    Installing(String),
    Error(String),
}

#[derive(Debug, Clone)]
pub enum Message {
    Navigate(Page),
    Tick,
    ToggleProtection(bool),
    ToggleSystemProxy(bool),
    SystemProxyToggled(Result<SystemProxyReport, String>),
    ToggleTheme,
    SetLanguage(Language),
    ToggleChartPause,
    ResetStats,

    // Filters
    SelectFilterCategory(FilterCategoryTab),
    FilterSearchChanged(String),
    ToggleSubscription(String, bool),
    UpdateAllFilters,
    UpdateSingleFilter(String),
    FiltersUpdated(Vec<FilterUpdateResult>),
    EngineRebuilt(Arc<FilterEngine>, Vec<(String, usize)>),
    NewFilterNameChanged(String),
    NewFilterUrlChanged(String),
    AddCustomFilter,
    RemoveCustomFilter(String),

    // Stealth Mode
    ToggleStealthMaster(bool),
    ToggleStealthParams(bool),
    ToggleStealthDnt(bool),
    ToggleStealthGpc(bool),
    ToggleStealthReferer(bool),
    ToggleStealth3pCookies(bool),
    ToggleStealthHeaders(bool),
    ToggleStealthClientHints(bool),
    ToggleStealthWebRtc(bool),
    ToggleStealthCosmetic(bool),
    ToggleStealthExtendedCss(bool),
    ToggleStealthBeacons(bool),
    ToggleStealthUserAgent(bool),
    CustomUaChanged(String),
    SetCookieTtl(u32),

    // Filtering Log
    LogSearchChanged(String),
    LogFilterChanged(LogFilter),
    ToggleLogPause,
    ClearLog,
    QuickBlockDomain(String),
    QuickAllowDomain(String),
    QuickBypassApp(String),

    // User Rules & Allowlist & Tester
    UserRulesEdited(text_editor::Action),
    SaveUserRules,
    NewAllowDomainChanged(String),
    AddAllowDomain,
    RemoveAllowDomain(String),
    TesterUrlChanged(String),
    TesterPageHostChanged(String),
    TesterResourceChanged(TesterResourceChoice),
    RunRuleTester,

    // Network / HTTPS / DNS
    ProxyPortChanged(String),
    DnsPortChanged(String),
    ToggleHttpsFiltering(bool),
    ToggleHttp2(bool),
    ToggleStripAltSvcHttp3(bool),
    ToggleQuicFirewallBlock(bool),
    QuicFirewallToggled(Result<FirewallReport, String>),
    ToggleAutoPinningBypass(bool),
    ClearAutoBypassed,
    SetAppFilterMode(AppFilterMode),
    NewAppEntryChanged(String),
    AddAppEntry,
    RemoveAppEntry(String),
    ToggleDnsEnabled(bool),
    SelectDnsUpstream(DnsUpstreamChoice),
    ToggleDnsCname(bool),
    SetDnsBlockMode(DnsBlockMode),
    ApplyNetworkSettings,
    FlushDnsCache,
    InstallRootCa,
    UpgradeCaToP384,
    RootCaInstalled(Result<(CaInstallReport, bool), String>),
    OpenCertFolder,
    NewBypassDomainChanged(String),
    AddBypassDomain,
    RemoveBypassDomain(String),

    // Settings & Lifecycle
    ToggleLaunchAtStartup(bool),
    ToggleAutoSystemProxy(bool),
    ToggleMinimizeToTray(bool),
    ToggleAutoUpdateFilters(bool),
    SetAutoUpdateHours(u32),
    ToggleAutoCheckAppUpdates(bool),
    CheckForAppUpdate,
    AppUpdateChecked(Result<Option<AppUpdateInfo>, String>, bool),
    InstallAppUpdate,
    AppUpdateInstalled(Result<UpdateInstallPlan, String>),
    ExportConfigBackup,
    OpenDataFolder,
    WindowCloseRequested(iced::window::Id),
    WakeupWindow(bool),
    QuitApp,
    DismissBanner,
}

pub struct RenoApp {
    pub paths: AppPaths,
    pub config: AppConfig,
    pub service: Arc<ProtectionService>,
    pub page: Page,
    pub stats: StatsSnapshot,
    pub service_status: ServiceStatus,
    pub system_proxy_enabled: bool,
    pub system_proxy_note: Option<String>,
    pub ca_trusted: bool,
    pub ca_fingerprint: String,
    pub ca_install_report: Option<CaInstallReport>,

    // Live views state
    pub chart_paused: bool,
    pub log_paused: bool,
    pub log_filter: LogFilter,
    pub log_search: String,
    pub log_entries: Vec<RequestLogEntry>,

    // Filters view state
    pub filter_category: FilterCategoryTab,
    pub filter_search: String,
    pub updating_filters: bool,
    pub rebuilding_engine: bool,
    pub new_filter_name: String,
    pub new_filter_url: String,

    // Rules & Tester view state
    pub user_rules_editor: text_editor::Content,
    pub new_allow_domain: String,
    pub tester_url: String,
    pub tester_page_host: String,
    pub tester_resource: TesterResourceChoice,
    pub tester_report: Option<TestReport>,

    // Network inputs
    pub proxy_port_input: String,
    pub dns_port_input: String,
    pub new_bypass_domain: String,
    pub new_app_entry: String,
    pub quic_firewall_note: Option<String>,
    pub auto_bypassed_domains: Vec<String>,

    // App Self-Updater state
    pub app_update_state: AppUpdateState,

    // System tray, single-instance lock & scheduled auto-update
    pub tray: Option<TrayHandle>,
    pub tray_rx: Option<Receiver<TrayCommand>>,
    pub _instance_guard: Option<SingleInstanceGuard>,
    pub wakeup_rx: Option<WakeupReceiver>,
    pub last_auto_update_check: Option<Instant>,

    // Toast/Banner feedback
    pub status_banner: Option<(bool, String)>, // (is_error, message)
}

impl RenoApp {
    pub fn boot() -> (Self, Task<Message>) {
        let paths = AppPaths::discover();
        let _ = paths.ensure_dirs();
        let mut config = paths.load_config().unwrap_or_default();

        // Migrate legacy oversized URLHaus full-URL list (27 MB) to compact domain list (<500 KB)
        for sub in &mut config.subscriptions {
            if sub.id == "urlhaus-malware"
                && sub.url.ends_with("urlhaus-filter-online.txt")
            {
                sub.url =
                    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt"
                        .to_string();
                sub.last_updated = None;
                let _ = std::fs::remove_file(paths.filter_cache_file(&sub.id));
            }
        }

        let ca = CertAuthority::load_or_create(&paths).expect("initialize local Root CA");
        let ca_fingerprint = ca.fingerprint_sha256();
        let ca_trusted = reno_platform::is_root_ca_trusted();

        // Never enable HTTPS MITM silently before Root CA is trusted, so browsers don't throw SSL errors
        if !ca_trusted && config.proxy.https_filtering {
            config.proxy.https_filtering = false;
        }

        let starter_engine = build_starter_engine(&config);
        let telemetry = TelemetryHub::new(5_000);
        let service = ProtectionService::new(starter_engine, config.clone(), ca, telemetry);
        service.start_or_restart(&config);

        let mut system_proxy_enabled =
            reno_platform::is_system_proxy_active(&config.proxy.bind_addr, config.proxy.port);
        let mut system_proxy_note = None;
        if config.proxy.auto_system_proxy
            && !system_proxy_enabled
            && let Ok(rep) =
                reno_platform::enable_system_proxy(&config.proxy.bind_addr, config.proxy.port)
        {
            system_proxy_enabled = rep.enabled;
            system_proxy_note = Some(rep.message);
        }

        let _ = paths.save_config(&config);
        let stats = service.telemetry().snapshot();
        let service_status = service.status();
        let user_rules_editor = text_editor::Content::with_text(&config.user_rules);
        let proxy_port_input = config.proxy.port.to_string();
        let dns_port_input = config.dns.port.to_string();

        let (tray, tray_rx) = match TrayHandle::spawn(config.protection_enabled, system_proxy_enabled) {
            Some((h, rx)) => (Some(h), Some(rx)),
            None => (None, None),
        };
        let (instance_guard, wakeup_rx) = match single_instance::start_listener(&paths) {
            Some((g, rx)) => (Some(g), Some(rx)),
            None => (None, None),
        };

        let mut app = Self {
            paths,
            config,
            service,
            page: Page::Dashboard,
            stats,
            service_status,
            system_proxy_enabled,
            system_proxy_note,
            ca_trusted,
            ca_fingerprint,
            ca_install_report: None,
            chart_paused: false,
            log_paused: false,
            log_filter: LogFilter::All,
            log_search: String::new(),
            log_entries: Vec::new(),
            filter_category: FilterCategoryTab::All,
            filter_search: String::new(),
            updating_filters: false,
            rebuilding_engine: false,
            new_filter_name: String::new(),
            new_filter_url: String::new(),
            user_rules_editor,
            new_allow_domain: String::new(),
            tester_url: "https://ads.doubleclick.net/pagead/js/adsbygoogle.js?utm_source=test"
                .to_string(),
            tester_page_host: "example.com".to_string(),
            tester_resource: TesterResourceChoice::Script,
            tester_report: None,
            proxy_port_input,
            dns_port_input,
            new_bypass_domain: String::new(),
            new_app_entry: String::new(),
            quic_firewall_note: None,
            auto_bypassed_domains: Vec::new(),
            app_update_state: AppUpdateState::Idle,
            tray,
            tray_rx,
            _instance_guard: instance_guard,
            wakeup_rx: wakeup_rx.clone(),
            last_auto_update_check: None,
            status_banner: None,
        };

        let rebuild_task = app.spawn_engine_rebuild();
        let update_task = app.maybe_schedule_auto_update();
        let app_update_task = if app.config.ui.auto_check_app_updates {
            Task::perform(
                reno_platform::check_for_app_update(env!("CARGO_PKG_VERSION")),
                |res| Message::AppUpdateChecked(res, false),
            )
        } else {
            Task::none()
        };
        let wakeup_task = wakeup_rx
            .map(|rx| Task::perform(single_instance::wait_next_wakeup(rx), Message::WakeupWindow))
            .unwrap_or_else(Task::none);
        (
            app,
            Task::batch([rebuild_task, update_task, app_update_task, wakeup_task]),
        )
    }

    pub fn theme(&self) -> iced::Theme {
        crate::theme::iced_theme(self.config.ui.theme)
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Navigate(p) => {
                self.page = p;
                if p == Page::Log {
                    self.refresh_log();
                }
            }
            Message::Tick => {
                if !self.chart_paused {
                    self.stats = self.service.telemetry().snapshot();
                }
                self.service_status = self.service.status();
                self.auto_bypassed_domains = self.service.auto_bypassed_domains();
                if !self.log_paused && self.page == Page::Log {
                    self.refresh_log();
                }

                // Drain System Tray commands
                let mut tray_cmds = Vec::new();
                if let Some(rx) = &self.tray_rx {
                    while let Ok(cmd) = rx.try_recv() {
                        tray_cmds.push(cmd);
                    }
                }
                let mut tasks = Vec::new();
                for cmd in tray_cmds {
                    match cmd {
                        TrayCommand::ShowWindow => {
                            tasks.push(iced::window::oldest().and_then(|id| {
                                Task::batch([
                                    iced::window::minimize(id, false),
                                    iced::window::gain_focus(id),
                                ])
                            }));
                        }
                        TrayCommand::ToggleProtection => {
                            let next = !self.config.protection_enabled;
                            tasks.push(self.update(Message::ToggleProtection(next)));
                        }
                        TrayCommand::ToggleSystemProxy => {
                            let next = !self.system_proxy_enabled;
                            tasks.push(self.update(Message::ToggleSystemProxy(next)));
                        }
                        TrayCommand::UpdateFilters => {
                            tasks.push(self.update(Message::UpdateAllFilters));
                        }
                        TrayCommand::Quit => {
                            self.cleanup_on_exit();
                            return iced::exit();
                        }
                    }
                }

                // Periodic background filter auto-update check (every 30 minutes)
                let check_due = self
                    .last_auto_update_check
                    .map(|t| t.elapsed() >= std::time::Duration::from_secs(1800))
                    .unwrap_or(true);
                if check_due {
                    tasks.push(self.maybe_schedule_auto_update());
                }

                if !tasks.is_empty() {
                    return Task::batch(tasks);
                }
            }
            Message::ToggleProtection(on) => {
                self.config.protection_enabled = on;
                self.sync_config();
                self.sync_tray();
            }
            Message::ToggleSystemProxy(on) => {
                let host = self.config.proxy.bind_addr.clone();
                let port = self.config.proxy.port;
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            if on {
                                reno_platform::enable_system_proxy(&host, port)
                            } else {
                                reno_platform::disable_system_proxy()
                            }
                            .map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::SystemProxyToggled,
                );
            }
            Message::SystemProxyToggled(res) => match res {
                Ok(rep) => {
                    self.system_proxy_enabled = rep.enabled;
                    self.system_proxy_note = Some(rep.message.clone());
                    self.status_banner = Some((!rep.enabled && !rep.endpoint.is_empty(), rep.message));
                    self.sync_tray();
                }
                Err(e) => {
                    self.status_banner = Some((true, e));
                }
            },
            Message::ToggleTheme => {
                self.config.ui.theme = match self.config.ui.theme {
                    ThemeMode::Dark => ThemeMode::Light,
                    ThemeMode::Light => ThemeMode::Dark,
                };
                self.save_config();
            }
            Message::SetLanguage(lang) => {
                self.config.ui.language = lang;
                self.save_config();
            }
            Message::ToggleChartPause => {
                self.chart_paused = !self.chart_paused;
            }
            Message::ResetStats => {
                self.service.telemetry().reset_stats();
                self.stats = self.service.telemetry().snapshot();
            }

            // Filters
            Message::SelectFilterCategory(cat) => self.filter_category = cat,
            Message::FilterSearchChanged(s) => self.filter_search = s,
            Message::ToggleSubscription(id, enabled) => {
                if let Some(sub) = self.config.subscriptions.iter_mut().find(|s| s.id == id) {
                    sub.enabled = enabled;
                }
                self.save_config();
                return self.spawn_engine_rebuild();
            }
            Message::UpdateAllFilters => {
                if !self.updating_filters {
                    self.updating_filters = true;
                    let paths = self.paths.clone();
                    let subs: Vec<FilterSubscription> = self
                        .config
                        .subscriptions
                        .iter()
                        .filter(|s| s.enabled)
                        .cloned()
                        .collect();
                    return Task::perform(run_filter_updates(paths, subs), Message::FiltersUpdated);
                }
            }
            Message::UpdateSingleFilter(id) => {
                if !self.updating_filters
                    && let Some(sub) = self.config.subscriptions.iter().find(|s| s.id == id).cloned()
                    {
                        self.updating_filters = true;
                        let paths = self.paths.clone();
                        return Task::perform(
                            run_filter_updates(paths, vec![sub]),
                            Message::FiltersUpdated,
                        );
                    }
            }
            Message::FiltersUpdated(results) => {
                self.updating_filters = false;
                let mut ok_count = 0usize;
                let mut err_count = 0usize;
                for res in results {
                    if let Some(sub) = self
                        .config
                        .subscriptions
                        .iter_mut()
                        .find(|s| s.id == res.subscription_id)
                    {
                        if let Some(err) = res.error {
                            sub.last_error = Some(err);
                            err_count += 1;
                        } else {
                            sub.rule_count = res.rule_lines;
                            sub.last_updated = Some(Utc::now());
                            sub.last_error = None;
                            ok_count += 1;
                        }
                    }
                }
                self.save_config();
                let msg = if err_count == 0 {
                    format!("Downloaded {ok_count} filter list(s). Compiling rules in background...")
                } else {
                    format!(
                        "Downloaded {ok_count} list(s), {err_count} failed. Compiling rules in background..."
                    )
                };
                self.status_banner = Some((err_count > 0, msg));
                return self.spawn_engine_rebuild();
            }
            Message::EngineRebuilt(engine, counts) => {
                self.rebuilding_engine = false;
                for (id, cnt) in counts {
                    if let Some(sub) = self.config.subscriptions.iter_mut().find(|s| s.id == id) {
                        sub.rule_count = cnt;
                    }
                }
                self.service.reload_engine(engine);
                self.stats = self.service.telemetry().snapshot();
                self.save_config();
            }
            Message::NewFilterNameChanged(s) => self.new_filter_name = s,
            Message::NewFilterUrlChanged(s) => self.new_filter_url = s,
            Message::AddCustomFilter => {
                let url = self.new_filter_url.trim().to_string();
                if !url.is_empty() {
                    let name = if self.new_filter_name.trim().is_empty() {
                        url.clone()
                    } else {
                        self.new_filter_name.trim().to_string()
                    };
                    let id = format!("custom-{}", Utc::now().timestamp_millis());
                    let sub = FilterSubscription {
                        id: id.clone(),
                        name,
                        description: format!("Custom subscription: {url}"),
                        url,
                        category: FilterCategory::Custom,
                        enabled: true,
                        builtin: false,
                        rule_count: 0,
                        last_updated: None,
                        last_error: None,
                    };
                    self.config.subscriptions.push(sub.clone());
                    self.new_filter_name.clear();
                    self.new_filter_url.clear();
                    self.save_config();
                    self.updating_filters = true;
                    let paths = self.paths.clone();
                    return Task::perform(
                        run_filter_updates(paths, vec![sub]),
                        Message::FiltersUpdated,
                    );
                }
            }
            Message::RemoveCustomFilter(id) => {
                self.config
                    .subscriptions
                    .retain(|s| !(s.id == id && s.category == FilterCategory::Custom));
                self.save_config();
                return self.spawn_engine_rebuild();
            }

            // Stealth Mode
            Message::ToggleStealthMaster(v) => {
                self.config.stealth.enabled = v;
                self.sync_config();
            }
            Message::ToggleStealthParams(v) => {
                self.config.stealth.strip_tracking_params = v;
                self.sync_config();
            }
            Message::ToggleStealthDnt(v) => {
                self.config.stealth.send_dnt = v;
                self.sync_config();
            }
            Message::ToggleStealthGpc(v) => {
                self.config.stealth.send_gpc = v;
                self.sync_config();
            }
            Message::ToggleStealthReferer(v) => {
                self.config.stealth.hide_referrer_third_party = v;
                self.sync_config();
            }
            Message::ToggleStealth3pCookies(v) => {
                self.config.stealth.block_third_party_cookies = v;
                self.sync_config();
            }
            Message::ToggleStealthHeaders(v) => {
                self.config.stealth.strip_tracking_headers = v;
                self.sync_config();
            }
            Message::ToggleStealthClientHints(v) => {
                self.config.stealth.mask_client_hints = v;
                self.sync_config();
            }
            Message::ToggleStealthWebRtc(v) => {
                self.config.stealth.block_webrtc_leak = v;
                self.sync_config();
            }
            Message::ToggleStealthCosmetic(v) => {
                self.config.stealth.cosmetic_filtering = v;
                self.sync_config();
            }
            Message::ToggleStealthExtendedCss(v) => {
                self.config.stealth.extended_css = v;
                self.sync_config();
            }
            Message::ToggleStealthBeacons(v) => {
                self.config.stealth.block_beacons = v;
                self.sync_config();
            }
            Message::ToggleStealthUserAgent(v) => {
                self.config.stealth.mask_user_agent = v;
                self.sync_config();
            }
            Message::CustomUaChanged(ua) => {
                self.config.stealth.custom_user_agent = ua;
                self.sync_config();
            }
            Message::SetCookieTtl(mins) => {
                self.config.stealth.cookie_ttl_minutes = mins;
                self.sync_config();
            }

            // Log
            Message::LogSearchChanged(s) => {
                self.log_search = s;
                self.refresh_log();
            }
            Message::LogFilterChanged(f) => {
                self.log_filter = f;
                self.refresh_log();
            }
            Message::ToggleLogPause => self.log_paused = !self.log_paused,
            Message::ClearLog => {
                self.service.telemetry().log.clear();
                self.log_entries.clear();
            }
            Message::QuickBlockDomain(host) => {
                let norm = reno_engine::normalize_host(&host);
                if !norm.is_empty() {
                    let rule = format!("||{norm}^");
                    if !self.config.user_rules.contains(&rule) {
                        if !self.config.user_rules.ends_with('\n') && !self.config.user_rules.is_empty()
                        {
                            self.config.user_rules.push('\n');
                        }
                        self.config.user_rules.push_str(&rule);
                        self.config.user_rules.push('\n');
                        self.user_rules_editor =
                            text_editor::Content::with_text(&self.config.user_rules);
                    }
                    self.config.allowlist.retain(|d| d != &norm);
                    self.save_config();
                    self.status_banner = Some((false, format!("Added block rule: {rule}")));
                    return self.spawn_engine_rebuild();
                }
            }
            Message::QuickAllowDomain(host) => {
                let norm = reno_engine::normalize_host(&host);
                if !norm.is_empty() && !self.config.allowlist.contains(&norm) {
                    self.config.allowlist.push(norm.clone());
                    self.save_config();
                    self.status_banner = Some((false, format!("Added {norm} to Allowlist")));
                    return self.spawn_engine_rebuild();
                }
            }
            Message::QuickBypassApp(app) => {
                let norm = normalize_app_name(&app);
                if !norm.is_empty() {
                    self.config.proxy.app_filter_mode = AppFilterMode::AllExceptBypassed;
                    if !self.config.proxy.app_bypass_list.contains(&norm) {
                        self.config.proxy.app_bypass_list.push(norm.clone());
                        self.sync_config();
                        self.status_banner = Some((
                            false,
                            format!("Bypassed app '{norm}' from HTTPS MITM & ad filtering."),
                        ));
                    }
                }
            }

            // Rules & Allowlist & Tester
            Message::UserRulesEdited(action) => {
                self.user_rules_editor.perform(action);
            }
            Message::SaveUserRules => {
                self.config.user_rules = self.user_rules_editor.text();
                self.save_config();
                self.status_banner = Some((false, "Compiling updated user rules...".into()));
                return self.spawn_engine_rebuild();
            }
            Message::NewAllowDomainChanged(s) => self.new_allow_domain = s,
            Message::AddAllowDomain => {
                let norm = reno_engine::normalize_host(&self.new_allow_domain);
                if !norm.is_empty() && !self.config.allowlist.contains(&norm) {
                    self.config.allowlist.push(norm);
                    self.new_allow_domain.clear();
                    self.save_config();
                    return self.spawn_engine_rebuild();
                }
            }
            Message::RemoveAllowDomain(dom) => {
                self.config.allowlist.retain(|d| d != &dom);
                self.save_config();
                return self.spawn_engine_rebuild();
            }
            Message::TesterUrlChanged(s) => self.tester_url = s,
            Message::TesterPageHostChanged(s) => self.tester_page_host = s,
            Message::TesterResourceChanged(r) => self.tester_resource = r,
            Message::RunRuleTester => {
                let url = self.tester_url.trim();
                if !url.is_empty() {
                    let page = self.tester_page_host.trim();
                    let page_opt = if page.is_empty() { None } else { Some(page) };
                    let engine = self.service.engine();
                    let report = engine.test_url(
                        url,
                        page_opt,
                        self.tester_resource.to_resource_type(),
                        self.config.stealth.enabled && self.config.stealth.strip_tracking_params,
                    );
                    self.tester_report = Some(report);
                }
            }

            // Network / HTTPS / DNS
            Message::ProxyPortChanged(s) => self.proxy_port_input = s,
            Message::DnsPortChanged(s) => self.dns_port_input = s,
            Message::ToggleHttpsFiltering(v) => {
                self.config.proxy.https_filtering = v;
                self.sync_config();
                if v && !self.ca_trusted {
                    self.status_banner = Some((
                        true,
                        "HTTPS Deep Filtering is ON, but Root CA is not installed yet — click 'Install Root CA' to avoid browser SSL warnings."
                            .into(),
                    ));
                }
            }
            Message::ToggleHttp2(v) => {
                self.config.proxy.http2_enabled = v;
                self.sync_config();
            }
            Message::ToggleStripAltSvcHttp3(v) => {
                self.config.proxy.strip_alt_svc_http3 = v;
                self.sync_config();
            }
            Message::ToggleQuicFirewallBlock(enable) => {
                self.status_banner = Some((
                    false,
                    if enable {
                        "Configuring OS firewall to block QUIC UDP/443..."
                    } else {
                        "Removing OS firewall QUIC UDP/443 block..."
                    }
                    .into(),
                ));
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            reno_platform::set_quic_udp_443_block(enable).map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::QuicFirewallToggled,
                );
            }
            Message::QuicFirewallToggled(res) => match res {
                Ok(rep) => {
                    self.config.proxy.block_quic_udp_443 = rep.enabled;
                    self.quic_firewall_note = Some(format!("{}\n{}", rep.message, rep.manual_cmd));
                    self.sync_config();
                    self.status_banner = Some((false, rep.message));
                }
                Err(e) => {
                    self.status_banner = Some((true, e));
                }
            },
            Message::ToggleAutoPinningBypass(v) => {
                self.config.proxy.auto_pinning_bypass = v;
                self.sync_config();
            }
            Message::ClearAutoBypassed => {
                self.service.clear_auto_bypassed_domains();
                self.auto_bypassed_domains.clear();
                self.status_banner = Some((false, "Cleared learned cert-pinning bypass list.".into()));
            }
            Message::SetAppFilterMode(mode) => {
                self.config.proxy.app_filter_mode = mode;
                self.sync_config();
            }
            Message::NewAppEntryChanged(s) => self.new_app_entry = s,
            Message::AddAppEntry => {
                let norm = normalize_app_name(&self.new_app_entry);
                if !norm.is_empty() {
                    let list = match self.config.proxy.app_filter_mode {
                        AppFilterMode::AllExceptBypassed => &mut self.config.proxy.app_bypass_list,
                        AppFilterMode::OnlyIncluded => &mut self.config.proxy.app_include_list,
                    };
                    if !list.contains(&norm) {
                        list.push(norm);
                        self.new_app_entry.clear();
                        self.sync_config();
                    }
                }
            }
            Message::RemoveAppEntry(name) => {
                let list = match self.config.proxy.app_filter_mode {
                    AppFilterMode::AllExceptBypassed => &mut self.config.proxy.app_bypass_list,
                    AppFilterMode::OnlyIncluded => &mut self.config.proxy.app_include_list,
                };
                list.retain(|x| x != &name);
                self.sync_config();
            }
            Message::ToggleDnsEnabled(v) => {
                self.config.dns.enabled = v;
                self.save_config();
                self.service.update_config(self.config.clone());
                self.service.start_or_restart(&self.config);
                self.service_status = self.service.status();
            }
            Message::SelectDnsUpstream(choice) => {
                self.config.dns.upstream = choice.into_upstream();
                self.service.flush_dns_cache();
                self.sync_config();
            }
            Message::ToggleDnsCname(v) => {
                self.config.dns.block_cname_cloaking = v;
                self.sync_config();
            }
            Message::SetDnsBlockMode(mode) => {
                self.config.dns.block_mode = mode;
                self.sync_config();
            }
            Message::ApplyNetworkSettings => {
                match (
                    self.proxy_port_input.trim().parse::<u16>(),
                    self.dns_port_input.trim().parse::<u16>(),
                ) {
                    (Ok(p_port), Ok(d_port)) if p_port >= 1024 && d_port >= 53 => {
                        self.config.proxy.port = p_port;
                        self.config.dns.port = d_port;
                        self.save_config();
                        self.service.update_config(self.config.clone());
                        self.service.start_or_restart(&self.config);
                        self.service_status = self.service.status();
                        self.status_banner = Some((
                            false,
                            format!("Listeners restarted: Proxy :{p_port}, DNS :{d_port}"),
                        ));
                    }
                    _ => {
                        self.status_banner =
                            Some((true, "Please enter valid ports (Proxy >= 1024, DNS >= 53).".into()));
                    }
                }
            }
            Message::FlushDnsCache => {
                self.service.flush_dns_cache();
                self.status_banner = Some((false, "Local DNS cache cleared.".into()));
            }
            Message::InstallRootCa => {
                let path = self.service.ca().cert_pem_path().to_path_buf();
                self.status_banner = Some((false, "Installing local Root CA...".into()));
                return Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let report =
                                reno_platform::install_root_ca(&path).map_err(|e| e.to_string())?;
                            let trusted =
                                report.installed_automatically || reno_platform::is_root_ca_trusted();
                            Ok((report, trusted))
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    Message::RootCaInstalled,
                );
            }
            Message::UpgradeCaToP384 => match CertAuthority::regenerate_p384(&self.paths) {
                Ok(new_ca) => {
                    self.ca_fingerprint = new_ca.fingerprint_sha256();
                    let path = new_ca.cert_pem_path().to_path_buf();
                    self.service.swap_ca(new_ca);
                    self.status_banner = Some((
                        false,
                        "Generated ECDSA P-384 (SHA-384) Root CA — installing into OS & browser trust stores..."
                            .into(),
                    ));
                    return Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let report = reno_platform::install_root_ca(&path)
                                    .map_err(|e| e.to_string())?;
                                let trusted = report.installed_automatically
                                    || reno_platform::is_root_ca_trusted();
                                Ok((report, trusted))
                            })
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        },
                        Message::RootCaInstalled,
                    );
                }
                Err(e) => {
                    self.status_banner =
                        Some((true, format!("Failed to generate ECDSA P-384 CA: {e}")));
                }
            },
            Message::RootCaInstalled(res) => match res {
                Ok((report, trusted)) => {
                    let summary = report.summary.clone();
                    let ok = report.installed_automatically || trusted;
                    self.ca_trusted = trusted;
                    if self.ca_trusted {
                        self.config.proxy.https_filtering = true;
                        self.sync_config();
                    }
                    self.ca_install_report = Some(report);
                    self.status_banner = Some((!ok, summary));
                }
                Err(e) => {
                    self.status_banner = Some((true, e));
                }
            },
            Message::OpenCertFolder => {
                if let Err(e) = reno_platform::open_path_in_file_manager(&self.paths.certs_dir) {
                    self.status_banner = Some((true, e.to_string()));
                }
            }
            Message::NewBypassDomainChanged(s) => self.new_bypass_domain = s,
            Message::AddBypassDomain => {
                let norm = reno_engine::normalize_host(&self.new_bypass_domain);
                if !norm.is_empty() && !self.config.proxy.https_bypass_domains.contains(&norm) {
                    self.config.proxy.https_bypass_domains.push(norm);
                    self.new_bypass_domain.clear();
                    self.sync_config();
                }
            }
            Message::RemoveBypassDomain(dom) => {
                self.config.proxy.https_bypass_domains.retain(|d| d != &dom);
                self.sync_config();
            }

            // Settings
            Message::ToggleLaunchAtStartup(v) => match reno_platform::set_launch_at_startup(v) {
                Ok(()) => {
                    self.config.ui.launch_at_startup = v;
                    self.save_config();
                    self.status_banner = Some((
                        false,
                        if v {
                            "Launch at OS startup enabled.".into()
                        } else {
                            "Launch at OS startup disabled.".into()
                        },
                    ));
                }
                Err(e) => self.status_banner = Some((true, e.to_string())),
            },
            Message::ToggleAutoSystemProxy(v) => {
                self.config.proxy.auto_system_proxy = v;
                self.save_config();
            }
            Message::ToggleMinimizeToTray(v) => {
                self.config.ui.minimize_to_tray = v;
                self.save_config();
            }
            Message::ToggleAutoUpdateFilters(v) => {
                self.config.ui.auto_update_filters = v;
                self.save_config();
            }
            Message::SetAutoUpdateHours(hours) => {
                self.config.ui.auto_update_hours = hours;
                self.save_config();
            }
            Message::ToggleAutoCheckAppUpdates(v) => {
                self.config.ui.auto_check_app_updates = v;
                self.save_config();
            }
            Message::CheckForAppUpdate => {
                self.app_update_state = AppUpdateState::Checking;
                return Task::perform(
                    reno_platform::check_for_app_update(env!("CARGO_PKG_VERSION")),
                    |res| Message::AppUpdateChecked(res, true),
                );
            }
            Message::AppUpdateChecked(res, manual) => match res {
                Ok(Some(info)) => {
                    let msg = format!(
                        "RenoAdblock v{} is available (current: v{}).",
                        info.latest_version, info.current_version
                    );
                    self.app_update_state = AppUpdateState::Available(info);
                    if manual {
                        self.status_banner = Some((false, msg));
                    }
                }
                Ok(None) => {
                    self.app_update_state = AppUpdateState::UpToDate;
                    if manual {
                        self.status_banner = Some((
                            false,
                            format!(
                                "RenoAdblock v{} is already the latest version.",
                                env!("CARGO_PKG_VERSION")
                            ),
                        ));
                    }
                }
                Err(e) => {
                    if manual {
                        self.app_update_state = AppUpdateState::Error(e.clone());
                        self.status_banner = Some((true, e));
                    } else {
                        self.app_update_state = AppUpdateState::Idle;
                    }
                }
            },
            Message::InstallAppUpdate => {
                if let AppUpdateState::Available(info) = self.app_update_state.clone() {
                    let ver = info.latest_version.clone();
                    self.app_update_state = AppUpdateState::Installing(ver.clone());
                    self.status_banner = Some((
                        false,
                        format!("Downloading and verifying RenoAdblock v{ver}..."),
                    ));
                    return Task::perform(
                        async move { reno_platform::download_and_install_update(&info).await },
                        Message::AppUpdateInstalled,
                    );
                }
            }
            Message::AppUpdateInstalled(res) => match res {
                Ok(plan) => {
                    self.status_banner = Some((false, plan.message.clone()));
                    if plan.should_exit_now {
                        self.cleanup_on_exit();
                        self._instance_guard = None;
                        return iced::exit();
                    }
                    self.app_update_state = AppUpdateState::Idle;
                }
                Err(e) => {
                    self.app_update_state = AppUpdateState::Error(e.clone());
                    self.status_banner = Some((true, format!("Update failed: {e}")));
                }
            },
            Message::ExportConfigBackup => match self.paths.export_backup(&self.config) {
                Ok(path) => {
                    self.status_banner = Some((
                        false,
                        format!("Configuration backup exported to {}", path.display()),
                    ));
                }
                Err(e) => self.status_banner = Some((true, e.to_string())),
            },
            Message::OpenDataFolder => {
                if let Err(e) = reno_platform::open_path_in_file_manager(&self.paths.data_dir) {
                    self.status_banner = Some((true, e.to_string()));
                }
            }
            Message::WindowCloseRequested(id) => {
                if self.config.ui.minimize_to_tray {
                    self.status_banner = Some((
                        false,
                        tr(
                            self.config.ui.language,
                            "Minimized to background — ad-blocking stays active. Click 'Quit App' in the sidebar to exit completely.",
                            "Đã thu gọn chạy nền — chặn quảng cáo vẫn hoạt động. Bấm 'Thoát hẳn' ở thanh bên nếu muốn tắt hoàn toàn.",
                        )
                        .to_string(),
                    ));
                    return iced::window::minimize(id, true);
                }
                self.cleanup_on_exit();
                return iced::exit();
            }
            Message::WakeupWindow(alive) => {
                if !alive {
                    return Task::none();
                }
                let focus_task = iced::window::oldest().and_then(|id| {
                    Task::batch([
                        iced::window::minimize(id, false),
                        iced::window::gain_focus(id),
                    ])
                });
                let next_listen = self
                    .wakeup_rx
                    .clone()
                    .map(|rx| {
                        Task::perform(single_instance::wait_next_wakeup(rx), Message::WakeupWindow)
                    })
                    .unwrap_or_else(Task::none);
                return Task::batch([focus_task, next_listen]);
            }
            Message::QuitApp => {
                self.cleanup_on_exit();
                return iced::exit();
            }
            Message::DismissBanner => {
                self.status_banner = None;
            }
        }

        Task::none()
    }

    fn sync_tray(&self) {
        if let Some(tray) = &self.tray {
            tray.update_state(self.config.protection_enabled, self.system_proxy_enabled);
        }
    }

    fn cleanup_on_exit(&self) {
        self.service.stop();
        if self.system_proxy_enabled || self.config.proxy.auto_system_proxy {
            let _ = reno_platform::disable_system_proxy();
        }
    }

    fn maybe_schedule_auto_update(&mut self) -> Task<Message> {
        self.last_auto_update_check = Some(Instant::now());
        if !self.config.ui.auto_update_filters || self.updating_filters {
            return Task::none();
        }
        let max_age = chrono::Duration::hours(i64::from(self.config.ui.auto_update_hours.max(1)));
        let now = Utc::now();
        let stale: Vec<FilterSubscription> = self
            .config
            .subscriptions
            .iter()
            .filter(|s| s.enabled && !s.builtin)
            .filter(|s| match s.last_updated {
                None => true,
                Some(dt) => now.signed_duration_since(dt) >= max_age,
            })
            .cloned()
            .collect();

        if stale.is_empty() {
            return Task::none();
        }

        self.updating_filters = true;
        let paths = self.paths.clone();
        Task::perform(run_filter_updates(paths, stale), Message::FiltersUpdated)
    }

    fn refresh_log(&mut self) {
        self.log_entries = self
            .service
            .telemetry()
            .log
            .query(self.log_filter, &self.log_search, 160);
    }

    fn save_config(&self) {
        let _ = self.paths.save_config(&self.config);
    }

    fn sync_config(&self) {
        self.service.update_config(self.config.clone());
        self.save_config();
    }

    fn spawn_engine_rebuild(&mut self) -> Task<Message> {
        self.rebuilding_engine = true;
        let paths = self.paths.clone();
        let cfg = self.config.clone();
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut cfg_mut = cfg;
                    let engine = build_engine_from_config(&paths, &mut cfg_mut);
                    let counts: Vec<(String, usize)> = cfg_mut
                        .subscriptions
                        .iter()
                        .map(|s| (s.id.clone(), s.rule_count))
                        .collect();
                    (engine, counts)
                })
                .await
                .unwrap_or_else(|_| (Arc::new(FilterEngineBuilder::new().build()), Vec::new()))
            },
            |(engine, counts)| Message::EngineRebuilt(engine, counts),
        )
    }
}

fn build_starter_engine(cfg: &AppConfig) -> Arc<FilterEngine> {
    let mut builder = FilterEngineBuilder::new();
    builder.add_allowlist(&cfg.allowlist);
    builder.add_filter_list("RenoAdblock Built-in Shield", BUILTIN_STARTER_RULES);
    if !cfg.user_rules.trim().is_empty() {
        builder.add_filter_list("User Rules", &cfg.user_rules);
    }
    Arc::new(builder.build())
}

pub fn build_engine_from_config(paths: &AppPaths, cfg: &mut AppConfig) -> Arc<FilterEngine> {
    let mut builder = FilterEngineBuilder::new();
    builder.add_allowlist(&cfg.allowlist);

    for sub in &mut cfg.subscriptions {
        if !sub.enabled {
            continue;
        }
        if let Some(content) = FilterUpdater::load_cached(paths, sub) {
            let count = builder.add_filter_list(&sub.name, &content);
            sub.rule_count = count;
        } else if sub.builtin {
            let count = builder.add_filter_list(&sub.name, BUILTIN_STARTER_RULES);
            sub.rule_count = count;
        }
    }

    if !cfg.user_rules.trim().is_empty() {
        builder.add_filter_list("User Rules", &cfg.user_rules);
    }

    Arc::new(builder.build())
}

async fn run_filter_updates(
    paths: AppPaths,
    mut subs: Vec<FilterSubscription>,
) -> Vec<FilterUpdateResult> {
    let Ok(updater) = FilterUpdater::new() else {
        return subs
            .into_iter()
            .map(|s| FilterUpdateResult {
                subscription_id: s.id,
                rule_lines: s.rule_count,
                bytes: 0,
                error: Some("Failed to initialize HTTP client".into()),
            })
            .collect();
    };

    let mut out = Vec::with_capacity(subs.len());
    for sub in &mut subs {
        out.push(updater.update_subscription(&paths, sub).await);
    }
    out
}
