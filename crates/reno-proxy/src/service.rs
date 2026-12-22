use crate::dns::DnsServer;
use crate::http_proxy::{run_http_proxy, ProxyRuntime};
use crate::transparent::run_transparent_proxy;
use parking_lot::Mutex;
use reno_core::{AppConfig, TelemetryHub};
use reno_engine::FilterEngine;
use reno_tls::CertAuthority;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Debug, Clone, Default)]
pub struct ServiceStatus {
    pub proxy_running: bool,
    pub proxy_addr: String,
    pub proxy_error: Option<String>,
    pub transparent_running: bool,
    pub transparent_addr: String,
    pub transparent_error: Option<String>,
    pub dns_running: bool,
    pub dns_addr: String,
    pub dns_error: Option<String>,
}

pub struct ProtectionService {
    runtime: Arc<ProxyRuntime>,
    dns: Arc<DnsServer>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    status: Arc<Mutex<ServiceStatus>>,
}

impl ProtectionService {
    pub fn new(
        engine: Arc<FilterEngine>,
        config: AppConfig,
        ca: Arc<CertAuthority>,
        telemetry: Arc<TelemetryHub>,
    ) -> Arc<Self> {
        let stats = engine.stats();
        telemetry.set_rule_counts(stats.total_rules, stats.cosmetic_rules);
        let runtime = ProxyRuntime::new(engine, config, ca, telemetry);
        let dns = DnsServer::new(
            Arc::clone(&runtime.engine),
            Arc::clone(&runtime.config),
            Arc::clone(&runtime.telemetry),
        );
        Arc::new(Self {
            runtime,
            dns,
            shutdown_tx: Mutex::new(None),
            status: Arc::new(Mutex::new(ServiceStatus::default())),
        })
    }

    pub fn runtime(&self) -> &Arc<ProxyRuntime> {
        &self.runtime
    }

    pub fn ca(&self) -> Arc<CertAuthority> {
        self.runtime.current_ca()
    }

    pub fn swap_ca(&self, new_ca: Arc<CertAuthority>) {
        self.runtime.swap_ca(new_ca);
    }

    pub fn telemetry(&self) -> &Arc<TelemetryHub> {
        &self.runtime.telemetry
    }

    pub fn engine(&self) -> Arc<FilterEngine> {
        Arc::clone(&self.runtime.engine.read())
    }

    pub fn reload_engine(&self, engine: Arc<FilterEngine>) {
        self.runtime.swap_engine(engine);
        self.dns.flush_cache();
    }

    pub fn update_config(&self, config: AppConfig) {
        self.runtime.update_config(config);
    }

    pub fn flush_dns_cache(&self) {
        self.dns.flush_cache();
    }

    pub fn dns_cache_len(&self) -> usize {
        self.dns.cache_len()
    }

    pub fn auto_bypassed_domains(&self) -> Vec<String> {
        self.runtime.list_auto_pinning_bypassed()
    }

    pub fn clear_auto_bypassed_domains(&self) {
        self.runtime.clear_auto_pinning_bypass();
    }

    pub fn status(&self) -> ServiceStatus {
        self.status.lock().clone()
    }

    /// Starts (or restarts) the local HTTP/HTTPS proxy and optional local DNS blocker on the active Tokio runtime.
    pub fn start_or_restart(&self, cfg: &AppConfig) {
        self.stop();

        let (tx, rx) = watch::channel(false);
        *self.shutdown_tx.lock() = Some(tx);

        let proxy_addr_str = format!("{}:{}", cfg.proxy.bind_addr, cfg.proxy.port);
        let transparent_addr_str = if cfg.proxy.transparent_port > 0 {
            format!("{}:{}", cfg.proxy.bind_addr, cfg.proxy.transparent_port)
        } else {
            String::new()
        };
        let dns_addr_str = format!("{}:{}", cfg.dns.bind_addr, cfg.dns.port);

        {
            let mut st = self.status.lock();
            st.proxy_addr = proxy_addr_str.clone();
            st.proxy_error = None;
            st.proxy_running = false;
            st.transparent_addr = transparent_addr_str.clone();
            st.transparent_error = None;
            st.transparent_running = false;
            st.dns_addr = dns_addr_str.clone();
            st.dns_error = None;
            st.dns_running = false;
        }

        // Spawn HTTP/HTTPS proxy listener
        match proxy_addr_str.parse::<SocketAddr>() {
            Ok(addr) => {
                let rt = Arc::clone(&self.runtime);
                let st_arc = Arc::clone(&self.status);
                let rx_proxy = rx.clone();
                st_arc.lock().proxy_running = true;
                tokio::spawn(async move {
                    if let Err(err) = run_http_proxy(addr, rt, rx_proxy).await {
                        let mut st = st_arc.lock();
                        st.proxy_running = false;
                        st.proxy_error = Some(err.to_string());
                    } else {
                        st_arc.lock().proxy_running = false;
                    }
                });
            }
            Err(e) => {
                self.status.lock().proxy_error = Some(format!("Invalid proxy address: {e}"));
            }
        }

        // Spawn optional Linux transparent TCP interception listener (nftables REDIRECT)
        if cfg.proxy.transparent_port > 0 {
            match transparent_addr_str.parse::<SocketAddr>() {
                Ok(addr) => {
                    let rt = Arc::clone(&self.runtime);
                    let st_arc = Arc::clone(&self.status);
                    let rx_tr = rx.clone();
                    st_arc.lock().transparent_running = true;
                    tokio::spawn(async move {
                        if let Err(err) = run_transparent_proxy(addr, rt, rx_tr).await {
                            let mut st = st_arc.lock();
                            st.transparent_running = false;
                            st.transparent_error = Some(err.to_string());
                        } else {
                            st_arc.lock().transparent_running = false;
                        }
                    });
                }
                Err(e) => {
                    self.status.lock().transparent_error =
                        Some(format!("Invalid transparent proxy address: {e}"));
                }
            }
        }

        // Spawn local DNS blocker if enabled
        if cfg.dns.enabled {
            match dns_addr_str.parse::<SocketAddr>() {
                Ok(addr) => {
                    let dns = Arc::clone(&self.dns);
                    let st_arc = Arc::clone(&self.status);
                    let rx_dns = rx;
                    st_arc.lock().dns_running = true;
                    tokio::spawn(async move {
                        if let Err(err) = dns.run(addr, rx_dns).await {
                            let mut st = st_arc.lock();
                            st.dns_running = false;
                            st.dns_error = Some(err.to_string());
                        } else {
                            st_arc.lock().dns_running = false;
                        }
                    });
                }
                Err(e) => {
                    self.status.lock().dns_error = Some(format!("Invalid DNS address: {e}"));
                }
            }
        }
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(true);
        }
        let mut st = self.status.lock();
        st.proxy_running = false;
        st.transparent_running = false;
        st.dns_running = false;
    }
}
