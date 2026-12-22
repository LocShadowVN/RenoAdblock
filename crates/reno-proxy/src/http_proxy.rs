use crate::csp::prepare_csp_for_injection;
use crate::html::{
    is_html_content_type, is_text_rewritable_content_type, transform_response_body,
    MAX_TRANSFORM_BYTES,
};
use crate::responses::{build_blocked_response, build_redirect_response};
use crate::stealth::{apply_request_stealth, apply_response_stealth};
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use http::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH,
    CONTENT_SECURITY_POLICY, CONTENT_TYPE, HOST, PROXY_AUTHORIZATION, REFERER, TRANSFER_ENCODING,
    UPGRADE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use parking_lot::RwLock;
use reno_core::{AppConfig, FilterAction, Protocol, RequestLogEntry, TelemetryHub};
use reno_engine::{
    build_html_injection_parts, domain_matches, normalize_host, FilterEngine, NetworkDecision,
    RequestContext, ResourceType,
};
use reno_platform::ClientAppInfo;
use reno_tls::CertAuthority;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQ_BODY_BYTES: usize = 32 * 1024 * 1024;
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

pub type ProxyBody = BoxBody<Bytes, std::io::Error>;

fn full_body(data: Bytes) -> ProxyBody {
    Full::new(data)
        .map_err(|never| match never {})
        .boxed()
}

fn stream_incoming_body(body: Incoming) -> ProxyBody {
    body.map_err(|e| std::io::Error::other(e.to_string())).boxed()
}

fn boxed_full_response(resp: Response<Full<Bytes>>) -> Response<ProxyBody> {
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, body.map_err(|never| match never {}).boxed())
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("Failed to bind proxy listener on {0}: {1}")]
    Bind(String, std::io::Error),
    #[error("TLS error: {0}")]
    Tls(String),
}

pub struct ProxyRuntime {
    pub engine: Arc<RwLock<Arc<FilterEngine>>>,
    pub config: Arc<RwLock<AppConfig>>,
    pub ca: Arc<RwLock<Arc<CertAuthority>>>,
    pub telemetry: Arc<TelemetryHub>,
    pub upstream_tls: Arc<rustls::ClientConfig>,
    pub upstream_tls_h1: Arc<rustls::ClientConfig>,
    pub auto_pinning_bypass: RwLock<HashSet<String>>,
}

impl ProxyRuntime {
    pub fn new(
        engine: Arc<FilterEngine>,
        config: AppConfig,
        ca: Arc<CertAuthority>,
        telemetry: Arc<TelemetryHub>,
    ) -> Arc<Self> {
        let upstream_tls = build_upstream_tls_client(None, true);
        let upstream_tls_h1 = build_upstream_tls_client(None, false);
        Arc::new(Self {
            engine: Arc::new(RwLock::new(engine)),
            config: Arc::new(RwLock::new(config)),
            ca: Arc::new(RwLock::new(ca)),
            telemetry,
            upstream_tls,
            upstream_tls_h1,
            auto_pinning_bypass: RwLock::new(HashSet::new()),
        })
    }

    pub fn with_extra_upstream_root(
        engine: Arc<FilterEngine>,
        config: AppConfig,
        ca: Arc<CertAuthority>,
        telemetry: Arc<TelemetryHub>,
        extra_root_der: Vec<u8>,
    ) -> Arc<Self> {
        let upstream_tls = build_upstream_tls_client(Some(extra_root_der.clone()), true);
        let upstream_tls_h1 = build_upstream_tls_client(Some(extra_root_der), false);
        Arc::new(Self {
            engine: Arc::new(RwLock::new(engine)),
            config: Arc::new(RwLock::new(config)),
            ca: Arc::new(RwLock::new(ca)),
            telemetry,
            upstream_tls,
            upstream_tls_h1,
            auto_pinning_bypass: RwLock::new(HashSet::new()),
        })
    }

    pub fn swap_ca(&self, new_ca: Arc<CertAuthority>) {
        *self.ca.write() = new_ca;
    }

    pub fn current_ca(&self) -> Arc<CertAuthority> {
        Arc::clone(&self.ca.read())
    }

    pub fn swap_engine(&self, new_engine: Arc<FilterEngine>) {
        let stats = new_engine.stats();
        self.telemetry
            .set_rule_counts(stats.total_rules, stats.cosmetic_rules);
        *self.engine.write() = new_engine;
    }

    pub fn update_config(&self, new_config: AppConfig) {
        *self.config.write() = new_config;
    }

    pub fn record_pinning_bypass(&self, host: &str) {
        let norm = normalize_host(host);
        if !norm.is_empty() {
            self.auto_pinning_bypass.write().insert(norm);
        }
    }

    pub fn is_auto_pinning_bypassed(&self, host: &str) -> bool {
        let norm = normalize_host(host);
        self.auto_pinning_bypass.read().contains(&norm)
    }

    pub fn list_auto_pinning_bypassed(&self) -> Vec<String> {
        let mut list: Vec<String> = self.auto_pinning_bypass.read().iter().cloned().collect();
        list.sort();
        list
    }

    pub fn clear_auto_pinning_bypass(&self) {
        self.auto_pinning_bypass.write().clear();
    }
}

fn build_upstream_tls_client(
    extra_root_der: Option<Vec<u8>>,
    enable_h2: bool,
) -> Arc<rustls::ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(der) = extra_root_der {
        let _ = roots.add(rustls_pki_types::CertificateDer::from(der));
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = if enable_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Arc::new(cfg)
}

struct ParsedHttpRequest {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Bytes,
    keep_alive: bool,
}

/// Starts the HTTP/HTTPS (HTTP/1.1 + HTTP/2 + WebSocket + Streaming) filtering proxy on `bind_addr`.
pub async fn run_http_proxy(
    bind_addr: SocketAddr,
    runtime: Arc<ProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ProxyError::Bind(bind_addr.to_string(), e))?;
    let actual_local = listener.local_addr().unwrap_or(bind_addr);
    info!("RenoAdblock HTTP/HTTPS (H1+H2+WS+Streaming) proxy listening on {actual_local}");

    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    info!("HTTP/HTTPS proxy shutting down");
                    break;
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let local = stream.local_addr().unwrap_or(actual_local);
                        let rt = Arc::clone(&runtime);
                        tokio::spawn(async move {
                            let client_app = reno_platform::resolve_local_client_app(peer, local);
                            if let Err(err) = handle_client_connection(stream, local, client_app, rt).await {
                                debug!("Proxy connection closed: {err}");
                            }
                        });
                    }
                    Err(err) => {
                        warn!("Proxy accept error: {err}");
                    }
                }
            }
        }
    }

    Ok(())
}

async fn handle_client_connection(
    mut stream: TcpStream,
    local_addr: SocketAddr,
    client_app: Option<ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let mut read_buf = BytesMut::with_capacity(8192);

    loop {
        let Some(req) = read_http_request(&mut stream, &mut read_buf).await? else {
            return Ok(());
        };

        if req.method == Method::CONNECT {
            return handle_connect_stream(stream, req, client_app, runtime).await;
        }

        // Built-in local PAC & diagnostics endpoints
        if let Some(local_resp) = maybe_handle_local_endpoint(&req, local_addr, &runtime) {
            let keep_alive = req.keep_alive;
            write_http_response(&mut stream, local_resp, keep_alive, req.method == Method::HEAD)
                .await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        // Plain HTTP WebSocket (`ws://`) upgrade
        if is_websocket_upgrade(&req.headers) {
            return handle_plain_http_websocket(stream, req, read_buf, client_app, runtime).await;
        }

        let keep_alive = req.keep_alive;
        let is_head = req.method == Method::HEAD;
        let resp = process_filtered_request(
            req,
            Arc::clone(&runtime),
            Protocol::Http,
            None,
            client_app.as_ref(),
        )
        .await;
        write_http_response(&mut stream, resp, keep_alive, is_head).await?;
        if !keep_alive {
            return Ok(());
        }
    }
}

pub(crate) async fn handle_transparent_http_stream(
    mut stream: TcpStream,
    orig_dst: Option<SocketAddr>,
    client_app: Option<ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let mut read_buf = BytesMut::with_capacity(8192);
    loop {
        let Some(mut req) = read_http_request(&mut stream, &mut read_buf).await? else {
            return Ok(());
        };
        if !req.headers.contains_key(HOST)
            && let Some(dst) = orig_dst
            && let Ok(hv) = HeaderValue::from_str(&dst.to_string())
        {
            req.headers.insert(HOST, hv);
        }
        if is_websocket_upgrade(&req.headers) {
            return handle_plain_http_websocket(stream, req, read_buf, client_app, runtime).await;
        }
        let keep_alive = req.keep_alive;
        let is_head = req.method == Method::HEAD;
        let resp = process_filtered_request(
            req,
            Arc::clone(&runtime),
            Protocol::Http,
            None,
            client_app.as_ref(),
        )
        .await;
        write_http_response(&mut stream, resp, keep_alive, is_head).await?;
        if !keep_alive {
            return Ok(());
        }
    }
}

pub(crate) async fn handle_transparent_tls_stream(
    mut stream: TcpStream,
    host: String,
    port: u16,
    client_app: Option<ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let norm_host = normalize_host(&host);
    if norm_host.is_empty() {
        return Err("Empty transparent TLS host".into());
    }

    let cfg = runtime.config.read().clone();
    let engine = Arc::clone(&runtime.engine.read());
    let app_name = client_app.as_ref().map(|a| a.name.clone());
    let app_pid = client_app.as_ref().map(|a| a.pid);

    if cfg.protection_enabled && cfg.proxy.should_bypass_app(app_name.as_deref()) {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::AppBypassed,
                protocol: Protocol::Https,
                method: "TRANSPARENT".to_string(),
                host: norm_host.clone(),
                url: format!("https://{norm_host}:{port}/"),
                resource_type: "app-tunnel".to_string(),
                matched_rule: app_name.as_ref().map(|a| format!("Per-app bypass ({a})")),
                filter_list: Some("Per-App Filter".to_string()),
                stealth_actions: Vec::new(),
                saved_bytes: 0,
                app_name,
                app_pid,
            },
            false,
        );
        let mut upstream = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            TcpStream::connect((norm_host.as_str(), port)),
        )
        .await
        .map_err(|_| format!("Transparent tunnel connect timeout {norm_host}:{port}"))?
        .map_err(|e| format!("Transparent tunnel connect {norm_host}:{port}: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        return Ok(());
    }

    let auto_pinned = cfg.proxy.auto_pinning_bypass && runtime.is_auto_pinning_bypassed(&norm_host);
    let should_mitm = cfg.protection_enabled
        && cfg.proxy.https_filtering
        && !auto_pinned
        && !is_https_bypassed(&norm_host, &cfg.proxy.https_bypass_domains)
        && !engine.is_allowlisted(&norm_host, None);

    if cfg.protection_enabled
        && (!should_mitm || !engine.has_mitm_override_for_host(&norm_host))
        && let Some(matched) = engine.check_domain(&norm_host)
    {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::Blocked,
                protocol: Protocol::Https,
                method: "TRANSPARENT".to_string(),
                host: norm_host.clone(),
                url: format!("https://{norm_host}:{port}/"),
                resource_type: "sni".to_string(),
                matched_rule: Some(matched.raw.clone()),
                filter_list: Some(matched.filter_list.clone()),
                stealth_actions: Vec::new(),
                saved_bytes: ResourceType::Script.estimated_saved_bytes(),
                app_name,
                app_pid,
            },
            false,
        );
        return Ok(());
    }

    if should_mitm {
        serve_https_mitm(
            stream,
            norm_host,
            port,
            cfg.proxy.http2_enabled,
            cfg.proxy.auto_pinning_bypass,
            client_app,
            runtime,
        )
        .await
    } else {
        let mut upstream = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            TcpStream::connect((norm_host.as_str(), port)),
        )
        .await
        .map_err(|_| format!("Transparent tunnel connect timeout {norm_host}:{port}"))?
        .map_err(|e| format!("Transparent tunnel connect {norm_host}:{port}: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        Ok(())
    }
}

fn maybe_handle_local_endpoint(
    req: &ParsedHttpRequest,
    local_addr: SocketAddr,
    runtime: &ProxyRuntime,
) -> Option<Response<ProxyBody>> {
    if req.method != Method::GET && req.method != Method::HEAD {
        return None;
    }

    let path = if let Ok(parsed) = url::Url::parse(&req.target) {
        let host = parsed.host_str().unwrap_or_default();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let is_self = (host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "::1")
            && port == local_addr.port();
        if !is_self {
            return None;
        }
        parsed.path().to_string()
    } else {
        req.target.split('?').next().unwrap_or("").to_string()
    };

    if path == "/proxy.pac" {
        let cfg = runtime.config.read().clone();
        let pac = build_pac_script(&cfg.proxy.bind_addr, local_addr.port(), &cfg.proxy.https_bypass_domains);
        return Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/x-ns-proxy-autoconfig; charset=utf-8")
                .header(CACHE_CONTROL, "no-store")
                .body(full_body(Bytes::from(pac)))
                .unwrap(),
        );
    }

    if path == "/__reno_status" {
        let cfg = runtime.config.read().clone();
        let snap = runtime.telemetry.snapshot();
        let body = serde_json::json!({
            "service": "RenoAdblock",
            "version": env!("CARGO_PKG_VERSION"),
            "protection_enabled": cfg.protection_enabled,
            "https_filtering": cfg.proxy.https_filtering,
            "http2_enabled": cfg.proxy.http2_enabled,
            "strip_alt_svc_http3": cfg.proxy.strip_alt_svc_http3,
            "active_rules": snap.active_rules,
            "total_requests": snap.total_requests,
            "blocked_requests": snap.blocked_requests,
            "redirected_requests": snap.redirected_requests,
            "cosmetic_injected": snap.cosmetic_injected,
            "pinning_bypassed": snap.pinning_bypassed,
        })
        .to_string();
        return Some(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json; charset=utf-8")
                .header(CACHE_CONTROL, "no-store")
                .body(full_body(Bytes::from(body)))
                .unwrap(),
        );
    }

    None
}

pub fn build_pac_script(bind_addr: &str, port: u16, bypass_domains: &[String]) -> String {
    let mut rules = String::new();
    for dom in bypass_domains {
        let norm = normalize_host(dom);
        if !norm.is_empty() && !norm.contains('"') && !norm.contains('\\') {
            rules.push_str(&format!(
                "  if (dnsDomainIs(host, \"{norm}\") || host === \"{norm}\") return \"DIRECT\";\n"
            ));
        }
    }
    format!(
        "function FindProxyForURL(url, host) {{\n\
         \x20 if (isPlainHostName(host) || host === \"localhost\" || host === \"127.0.0.1\" || host === \"::1\") return \"DIRECT\";\n\
         {rules}\
         \x20 return \"PROXY {bind_addr}:{port}; DIRECT\";\n\
         }}\n"
    )
}

async fn handle_connect_stream(
    mut stream: TcpStream,
    req: ParsedHttpRequest,
    client_app: Option<ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let authority = if !req.target.is_empty() {
        req.target.clone()
    } else {
        req.headers
            .get(HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };

    let (host, port) = split_host_port(&authority, 443);
    let norm_host = normalize_host(&host);
    if norm_host.is_empty() {
        let resp = text_error(StatusCode::BAD_REQUEST, "Missing CONNECT authority");
        write_http_response(&mut stream, resp, false, false).await?;
        return Ok(());
    }

    let cfg = runtime.config.read().clone();
    let engine = Arc::clone(&runtime.engine.read());
    let app_name = client_app.as_ref().map(|a| a.name.clone());
    let app_pid = client_app.as_ref().map(|a| a.pid);

    // 1. Per-App Bypass (AdGuard-style per-application filtering policy)
    if cfg.protection_enabled && cfg.proxy.should_bypass_app(app_name.as_deref()) {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::AppBypassed,
                protocol: Protocol::Https,
                method: "CONNECT".to_string(),
                host: norm_host.clone(),
                url: format!("https://{norm_host}:{port}/"),
                resource_type: "app-tunnel".to_string(),
                matched_rule: app_name.as_ref().map(|a| format!("Per-app bypass ({a})")),
                filter_list: Some("Per-App Filter".to_string()),
                stealth_actions: Vec::new(),
                saved_bytes: 0,
                app_name,
                app_pid,
            },
            false,
        );

        let mut upstream = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            TcpStream::connect((norm_host.as_str(), port)),
        )
        .await
        .map_err(|_| format!("Tunnel connect timeout {norm_host}:{port}"))?
        .map_err(|e| format!("Tunnel connect {norm_host}:{port}: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        return Ok(());
    }

    let auto_pinned = cfg.proxy.auto_pinning_bypass && runtime.is_auto_pinning_bypassed(&norm_host);
    let should_mitm = cfg.protection_enabled
        && cfg.proxy.https_filtering
        && !auto_pinned
        && !is_https_bypassed(&norm_host, &cfg.proxy.https_bypass_domains)
        && !engine.is_allowlisted(&norm_host, None);

    // 2. Pre-handshake domain blocking:
    //    - Always active in SNI/Domain-only mode (`!should_mitm`)
    //    - In MITM mode, fast-reject pure ad domains ONLY when there is NO `$redirect` surrogate
    //      or path-specific exception for this host (so `analytics.js`, `adsbygoogle.js`, etc. get
    //      clean `200 OK` surrogates inside HTTPS MITM!).
    if cfg.protection_enabled
        && (!should_mitm || !engine.has_mitm_override_for_host(&norm_host))
        && let Some(matched) = engine.check_domain(&norm_host)
    {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::Blocked,
                protocol: Protocol::Https,
                method: "CONNECT".to_string(),
                host: norm_host.clone(),
                url: format!("https://{norm_host}:{port}/"),
                resource_type: "connect".to_string(),
                matched_rule: Some(matched.raw.clone()),
                filter_list: Some(matched.filter_list.clone()),
                stealth_actions: Vec::new(),
                saved_bytes: ResourceType::Script.estimated_saved_bytes(),
                app_name,
                app_pid,
            },
            false,
        );
        let resp = Response::builder()
            .status(StatusCode::FORBIDDEN)
            .header("x-renoadblock", "blocked")
            .body(full_body(Bytes::from_static(b"Blocked by RenoAdblock")))
            .unwrap();
        write_http_response(&mut stream, resp, false, false).await?;
        return Ok(());
    }

    // Acknowledge CONNECT tunnel
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    if should_mitm {
        serve_https_mitm(
            stream,
            norm_host,
            port,
            cfg.proxy.http2_enabled,
            cfg.proxy.auto_pinning_bypass,
            client_app,
            runtime,
        )
        .await
    } else {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: if auto_pinned {
                    FilterAction::PinningBypassed
                } else if cfg.protection_enabled {
                    FilterAction::Bypassed
                } else {
                    FilterAction::Allowed
                },
                protocol: Protocol::Https,
                method: "CONNECT".to_string(),
                host: norm_host.clone(),
                url: format!("https://{norm_host}:{port}/"),
                resource_type: if auto_pinned {
                    "pinning-tunnel".to_string()
                } else {
                    "tunnel".to_string()
                },
                matched_rule: if auto_pinned {
                    Some("Auto cert-pinning bypass".to_string())
                } else {
                    None
                },
                filter_list: None,
                stealth_actions: Vec::new(),
                saved_bytes: 0,
                app_name,
                app_pid,
            },
            false,
        );
        let mut upstream = tokio::time::timeout(
            UPSTREAM_CONNECT_TIMEOUT,
            TcpStream::connect((norm_host.as_str(), port)),
        )
        .await
        .map_err(|_| format!("Tunnel connect timeout {norm_host}:{port}"))?
        .map_err(|e| format!("Tunnel connect {norm_host}:{port}: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        Ok(())
    }
}

async fn serve_https_mitm(
    client_stream: TcpStream,
    host: String,
    port: u16,
    enable_h2: bool,
    auto_pinning_bypass: bool,
    client_app: Option<ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let ca = runtime.current_ca();
    let server_cfg = ca
        .server_config_for_host_with_alpn(&host, enable_h2)
        .map_err(|e| e.to_string())?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_stream = match acceptor.accept(client_stream).await {
        Ok(s) => s,
        Err(e) => {
            let err_str = e.to_string();
            if auto_pinning_bypass && looks_like_cert_pinning_rejection(&err_str) {
                runtime.record_pinning_bypass(&host);
                runtime.telemetry.record_event(
                    RequestLogEntry {
                        id: 0,
                        timestamp: Utc::now(),
                        action: FilterAction::PinningBypassed,
                        protocol: Protocol::Https,
                        method: "TLS".to_string(),
                        host: host.clone(),
                        url: format!("https://{host}:{port}/"),
                        resource_type: "cert-pinning".to_string(),
                        matched_rule: Some("Learned cert-pinned host (bypassed on retry)".into()),
                        filter_list: Some("Auto Pinning Guard".into()),
                        stealth_actions: Vec::new(),
                        saved_bytes: 0,
                        app_name: client_app.as_ref().map(|a| a.name.clone()),
                        app_pid: client_app.as_ref().map(|a| a.pid),
                    },
                    false,
                );
                debug!("Auto-learned cert-pinning bypass for {host}: {err_str}");
            }
            return Err(format!("TLS accept for {host}: {err_str}"));
        }
    };

    let io = TokioIo::new(tls_stream);
    let target = Arc::new((host, port));
    let app_arc = Arc::new(client_app);

    let svc = service_fn(move |mut req: Request<Incoming>| {
        let rt_inner = Arc::clone(&runtime);
        let tgt = Arc::clone(&target);
        let app_clone = Arc::clone(&app_arc);
        async move {
            // Handle HTTPS WebSocket (`wss://`) upgrades cleanly via hyper upgrade API!
            if is_websocket_upgrade(req.headers()) {
                let on_upgrade = hyper::upgrade::on(&mut req);
                let (parts, _) = req.into_parts();
                let resp = handle_https_websocket_upgrade(
                    parts,
                    on_upgrade,
                    &tgt.0,
                    tgt.1,
                    (*app_clone).as_ref(),
                    rt_inner,
                )
                .await;
                return Ok::<_, std::convert::Infallible>(resp);
            }

            let (parts, body) = req.into_parts();
            let req_bytes = body
                .collect()
                .await
                .map(|c| c.to_bytes())
                .unwrap_or_default();
            let parsed = ParsedHttpRequest {
                method: parts.method,
                target: parts
                    .uri
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| "/".to_string()),
                headers: parts.headers,
                body: req_bytes,
                keep_alive: true,
            };
            Ok::<_, std::convert::Infallible>(
                process_filtered_request(
                    parsed,
                    rt_inner,
                    Protocol::Https,
                    Some((*tgt).clone()),
                    (*app_clone).as_ref(),
                )
                .await,
            )
        }
    });

    AutoServerBuilder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(io, svc)
        .await
        .map_err(|e| e.to_string())
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false)
}

async fn handle_https_websocket_upgrade(
    parts: http::request::Parts,
    on_upgrade: hyper::upgrade::OnUpgrade,
    host: &str,
    port: u16,
    client_app: Option<&ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Response<ProxyBody> {
    let pq = parts
        .uri
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/");
    let full_url = if port == 443 {
        format!("wss://{host}{pq}")
    } else {
        format!("wss://{host}:{port}{pq}")
    };
    let source_host = parts
        .headers
        .get("origin")
        .or_else(|| parts.headers.get(REFERER))
        .and_then(|v| v.to_str().ok())
        .and_then(|r| url::Url::parse(r).ok())
        .and_then(|u| u.host_str().map(normalize_host));

    let cfg = runtime.config.read().clone();
    let engine = Arc::clone(&runtime.engine.read());
    let ctx = RequestContext::with_method(
        &full_url,
        host,
        source_host.as_deref(),
        ResourceType::WebSocket,
        parts.method.as_str(),
    );

    if cfg.protection_enabled
        && let NetworkDecision::Blocked { rule } = engine.check_network(&ctx)
    {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::Blocked,
                protocol: Protocol::Https,
                method: "WS".to_string(),
                host: host.to_string(),
                url: full_url,
                resource_type: "websocket".to_string(),
                matched_rule: Some(rule.raw.clone()),
                filter_list: Some(rule.filter_list.clone()),
                stealth_actions: Vec::new(),
                saved_bytes: ResourceType::WebSocket.estimated_saved_bytes(),
                app_name: client_app.map(|a| a.name.clone()),
                app_pid: client_app.map(|a| a.pid),
            },
            false,
        );
        return boxed_full_response(build_blocked_response(ResourceType::WebSocket, host, &rule));
    }

    // Connect upstream over TLS with HTTP/1.1 ALPN so RFC 6455 Upgrade succeeds cleanly
    let tcp = match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return text_error(StatusCode::BAD_GATEWAY, &format!("WS TCP error: {e}")),
        Err(_) => return text_error(StatusCode::GATEWAY_TIMEOUT, "WS upstream connect timeout"),
    };
    let Ok(sname) = ServerName::try_from(host.to_string()) else {
        return text_error(StatusCode::BAD_REQUEST, "Invalid WS TLS host");
    };
    let connector = TlsConnector::from(Arc::clone(&runtime.upstream_tls_h1));
    let mut upstream_tls =
        match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(sname, tcp)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return text_error(StatusCode::BAD_GATEWAY, &format!("WS TLS error: {e}")),
            Err(_) => return text_error(StatusCode::GATEWAY_TIMEOUT, "WS TLS timeout"),
        };

    // Send raw HTTP/1.1 Upgrade request to upstream
    let mut raw_req = format!("GET {pq} HTTP/1.1\r\n");
    if !parts.headers.contains_key(HOST) {
        let h_val = if port == 443 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        raw_req.push_str(&format!("Host: {h_val}\r\n"));
    }
    for (k, v) in &parts.headers {
        let kl = k.as_str();
        if kl == "proxy-connection" || kl == "proxy-authorization" {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            raw_req.push_str(&format!("{kl}: {vs}\r\n"));
        }
    }
    raw_req.push_str("\r\n");

    if let Err(e) = upstream_tls.write_all(raw_req.as_bytes()).await {
        return text_error(StatusCode::BAD_GATEWAY, &format!("WS write failed: {e}"));
    }
    let _ = upstream_tls.flush().await;

    // Read upstream HTTP/1.1 Upgrade response head
    let (status, resp_headers, leftover) = match read_raw_http_response_head(&mut upstream_tls).await
    {
        Ok(r) => r,
        Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("WS handshake failed: {e}")),
    };

    runtime.telemetry.record_event(
        RequestLogEntry {
            id: 0,
            timestamp: Utc::now(),
            action: FilterAction::Allowed,
            protocol: Protocol::Https,
            method: "WS".to_string(),
            host: host.to_string(),
            url: full_url,
            resource_type: "websocket".to_string(),
            matched_rule: None,
            filter_list: None,
            stealth_actions: Vec::new(),
            saved_bytes: 0,
            app_name: client_app.map(|a| a.name.clone()),
            app_pid: client_app.map(|a| a.pid),
        },
        false,
    );

    let mut builder = Response::builder().status(status);
    for (k, v) in &resp_headers {
        builder = builder.header(k, v);
    }

    if status == StatusCode::SWITCHING_PROTOCOLS {
        tokio::spawn(async move {
            if let Ok(upgraded) = on_upgrade.await {
                let mut client_io = TokioIo::new(upgraded);
                if !leftover.is_empty() && client_io.write_all(&leftover).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_tls).await;
            }
        });
    }

    builder.body(full_body(Bytes::new())).unwrap()
}

async fn handle_plain_http_websocket(
    mut client_stream: TcpStream,
    req: ParsedHttpRequest,
    client_leftover: BytesMut,
    client_app: Option<ClientAppInfo>,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let (host, port, pq, full_url) = resolve_http_target(&req);
    if host.is_empty() {
        let resp = text_error(StatusCode::BAD_REQUEST, "Invalid WS target host");
        write_http_response(&mut client_stream, resp, false, false).await?;
        return Ok(());
    }
    let ws_url = full_url.replacen("http://", "ws://", 1);
    let source_host = req
        .headers
        .get("origin")
        .or_else(|| req.headers.get(REFERER))
        .and_then(|v| v.to_str().ok())
        .and_then(|r| url::Url::parse(r).ok())
        .and_then(|u| u.host_str().map(normalize_host));

    let cfg = runtime.config.read().clone();
    let engine = Arc::clone(&runtime.engine.read());
    let ctx = RequestContext::with_method(
        &ws_url,
        &host,
        source_host.as_deref(),
        ResourceType::WebSocket,
        "GET",
    );

    if cfg.protection_enabled
        && !cfg.proxy.should_bypass_app(client_app.as_ref().map(|a| a.name.as_str()))
        && let NetworkDecision::Blocked { rule } = engine.check_network(&ctx)
    {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::Blocked,
                protocol: Protocol::Http,
                method: "WS".to_string(),
                host: host.clone(),
                url: ws_url,
                resource_type: "websocket".to_string(),
                matched_rule: Some(rule.raw.clone()),
                filter_list: Some(rule.filter_list.clone()),
                stealth_actions: Vec::new(),
                saved_bytes: ResourceType::WebSocket.estimated_saved_bytes(),
                app_name: client_app.as_ref().map(|a| a.name.clone()),
                app_pid: client_app.as_ref().map(|a| a.pid),
            },
            false,
        );
        let resp = boxed_full_response(build_blocked_response(ResourceType::WebSocket, &host, &rule));
        write_http_response(&mut client_stream, resp, false, false).await?;
        return Ok(());
    }

    let mut upstream = match tokio::time::timeout(
        UPSTREAM_CONNECT_TIMEOUT,
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            let resp = text_error(
                StatusCode::BAD_GATEWAY,
                &format!("WS TCP connect {host}:{port}: {e}"),
            );
            let _ = write_http_response(&mut client_stream, resp, false, false).await;
            return Err(format!("WS TCP connect {host}:{port}: {e}"));
        }
        Err(_) => {
            let resp = text_error(
                StatusCode::GATEWAY_TIMEOUT,
                &format!("WS TCP connect timeout {host}:{port}"),
            );
            let _ = write_http_response(&mut client_stream, resp, false, false).await;
            return Err(format!("WS TCP connect timeout {host}:{port}"));
        }
    };

    let mut raw_req = format!("GET {pq} HTTP/1.1\r\n");
    if !req.headers.contains_key(HOST) {
        let h_val = if port == 80 {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        raw_req.push_str(&format!("Host: {h_val}\r\n"));
    }
    for (k, v) in &req.headers {
        let kl = k.as_str();
        if kl == "proxy-connection" || kl == "proxy-authorization" {
            continue;
        }
        if let Ok(vs) = v.to_str() {
            raw_req.push_str(&format!("{kl}: {vs}\r\n"));
        }
    }
    raw_req.push_str("\r\n");

    upstream
        .write_all(raw_req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !client_leftover.is_empty() {
        upstream
            .write_all(&client_leftover)
            .await
            .map_err(|e| e.to_string())?;
    }
    upstream.flush().await.map_err(|e| e.to_string())?;

    runtime.telemetry.record_event(
        RequestLogEntry {
            id: 0,
            timestamp: Utc::now(),
            action: FilterAction::Allowed,
            protocol: Protocol::Http,
            method: "WS".to_string(),
            host,
            url: ws_url,
            resource_type: "websocket".to_string(),
            matched_rule: None,
            filter_list: None,
            stealth_actions: Vec::new(),
            saved_bytes: 0,
            app_name: client_app.as_ref().map(|a| a.name.clone()),
            app_pid: client_app.as_ref().map(|a| a.pid),
        },
        false,
    );

    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
    Ok(())
}

async fn read_raw_http_response_head<S>(
    stream: &mut S,
) -> Result<(StatusCode, HeaderMap, Bytes), String>
where
    S: AsyncRead + Unpin,
{
    let mut buf = BytesMut::with_capacity(4096);
    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("Upstream WS response header too large".into());
        }
        let n = tokio::time::timeout(UPSTREAM_HEADER_TIMEOUT, stream.read_buf(&mut buf))
            .await
            .map_err(|_| "WS handshake response timeout".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("EOF reading WS response head".into());
        }
    };

    let head = buf.split_to(header_end + 4);
    let mut raw_headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut raw_headers);
    match parsed.parse(&head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => return Err("Malformed WS upstream response".into()),
    }
    let status = StatusCode::from_u16(parsed.code.unwrap_or(502)).unwrap_or(StatusCode::BAD_GATEWAY);
    let mut headers = HeaderMap::new();
    for h in parsed.headers.iter() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_bytes(h.value),
        ) {
            headers.append(name, val);
        }
    }
    Ok((status, headers, buf.freeze()))
}

fn looks_like_cert_pinning_rejection(err_msg: &str) -> bool {
    let low = err_msg.to_ascii_lowercase();
    low.contains("certificateunknown")
        || low.contains("unknownca")
        || low.contains("badcertificate")
        || low.contains("accessdenied")
        || low.contains("received fatal alert")
        || low.contains("certificate_unknown")
        || low.contains("unknown_ca")
}

async fn read_http_request<S>(
    stream: &mut S,
    buf: &mut BytesMut,
) -> Result<Option<ParsedHttpRequest>, String>
where
    S: AsyncRead + Unpin,
{
    let header_end = loop {
        if let Some(pos) = find_double_crlf(buf) {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("HTTP request header too large".to_string());
        }
        let n = stream.read_buf(buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("Unexpected EOF while reading HTTP headers".to_string());
        }
    };

    let head_bytes = buf.split_to(header_end + 4);
    let mut raw_headers = [httparse::EMPTY_HEADER; 96];
    let mut req = httparse::Request::new(&mut raw_headers);
    match req.parse(&head_bytes) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err("Incomplete HTTP request".to_string()),
        Err(e) => return Err(format!("Malformed HTTP request: {e}")),
    }

    let method = Method::from_bytes(req.method.unwrap_or("GET").as_bytes())
        .map_err(|_| "Invalid HTTP method".to_string())?;
    let target = req.path.unwrap_or("/").to_string();
    let version = req.version.unwrap_or(1);

    let mut headers = HeaderMap::new();
    for h in req.headers.iter() {
        if let (Ok(name), Ok(val)) = (
            HeaderName::from_bytes(h.name.as_bytes()),
            HeaderValue::from_bytes(h.value),
        ) {
            headers.append(name, val);
        }
    }

    let conn_hdr = headers
        .get(CONNECTION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if version == 0 {
        conn_hdr.contains("keep-alive")
    } else {
        !conn_hdr.contains("close")
    };

    let is_chunked = headers
        .get(TRANSFER_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if method == Method::CONNECT || is_websocket_upgrade(&headers) {
        Bytes::new()
    } else if is_chunked {
        read_chunked_body(stream, buf).await?
    } else if let Some(cl) = headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if cl > MAX_REQ_BODY_BYTES {
            return Err("Request body exceeds maximum size".to_string());
        }
        while buf.len() < cl {
            let n = stream.read_buf(buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("Unexpected EOF reading request body".to_string());
            }
        }
        buf.split_to(cl).freeze()
    } else {
        Bytes::new()
    };

    Ok(Some(ParsedHttpRequest {
        method,
        target,
        headers,
        body,
        keep_alive,
    }))
}

async fn read_chunked_body<S>(stream: &mut S, buf: &mut BytesMut) -> Result<Bytes, String>
where
    S: AsyncRead + Unpin,
{
    let mut out = Vec::new();
    loop {
        let crlf = loop {
            if let Some(pos) = find_crlf(buf) {
                break pos;
            }
            let n = stream.read_buf(buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("EOF in chunked size line".to_string());
            }
        };
        let line = buf.split_to(crlf + 2);
        let size_str = std::str::from_utf8(&line[..crlf])
            .map_err(|_| "Invalid UTF-8 chunk size".to_string())?
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("Invalid hex chunk size: {size_str}"))?;
        if size == 0 {
            while buf.len() < 2 {
                if stream.read_buf(buf).await.map_err(|e| e.to_string())? == 0 {
                    break;
                }
            }
            if buf.len() >= 2 && &buf[..2] == b"\r\n" {
                let _ = buf.split_to(2);
            }
            break;
        }
        if out.len() + size > MAX_REQ_BODY_BYTES {
            return Err("Chunked body too large".to_string());
        }
        while buf.len() < size + 2 {
            let n = stream.read_buf(buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                return Err("EOF in chunk payload".to_string());
            }
        }
        out.extend_from_slice(&buf.split_to(size));
        let _ = buf.split_to(2);
    }
    Ok(Bytes::from(out))
}

/// Streams HTTP/1.1 responses frame-by-frame (supporting known `Content-Length`, incremental
/// chunked SSE/live streaming, and bodyless `HEAD`/`204`/`304` responses cleanly).
async fn write_http_response<S>(
    stream: &mut S,
    resp: Response<ProxyBody>,
    keep_alive: bool,
    is_head_request: bool,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    let (parts, mut body) = resp.into_parts();
    let skip_body = is_head_request
        || parts.status.is_informational()
        || matches!(
            parts.status,
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        );

    let known_len = parts
        .headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .or_else(|| {
            if skip_body {
                None
            } else {
                hyper::body::Body::size_hint(&body).exact()
            }
        });

    let use_chunked = !skip_body && known_len.is_none();

    let reason = parts.status.canonical_reason().unwrap_or("OK");
    let mut head = format!("HTTP/1.1 {} {}\r\n", parts.status.as_u16(), reason);
    let mut has_cl = false;
    let mut has_conn = false;

    for (name, value) in &parts.headers {
        let lower = name.as_str();
        if lower == "transfer-encoding" {
            continue;
        }
        if lower == "content-length" {
            has_cl = true;
        }
        if lower == "connection" {
            has_conn = true;
        }
        if let Ok(val_str) = value.to_str() {
            head.push_str(lower);
            head.push_str(": ");
            head.push_str(val_str);
            head.push_str("\r\n");
        }
    }

    if !skip_body && !has_cl {
        if let Some(len) = known_len {
            head.push_str(&format!("content-length: {len}\r\n"));
        } else if use_chunked {
            head.push_str("transfer-encoding: chunked\r\n");
        }
    }
    if !has_conn {
        head.push_str(if keep_alive {
            "connection: keep-alive\r\n"
        } else {
            "connection: close\r\n"
        });
    }
    head.push_str("\r\n");

    stream
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    if skip_body {
        return Ok(());
    }

    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| e.to_string())?;
        if let Ok(data) = frame.into_data()
            && !data.is_empty()
        {
            if use_chunked {
                let prefix = format!("{:x}\r\n", data.len());
                stream
                    .write_all(prefix.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                stream
                    .write_all(&data)
                    .await
                    .map_err(|e| e.to_string())?;
                stream
                    .write_all(b"\r\n")
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                stream
                    .write_all(&data)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            stream.flush().await.map_err(|e| e.to_string())?;
        }
    }

    if use_chunked {
        stream
            .write_all(b"0\r\n\r\n")
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;
    }

    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn resolve_http_target(req: &ParsedHttpRequest) -> (String, u16, String, String) {
    if let Ok(parsed) = url::Url::parse(&req.target) {
        let h_norm = normalize_host(parsed.host_str().unwrap_or_default());
        let p = parsed.port_or_known_default().unwrap_or(80);
        let pq = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_string(),
        };
        let url = if p == 80 {
            format!("http://{h_norm}{pq}")
        } else {
            format!("http://{h_norm}:{p}{pq}")
        };
        (h_norm, p, pq, url)
    } else {
        let authority = req
            .headers
            .get(HOST)
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
            .to_string();
        let (h, p) = split_host_port(&authority, 80);
        let h_norm = normalize_host(&h);
        let pq = if req.target.starts_with('/') {
            req.target.clone()
        } else {
            format!("/{}", req.target)
        };
        let url = if p == 80 {
            format!("http://{h_norm}{pq}")
        } else {
            format!("http://{h_norm}:{p}{pq}")
        };
        (h_norm, p, pq, url)
    }
}

fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("text/event-stream"))
        .unwrap_or(false)
}

fn content_length_within_transform_limit(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<usize>().ok())
        .map(|cl| cl <= MAX_TRANSFORM_BYTES)
        .unwrap_or(true)
}

/// Safely intersects client's `Accept-Encoding` with encodings RenoAdblock natively supports
/// (`gzip`, `deflate`, `br`, `zstd`) so we never ask upstream for an encoding the client cannot decode.
fn negotiate_accept_encoding(headers: &mut HeaderMap) {
    let Some(raw) = headers.get(ACCEPT_ENCODING).and_then(|v| v.to_str().ok()) else {
        return;
    };
    let low = raw.to_ascii_lowercase();
    let mut kept = Vec::new();
    for enc in ["gzip", "deflate", "br", "zstd"] {
        if low.split(',').any(|tok| {
            let mut parts = tok.split(';');
            let name = parts.next().unwrap_or("").trim();
            let q_zero = parts.any(|p| {
                let p = p.trim();
                p == "q=0" || p == "q=0.0" || p == "q=0.00" || p == "q=0.000"
            });
            name == enc && !q_zero
        }) {
            kept.push(enc);
        }
    }
    if kept.is_empty() {
        headers.remove(ACCEPT_ENCODING);
    } else if let Ok(val) = HeaderValue::from_str(&kept.join(", ")) {
        headers.insert(ACCEPT_ENCODING, val);
    }
}

async fn process_filtered_request(
    mut req: ParsedHttpRequest,
    runtime: Arc<ProxyRuntime>,
    protocol: Protocol,
    https_target: Option<(String, u16)>,
    client_app: Option<&ClientAppInfo>,
) -> Response<ProxyBody> {
    let method = req.method.clone();
    let app_name = client_app.map(|a| a.name.clone());
    let app_pid = client_app.map(|a| a.pid);

    let (host, port, path_and_query, full_url) = match &https_target {
        Some((h, p)) => {
            let pq = if req.target.starts_with('/') {
                req.target.clone()
            } else {
                format!("/{}", req.target)
            };
            let url = if *p == 443 {
                format!("https://{h}{pq}")
            } else {
                format!("https://{h}:{p}{pq}")
            };
            (h.clone(), *p, pq, url)
        }
        None => resolve_http_target(&req),
    };

    if host.is_empty() {
        return text_error(StatusCode::BAD_REQUEST, "Invalid target host");
    }

    let cfg = runtime.config.read().clone();
    let app_bypassed = cfg.protection_enabled && cfg.proxy.should_bypass_app(app_name.as_deref());
    let filter_active = cfg.protection_enabled && !app_bypassed;

    let source_host = req
        .headers
        .get(REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| url::Url::parse(r).ok())
        .and_then(|u| u.host_str().map(normalize_host));

    let is_ws = is_websocket_upgrade(&req.headers);
    let sec_fetch_dest = req
        .headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok());
    let accept_hdr = req.headers.get("accept").and_then(|v| v.to_str().ok());
    let resource_type = ResourceType::infer(&full_url, sec_fetch_dest, accept_hdr, is_ws);

    let engine = Arc::clone(&runtime.engine.read());
    let ctx = RequestContext::with_method(
        &full_url,
        &host,
        source_host.as_deref(),
        resource_type,
        method.as_str(),
    );

    let stealth_disabled = !filter_active || engine.is_stealth_disabled(&ctx);

    // 1. Block ping/beacon telemetry if Stealth block_beacons is enabled (and not stealth-disabled)
    if !stealth_disabled
        && cfg.stealth.enabled
        && cfg.stealth.block_beacons
        && resource_type == ResourceType::Ping
    {
        let rule = reno_engine::MatchedRule {
            raw: "$ping,stealth".to_string(),
            filter_list: "Stealth Mode".to_string(),
            important: false,
            empty: true,
            redirect: None,
        };
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::Blocked,
                protocol,
                method: method.to_string(),
                host: host.clone(),
                url: full_url.clone(),
                resource_type: resource_type.label().to_string(),
                matched_rule: Some(rule.raw.clone()),
                filter_list: Some(rule.filter_list.clone()),
                stealth_actions: vec!["Block-Beacon".to_string()],
                saved_bytes: resource_type.estimated_saved_bytes(),
                app_name,
                app_pid,
            },
            false,
        );
        return boxed_full_response(build_blocked_response(resource_type, &host, &rule));
    }

    // 2. Network rule filtering & `$redirect` surrogate substitution
    if filter_active {
        match engine.check_network(&ctx) {
            NetworkDecision::Redirected {
                rule,
                resource_name,
            } => {
                runtime.telemetry.record_event(
                    RequestLogEntry {
                        id: 0,
                        timestamp: Utc::now(),
                        action: FilterAction::Redirected,
                        protocol,
                        method: method.to_string(),
                        host: host.clone(),
                        url: full_url.clone(),
                        resource_type: resource_type.label().to_string(),
                        matched_rule: Some(rule.raw.clone()),
                        filter_list: Some(rule.filter_list.clone()),
                        stealth_actions: vec![format!("Surrogate:{resource_name}")],
                        saved_bytes: resource_type.estimated_saved_bytes(),
                        app_name,
                        app_pid,
                    },
                    false,
                );
                return boxed_full_response(build_redirect_response(&resource_name, &rule));
            }
            NetworkDecision::Blocked { rule } => {
                runtime.telemetry.record_event(
                    RequestLogEntry {
                        id: 0,
                        timestamp: Utc::now(),
                        action: FilterAction::Blocked,
                        protocol,
                        method: method.to_string(),
                        host: host.clone(),
                        url: full_url.clone(),
                        resource_type: resource_type.label().to_string(),
                        matched_rule: Some(rule.raw.clone()),
                        filter_list: Some(rule.filter_list.clone()),
                        stealth_actions: Vec::new(),
                        saved_bytes: resource_type.estimated_saved_bytes(),
                        app_name,
                        app_pid,
                    },
                    false,
                );
                return boxed_full_response(build_blocked_response(resource_type, &host, &rule));
            }
            NetworkDecision::Allowed { .. } => {}
        }
    }

    // 3. Tracking URL parameter stripping ($removeparam + Stealth Mode)
    let mut effective_pq = path_and_query;
    let mut effective_url = full_url;
    let mut stealth_actions = Vec::new();
    let mut modified_privacy = false;

    if filter_active {
        let strip_builtin = !stealth_disabled && cfg.stealth.enabled && cfg.stealth.strip_tracking_params;
        if let Some((cleaned, removed_params)) = engine.clean_url(&ctx, strip_builtin)
            && let Ok(parsed) = url::Url::parse(&cleaned)
        {
            effective_pq = match parsed.query() {
                Some(q) => format!("{}?{q}", parsed.path()),
                None => parsed.path().to_string(),
            };
            effective_url = cleaned;
            modified_privacy = true;
            stealth_actions.push(format!("Params(-{})", removed_params.len()));
        }
    }

    // 4. Compute AdGuard response directives ($csp, $responseheader, $replace)
    let directives = if filter_active {
        engine.response_directives(&ctx)
    } else {
        Default::default()
    };

    // 5. Prepare outbound request with Stealth Mode headers & safe Accept-Encoding negotiation
    req.headers.remove("proxy-connection");
    req.headers.remove(PROXY_AUTHORIZATION);
    req.headers.remove(TRANSFER_ENCODING);
    req.headers.remove(CONNECTION);
    req.headers.remove("keep-alive");
    req.headers.remove("te");

    if !stealth_disabled {
        let hdr_actions = apply_request_stealth(&mut req.headers, &cfg.stealth, ctx.is_third_party);
        if !hdr_actions.is_empty() {
            modified_privacy = true;
            stealth_actions.extend(hdr_actions);
        }
    }

    negotiate_accept_encoding(&mut req.headers);

    // 6. Forward upstream (HTTP/1.1 or HTTP/2 automatically over ALPN, with connect + header timeouts)
    let upstream_resp = match protocol {
        Protocol::Http => {
            send_upstream_http(&host, port, method.clone(), &effective_pq, &req.headers, req.body)
                .await
        }
        Protocol::Https => {
            send_upstream_https(
                &host,
                port,
                method.clone(),
                &effective_pq,
                &req.headers,
                req.body,
                Arc::clone(&runtime.upstream_tls),
            )
            .await
        }
        Protocol::Dns => Err((StatusCode::BAD_REQUEST, "Invalid protocol".to_string())),
    };

    let resp = match upstream_resp {
        Ok(r) => r,
        Err((status, msg)) => return text_error(status, &format!("Upstream error: {msg}")),
    };

    let (mut resp_parts, resp_body) = resp.into_parts();

    // Strip hop-by-hop headers (critical for HTTP/2 compatibility!)
    resp_parts.headers.remove(TRANSFER_ENCODING);
    resp_parts.headers.remove(CONNECTION);
    resp_parts.headers.remove("keep-alive");
    resp_parts.headers.remove("proxy-connection");
    resp_parts.headers.remove("upgrade");

    // HTTP/3 (QUIC) Downgrade: remove Alt-Svc header advertising h3/quic so browsers stay inside proxy
    if filter_active
        && cfg.proxy.strip_alt_svc_http3
        && let Some(alt_svc) = resp_parts.headers.get("alt-svc").and_then(|v| v.to_str().ok())
        && (alt_svc.to_ascii_lowercase().contains("h3")
            || alt_svc.to_ascii_lowercase().contains("quic"))
    {
        resp_parts.headers.remove("alt-svc");
        stealth_actions.push("H3-Downgrade".to_string());
    }

    // 7. Apply `$responseheader` stripping, `$csp` policy injection, and Response Stealth Mode
    let mut csp_applied = false;
    if filter_active {
        for hdr_name in &directives.strip_headers {
            if let Ok(hn) = HeaderName::from_bytes(hdr_name.as_bytes())
                && resp_parts.headers.remove(hn).is_some()
            {
                modified_privacy = true;
                stealth_actions.push(format!("StripHdr:{hdr_name}"));
            }
        }
        for (policy, _list) in &directives.csp_policies {
            if let Ok(val) = HeaderValue::from_str(policy) {
                resp_parts.headers.append(CONTENT_SECURITY_POLICY, val);
                csp_applied = true;
                stealth_actions.push("CSP".to_string());
            }
        }

        if !stealth_disabled
            && let Some(tag) =
                apply_response_stealth(&mut resp_parts.headers, &cfg.stealth, ctx.is_third_party)
        {
            modified_privacy = true;
            stealth_actions.push(tag.to_string());
        }
    }

    // 8. Decide: zero-buffer STREAM passthrough vs bounded HTML/text transformation!
    let is_html = is_html_content_type(&resp_parts.headers);
    let can_transform_status = resp_parts.status == StatusCode::OK && method != Method::HEAD;
    let is_sse = is_event_stream(&resp_parts.headers);
    let within_limit = content_length_within_transform_limit(&resp_parts.headers);

    let cosmetic_opt = if filter_active
        && can_transform_status
        && !is_sse
        && within_limit
        && is_html
        && cfg.stealth.enabled
        && cfg.stealth.cosmetic_filtering
    {
        let c = engine.cosmetic_for_host(&host, &effective_url);
        if c.elemhide_disabled { None } else { Some(c) }
    } else {
        None
    };

    let want_replace = filter_active
        && can_transform_status
        && !is_sse
        && within_limit
        && !directives.replace_actions.is_empty()
        && is_text_rewritable_content_type(&resp_parts.headers);

    let want_html_filter = cosmetic_opt
        .as_ref()
        .map(|c| !c.html_rules.is_empty())
        .unwrap_or(false);

    let want_cosmetic_inject = cosmetic_opt.as_ref().is_some_and(|c| {
        !c.hide_selectors.is_empty()
            || !c.css_injections.is_empty()
            || !c.scriptlets.is_empty()
            || (cfg.stealth.extended_css && !c.procedural_selectors.is_empty())
            || (!stealth_disabled && (cfg.stealth.block_webrtc_leak || cfg.stealth.send_gpc))
    });

    let mut body_replaced = false;
    let mut html_filtered = false;
    let mut cosmetic_injected = false;

    let final_body: ProxyBody = if want_replace || want_html_filter || want_cosmetic_inject {
        match collect_bounded_body(resp_body, MAX_TRANSFORM_BYTES).await {
            Ok(BoundedBody::Complete(raw_bytes)) => {
                // Prepare strict CSP nonces ONLY when we are actually injecting <script> / <style>
                let injection_parts = if let Some(ref cosmetic) = cosmetic_opt {
                    let need_script = !cosmetic.scriptlets.is_empty()
                        || (cfg.stealth.extended_css && !cosmetic.procedural_selectors.is_empty())
                        || (!stealth_disabled
                            && (cfg.stealth.block_webrtc_leak || cfg.stealth.send_gpc));
                    let need_style = !cosmetic.hide_selectors.is_empty()
                        || !cosmetic.css_injections.is_empty();

                    let csp_plan = if need_script || need_style {
                        prepare_csp_for_injection(&mut resp_parts.headers, need_script, need_style)
                    } else {
                        Default::default()
                    };

                    build_html_injection_parts(
                        cosmetic,
                        !stealth_disabled && cfg.stealth.block_webrtc_leak,
                        !stealth_disabled && cfg.stealth.send_gpc,
                        cfg.stealth.extended_css,
                        csp_plan.script_nonce.as_deref(),
                        csp_plan.style_nonce.as_deref(),
                    )
                } else {
                    None
                };

                let html_rules = cosmetic_opt
                    .as_ref()
                    .map(|c| c.html_rules.as_slice())
                    .unwrap_or(&[]);

                if let Some(outcome) = transform_response_body(
                    &mut resp_parts.headers,
                    raw_bytes.clone(),
                    &directives.replace_actions,
                    html_rules,
                    injection_parts.as_ref(),
                ) {
                    body_replaced = outcome.replaced;
                    html_filtered = outcome.html_filtered;
                    cosmetic_injected = outcome.cosmetic_injected;
                    if body_replaced {
                        stealth_actions.push("$replace".to_string());
                    }
                    if html_filtered {
                        stealth_actions.push("$$html".to_string());
                    }
                    full_body(outcome.body)
                } else {
                    if let Ok(len_val) = HeaderValue::from_str(&raw_bytes.len().to_string()) {
                        resp_parts.headers.insert(CONTENT_LENGTH, len_val);
                    }
                    full_body(raw_bytes)
                }
            }
            Ok(BoundedBody::Overflowed(prefix, rest)) => {
                // Response exceeded 6 MB mid-stream without Content-Length: seamlessly stream prefix + rest!
                futures_prefix_and_rest(prefix, rest)
            }
            Err(e) => {
                return text_error(StatusCode::BAD_GATEWAY, &format!("Upstream body error: {e}"));
            }
        }
    } else {
        // Zero-buffer streaming passthrough (videos, ISO downloads, SSE, HEAD, 204, 304, 206, images, JSON!)
        stream_incoming_body(resp_body)
    };

    let action = if app_bypassed {
        FilterAction::AppBypassed
    } else if body_replaced {
        FilterAction::BodyReplaced
    } else if html_filtered {
        FilterAction::HtmlFiltered
    } else if cosmetic_injected {
        FilterAction::CosmeticInjected
    } else if csp_applied {
        FilterAction::CspInjected
    } else if modified_privacy {
        FilterAction::Modified
    } else {
        FilterAction::Allowed
    };

    runtime.telemetry.record_event(
        RequestLogEntry {
            id: 0,
            timestamp: Utc::now(),
            action,
            protocol,
            method: method.to_string(),
            host,
            url: effective_url,
            resource_type: resource_type.label().to_string(),
            matched_rule: if app_bypassed {
                app_name.as_ref().map(|a| format!("Per-app bypass ({a})"))
            } else {
                directives
                    .replace_actions
                    .first()
                    .map(|r| r.raw.clone())
                    .or_else(|| {
                        cosmetic_opt
                            .as_ref()
                            .and_then(|c| c.html_rules.first())
                            .map(|h| h.raw.clone())
                    })
                    .or_else(|| {
                        directives
                            .csp_policies
                            .first()
                            .map(|(p, _)| format!("$csp={p}"))
                    })
            },
            filter_list: if app_bypassed {
                Some("Per-App Filter".to_string())
            } else {
                directives
                    .replace_actions
                    .first()
                    .map(|r| r.filter_list.clone())
                    .or_else(|| {
                        cosmetic_opt
                            .as_ref()
                            .and_then(|c| c.html_rules.first())
                            .map(|h| h.filter_list.clone())
                    })
                    .or_else(|| directives.csp_policies.first().map(|(_, l)| l.clone()))
            },
            stealth_actions,
            saved_bytes: 0,
            app_name,
            app_pid,
        },
        false,
    );

    Response::from_parts(resp_parts, final_body)
}

enum BoundedBody {
    Complete(Bytes),
    Overflowed(Bytes, Incoming),
}

async fn collect_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<BoundedBody, String> {
    let mut acc = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| e.to_string())?;
        if let Ok(data) = frame.into_data() {
            if acc.len() + data.len() > max_bytes {
                acc.extend_from_slice(&data);
                return Ok(BoundedBody::Overflowed(acc.freeze(), body));
            }
            acc.extend_from_slice(&data);
        }
    }
    Ok(BoundedBody::Complete(acc.freeze()))
}

fn futures_prefix_and_rest(prefix: Bytes, rest: Incoming) -> ProxyBody {
    use http_body_util::BodyExt as _;
    struct ChainBody {
        prefix: Option<Bytes>,
        rest: Incoming,
    }
    impl hyper::body::Body for ChainBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
            if let Some(p) = self.prefix.take()
                && !p.is_empty()
            {
                return std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(p))));
            }
            match std::pin::Pin::new(&mut self.rest).poll_frame(cx) {
                std::task::Poll::Ready(Some(Ok(frame))) => std::task::Poll::Ready(Some(Ok(frame))),
                std::task::Poll::Ready(Some(Err(e))) => {
                    std::task::Poll::Ready(Some(Err(std::io::Error::other(e.to_string()))))
                }
                std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        }
    }
    ChainBody {
        prefix: Some(prefix),
        rest,
    }
    .boxed()
}

async fn send_upstream_http(
    host: &str,
    port: u16,
    method: Method,
    pq: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<Response<Incoming>, (StatusCode, String)> {
    let uri: Uri = pq.parse().unwrap_or_else(|_| Uri::from_static("/"));
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(k, v);
    }
    if !headers.contains_key(HOST) {
        let host_hdr = if port == 80 {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        builder = builder.header(HOST, host_hdr);
    }
    builder = builder.header(CONNECTION, "close");
    let req = builder
        .body(Full::new(body))
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

    let stream = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| {
            (
                StatusCode::GATEWAY_TIMEOUT,
                format!("TCP connect timeout {host}:{port}"),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("TCP connect {host}:{port}: {e}"),
            )
        })?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("HTTP handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    tokio::time::timeout(UPSTREAM_HEADER_TIMEOUT, sender.send_request(req))
        .await
        .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "HTTP upstream response timeout".into()))?
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("HTTP send: {e}")))
}

async fn send_upstream_https(
    host: &str,
    port: u16,
    method: Method,
    pq: &str,
    headers: &HeaderMap,
    body: Bytes,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Response<Incoming>, (StatusCode, String)> {
    let stream = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| {
            (
                StatusCode::GATEWAY_TIMEOUT,
                format!("TCP connect timeout {host}:{port}"),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("TCP connect {host}:{port}: {e}"),
            )
        })?;
    let sname = ServerName::try_from(host.to_string())
        .map_err(|_| (StatusCode::BAD_REQUEST, format!("Invalid TLS server name: {host}")))?;
    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, connector.connect(sname, stream))
        .await
        .map_err(|_| {
            (
                StatusCode::GATEWAY_TIMEOUT,
                format!("TLS handshake timeout {host}:{port}"),
            )
        })?
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("TLS connect {host}:{port}: {e}"),
            )
        })?;

    let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    let io = TokioIo::new(tls_stream);

    if negotiated_h2 {
        let full_uri = if port == 443 {
            format!("https://{host}{pq}")
        } else {
            format!("https://{host}:{port}{pq}")
        };
        let uri: Uri = full_uri
            .parse()
            .unwrap_or_else(|_| Uri::from_static("https://localhost/"));
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            if k == HOST {
                continue;
            }
            builder = builder.header(k, v);
        }
        let req = builder
            .body(Full::new(body))
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("HTTP/2 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(UPSTREAM_HEADER_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| (StatusCode::GATEWAY_TIMEOUT, "HTTP/2 upstream response timeout".into()))?
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("HTTP/2 send: {e}")))
    } else {
        let uri: Uri = pq.parse().unwrap_or_else(|_| Uri::from_static("/"));
        let mut builder = Request::builder().method(method).uri(uri);
        for (k, v) in headers {
            builder = builder.header(k, v);
        }
        if !headers.contains_key(HOST) {
            let host_hdr = if port == 443 {
                host.to_string()
            } else {
                format!("{host}:{port}")
            };
            builder = builder.header(HOST, host_hdr);
        }
        builder = builder.header(CONNECTION, "close");
        let req = builder
            .body(Full::new(body))
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("HTTPS H1 handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(UPSTREAM_HEADER_TIMEOUT, sender.send_request(req))
            .await
            .map_err(|_| {
                (
                    StatusCode::GATEWAY_TIMEOUT,
                    "HTTPS H1 upstream response timeout".into(),
                )
            })?
            .map_err(|e| (StatusCode::BAD_GATEWAY, format!("HTTPS H1 send: {e}")))
    }
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return (host.to_string(), port);
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return (h.to_string(), port);
    }
    (trimmed.to_string(), default_port)
}

fn is_https_bypassed(host: &str, bypass_list: &[String]) -> bool {
    bypass_list.iter().any(|b| {
        let norm = normalize_host(b);
        !norm.is_empty() && domain_matches(host, &norm)
    })
}

fn text_error(status: StatusCode, msg: &str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(full_body(Bytes::from(msg.to_string())))
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use reno_core::AppPaths;
    use reno_engine::{FilterEngineBuilder, BUILTIN_STARTER_RULES};
    use std::time::{SystemTime, UNIX_EPOCH};

    async fn serve_mock_upstream_once<S>(mut stream: S, html_mode: bool)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf = BytesMut::with_capacity(4096);
        if let Ok(Some(req)) = read_http_request(&mut stream, &mut buf).await {
            let body = if html_mode {
                let has_dnt = req.headers.get("dnt").and_then(|v| v.to_str().ok()) == Some("1");
                let has_gpc =
                    req.headers.get("sec-gpc").and_then(|v| v.to_str().ok()) == Some("1");
                let has_xcd = req.headers.contains_key("x-client-data");
                format!(
                    "<html><head><title>OK</title></head><body>uri={}|dnt={has_dnt}|gpc={has_gpc}|xcd={has_xcd}<div class=\"ad-slot\">AD</div></body></html>",
                    req.target
                )
            } else {
                format!("upstream-https-ok:{}", req.target)
            };
            let ct = if html_mode {
                "text/html; charset=utf-8"
            } else {
                "text/plain"
            };
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", ct)
                .body(full_body(Bytes::from(body)))
                .unwrap();
            let _ = write_http_response(&mut stream, resp, false, false).await;
        }
    }

    #[tokio::test]
    async fn end_to_end_http_proxy_blocks_redirects_csp_replace_and_cosmetic() {
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        tokio::spawn(async move {
            if let Ok((stream, _)) = upstream_listener.accept().await {
                serve_mock_upstream_once(stream, true).await;
            }
        });

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("reno_proxy_http_{nonce}"));
        let paths = AppPaths::from_root(&tmp);
        let ca = CertAuthority::load_or_create(&paths).unwrap();
        let telemetry = TelemetryHub::new(200);
        let mut builder = FilterEngineBuilder::new();
        builder.add_filter_list("Starter", BUILTIN_STARTER_RULES);
        builder.add_filter_list(
            "Custom",
            "||127.0.0.1^$csp=object-src 'none'\n||127.0.0.1^$replace=/<div class=\"ad-slot\">.*?<\\/div>//i\n",
        );
        let engine = Arc::new(builder.build());
        let cfg = AppConfig::default();
        let runtime = ProxyRuntime::new(engine, cfg, ca, Arc::clone(&telemetry));

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let (tx, rx) = watch::channel(false);
        let rt_clone = Arc::clone(&runtime);
        let proxy_task = tokio::spawn(async move {
            let _ = run_http_proxy(proxy_addr, rt_clone, rx).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;

        // 1. Surrogate `$redirect` for google-analytics.com/analytics.js
        let mut s1 = TcpStream::connect(proxy_addr).await.unwrap();
        s1.write_all(
            b"GET http://google-analytics.com/analytics.js HTTP/1.1\r\nHost: google-analytics.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf1 = String::new();
        s1.read_to_string(&mut buf1).await.unwrap();
        assert!(buf1.to_ascii_lowercase().contains("x-renoadblock: redirect"));
        assert!(buf1.contains("GoogleAnalyticsObject"));

        // 2. Allowed HTML page with tracking params stripped + $csp + $replace + cosmetic injected
        let mut s2 = TcpStream::connect(proxy_addr).await.unwrap();
        let req2 = format!(
            "GET http://{upstream_addr}/news?id=7&utm_source=ads&fbclid=xyz HTTP/1.1\r\nHost: {upstream_addr}\r\nAccept: text/html\r\nX-Client-Data: secret123\r\nConnection: close\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut buf2 = String::new();
        s2.read_to_string(&mut buf2).await.unwrap();
        assert!(buf2.contains("uri=/news?id=7|dnt=true|gpc=true|xcd=false"));
        assert!(buf2.to_ascii_lowercase().contains("content-security-policy: object-src 'none'"));
        assert!(!buf2.contains("<div class=\"ad-slot\">AD</div>"));
        assert!(buf2.contains("data-renoadblock=\"cosmetic\""));

        let snap = telemetry.snapshot();
        assert_eq!(snap.redirected_requests, 1);
        assert_eq!(snap.body_replaced, 1);

        let _ = tx.send(true);
        let _ = proxy_task.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn end_to_end_https_h2_mitm_and_auto_pinning_bypass() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("reno_proxy_h2_{nonce}"));
        let paths = AppPaths::from_root(&tmp);
        let ca = CertAuthority::load_or_create(&paths).unwrap();

        let upstream_tls_cfg = ca.server_config_for_host_with_alpn("127.0.0.1", true).unwrap();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(upstream_tls_cfg);
            if let Ok((tcp, _)) = upstream_listener.accept().await
                && let Ok(tls) = acceptor.accept(tcp).await
            {
                let io = TokioIo::new(tls);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let body = format!(
                        "upstream-h2-ok:{}",
                        req.uri()
                            .path_and_query()
                            .map(|x| x.as_str())
                            .unwrap_or("/")
                    );
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/plain")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            }
        });

        let mut cfg = AppConfig::default();
        cfg.proxy.https_bypass_domains.clear();
        cfg.proxy.https_filtering = true;
        cfg.proxy.http2_enabled = true;

        let mut b = FilterEngineBuilder::new();
        b.add_filter_list("Test", "/secret-tracker.js");
        let engine = Arc::new(b.build());
        let telemetry = TelemetryHub::new(200);
        let runtime = ProxyRuntime::with_extra_upstream_root(
            engine,
            cfg,
            Arc::clone(&ca),
            Arc::clone(&telemetry),
            ca.ca_cert_der().to_vec(),
        );

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = probe.local_addr().unwrap();
        drop(probe);

        let (tx, rx) = watch::channel(false);
        let rt_clone = Arc::clone(&runtime);
        let proxy_task = tokio::spawn(async move {
            let _ = run_http_proxy(proxy_addr, rt_clone, rx).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(60)).await;

        let mut tcp = TcpStream::connect(proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hdr_buf = [0u8; 128];
        let n = tcp.read(&mut hdr_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&hdr_buf[..n]).starts_with("HTTP/1.1 200"));

        let mut roots = RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(
                ca.ca_cert_der().to_vec(),
            ))
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut client_tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_tls_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let connector = TlsConnector::from(Arc::new(client_tls_cfg));
        let tls = connector
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .expect("H2 MITM TLS handshake must succeed");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

        let io = TokioIo::new(tls);
        let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
            .await
            .expect("HTTP/2 client handshake");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req1 = Request::builder()
            .uri("https://127.0.0.1/secret-tracker.js")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let r1 = sender.send_request(req1).await.unwrap();
        let b1 = r1.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&b1).contains("Blocked by RenoAdblock"));

        let req2 = Request::builder()
            .uri("https://127.0.0.1/clean-page?x=1&fbclid=track")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let r2 = sender.send_request(req2).await.unwrap();
        let b2 = r2.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&b2).contains("upstream-h2-ok:/clean-page?x=1"));

        let _ = tx.send(true);
        let _ = proxy_task.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
