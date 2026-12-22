use crate::html::{inject_into_html_response, is_html_content_type};
use crate::responses::build_blocked_response;
use crate::stealth::{apply_request_stealth, apply_response_stealth};
use bytes::{Bytes, BytesMut};
use chrono::Utc;
use http::header::{
    HeaderName, HeaderValue, ACCEPT_ENCODING, CONNECTION, CONTENT_LENGTH, HOST,
    PROXY_AUTHORIZATION, REFERER, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use parking_lot::RwLock;
use reno_core::{AppConfig, FilterAction, Protocol, RequestLogEntry, TelemetryHub};
use reno_engine::{
    build_html_injection_payload, domain_matches, normalize_host, FilterEngine, NetworkDecision,
    RequestContext, ResourceType,
};
use reno_tls::CertAuthority;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, info, warn};

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_REQ_BODY_BYTES: usize = 32 * 1024 * 1024;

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
    pub ca: Arc<CertAuthority>,
    pub telemetry: Arc<TelemetryHub>,
    pub upstream_tls: Arc<rustls::ClientConfig>,
}

impl ProxyRuntime {
    pub fn new(
        engine: Arc<FilterEngine>,
        config: AppConfig,
        ca: Arc<CertAuthority>,
        telemetry: Arc<TelemetryHub>,
    ) -> Arc<Self> {
        let upstream_tls = build_upstream_tls_client(None);
        Arc::new(Self {
            engine: Arc::new(RwLock::new(engine)),
            config: Arc::new(RwLock::new(config)),
            ca,
            telemetry,
            upstream_tls,
        })
    }

    pub fn with_extra_upstream_root(
        engine: Arc<FilterEngine>,
        config: AppConfig,
        ca: Arc<CertAuthority>,
        telemetry: Arc<TelemetryHub>,
        extra_root_der: Vec<u8>,
    ) -> Arc<Self> {
        let upstream_tls = build_upstream_tls_client(Some(extra_root_der));
        Arc::new(Self {
            engine: Arc::new(RwLock::new(engine)),
            config: Arc::new(RwLock::new(config)),
            ca,
            telemetry,
            upstream_tls,
        })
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
}

fn build_upstream_tls_client(extra_root_der: Option<Vec<u8>>) -> Arc<rustls::ClientConfig> {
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
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

struct ParsedHttpRequest {
    method: Method,
    target: String,
    headers: HeaderMap,
    body: Bytes,
    keep_alive: bool,
}

/// Starts the HTTP/HTTPS filtering proxy on `bind_addr`, stopping cleanly when `shutdown_rx` turns true.
pub async fn run_http_proxy(
    bind_addr: SocketAddr,
    runtime: Arc<ProxyRuntime>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ProxyError> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| ProxyError::Bind(bind_addr.to_string(), e))?;
    info!("RenoAdblock HTTP/HTTPS proxy listening on {bind_addr}");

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
                    Ok((stream, _peer)) => {
                        let rt = Arc::clone(&runtime);
                        tokio::spawn(async move {
                            if let Err(err) = handle_client_connection(stream, rt).await {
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
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let mut read_buf = BytesMut::with_capacity(8192);

    loop {
        let Some(req) = read_http_request(&mut stream, &mut read_buf).await? else {
            return Ok(());
        };

        if req.method == Method::CONNECT {
            return handle_connect_stream(stream, req, runtime).await;
        }

        let keep_alive = req.keep_alive;
        let resp = process_filtered_request(req, Arc::clone(&runtime), Protocol::Http, None).await;
        write_http_response(&mut stream, resp, keep_alive).await?;
        if !keep_alive {
            return Ok(());
        }
    }
}

async fn handle_connect_stream(
    mut stream: TcpStream,
    req: ParsedHttpRequest,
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
        write_http_response(&mut stream, resp, false).await?;
        return Ok(());
    }

    let cfg = runtime.config.read().clone();
    let engine = Arc::clone(&runtime.engine.read());

    // Pre-handshake domain blocking (works in BOTH SNI-only and full HTTPS MITM modes!)
    if cfg.protection_enabled
        && let Some(matched) = engine.check_domain(&norm_host) {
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
                },
                false,
            );
            let resp = Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("x-renoadblock", "blocked")
                .body(Full::new(Bytes::from_static(b"Blocked by RenoAdblock")))
                .unwrap();
            write_http_response(&mut stream, resp, false).await?;
            return Ok(());
        }

    let should_mitm = cfg.protection_enabled
        && cfg.proxy.https_filtering
        && !is_https_bypassed(&norm_host, &cfg.proxy.https_bypass_domains)
        && !engine.is_allowlisted(&norm_host, None);

    // Acknowledge CONNECT tunnel
    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    if should_mitm {
        serve_https_mitm(stream, norm_host, port, runtime).await
    } else {
        runtime.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: if cfg.protection_enabled {
                    FilterAction::Bypassed
                } else {
                    FilterAction::Allowed
                },
                protocol: Protocol::Https,
                method: "CONNECT".to_string(),
                host: norm_host.clone(),
                url: format!("https://{norm_host}:{port}/"),
                resource_type: "tunnel".to_string(),
                matched_rule: None,
                filter_list: None,
                stealth_actions: Vec::new(),
                saved_bytes: 0,
            },
            false,
        );
        let mut upstream = TcpStream::connect((norm_host.as_str(), port))
            .await
            .map_err(|e| format!("Tunnel connect {norm_host}:{port}: {e}"))?;
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        Ok(())
    }
}

async fn serve_https_mitm(
    client_stream: TcpStream,
    host: String,
    port: u16,
    runtime: Arc<ProxyRuntime>,
) -> Result<(), String> {
    let server_cfg = runtime
        .ca
        .server_config_for_host(&host)
        .map_err(|e| e.to_string())?;
    let acceptor = TlsAcceptor::from(server_cfg);
    let mut tls_stream = acceptor
        .accept(client_stream)
        .await
        .map_err(|e| format!("TLS accept for {host}: {e}"))?;

    let mut read_buf = BytesMut::with_capacity(8192);
    loop {
        let Some(req) = read_http_request(&mut tls_stream, &mut read_buf).await? else {
            return Ok(());
        };
        let keep_alive = req.keep_alive;
        let resp = process_filtered_request(
            req,
            Arc::clone(&runtime),
            Protocol::Https,
            Some((host.clone(), port)),
        )
        .await;
        write_http_response(&mut tls_stream, resp, keep_alive).await?;
        if !keep_alive {
            let _ = tls_stream.shutdown().await;
            return Ok(());
        }
    }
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

    let body = if method == Method::CONNECT {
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
            // Drain trailing CRLF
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
        let _ = buf.split_to(2); // CRLF
    }
    Ok(Bytes::from(out))
}

async fn write_http_response<S>(
    stream: &mut S,
    resp: Response<Full<Bytes>>,
    keep_alive: bool,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin,
{
    let (parts, body) = resp.into_parts();
    let body_bytes = body
        .collect()
        .await
        .map_err(|e| e.to_string())?
        .to_bytes();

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
            head.push_str(name.as_str());
            head.push_str(": ");
            head.push_str(val_str);
            head.push_str("\r\n");
        }
    }

    if !has_cl {
        head.push_str(&format!("content-length: {}\r\n", body_bytes.len()));
    }
    if !has_conn {
        head.push_str(if keep_alive {
            "connection: keep-alive\r\n"
        } else {
            "connection: close\r\n"
        });
    }
    head.push_str("\r\n");

    let mut wire = Vec::with_capacity(head.len() + body_bytes.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(&body_bytes);

    stream
        .write_all(&wire)
        .await
        .map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;
    Ok(())
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

async fn process_filtered_request(
    mut req: ParsedHttpRequest,
    runtime: Arc<ProxyRuntime>,
    protocol: Protocol,
    https_target: Option<(String, u16)>,
) -> Response<Full<Bytes>> {
    let method = req.method;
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
        None => {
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
    };

    if host.is_empty() {
        return text_error(StatusCode::BAD_REQUEST, "Invalid target host");
    }

    let source_host = req
        .headers
        .get(REFERER)
        .and_then(|v| v.to_str().ok())
        .and_then(|r| url::Url::parse(r).ok())
        .and_then(|u| u.host_str().map(normalize_host));

    let is_ws = req
        .headers
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);
    let sec_fetch_dest = req
        .headers
        .get("sec-fetch-dest")
        .and_then(|v| v.to_str().ok());
    let accept_hdr = req.headers.get("accept").and_then(|v| v.to_str().ok());
    let resource_type = ResourceType::infer(&full_url, sec_fetch_dest, accept_hdr, is_ws);

    let cfg = runtime.config.read().clone();
    let engine = Arc::clone(&runtime.engine.read());
    let ctx = RequestContext::new(&full_url, &host, source_host.as_deref(), resource_type);

    // 1. Block ping/beacon telemetry if Stealth block_beacons is enabled
    if cfg.protection_enabled
        && cfg.stealth.enabled
        && cfg.stealth.block_beacons
        && resource_type == ResourceType::Ping
        && !engine.is_allowlisted(&ctx.host, ctx.source_host.as_deref())
    {
        let rule = reno_engine::MatchedRule {
            raw: "$ping,stealth".to_string(),
            filter_list: "Stealth Mode".to_string(),
            important: false,
            empty: true,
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
            },
            false,
        );
        return build_blocked_response(resource_type, &host, &rule);
    }

    // 2. Network rule filtering (EasyList / EasyPrivacy / AdGuard / User Rules)
    if cfg.protection_enabled
        && let NetworkDecision::Blocked { rule } = engine.check_network(&ctx) {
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
                },
                false,
            );
            return build_blocked_response(resource_type, &host, &rule);
        }

    // 3. Tracking URL parameter stripping ($removeparam + Stealth Mode)
    let mut effective_pq = path_and_query;
    let mut effective_url = full_url;
    let mut stealth_actions = Vec::new();
    let mut modified_privacy = false;

    if cfg.protection_enabled {
        let strip_builtin = cfg.stealth.enabled && cfg.stealth.strip_tracking_params;
        if let Some((cleaned, removed_params)) = engine.clean_url(&ctx, strip_builtin)
            && let Ok(parsed) = url::Url::parse(&cleaned) {
                effective_pq = match parsed.query() {
                    Some(q) => format!("{}?{q}", parsed.path()),
                    None => parsed.path().to_string(),
                };
                effective_url = cleaned;
                modified_privacy = true;
                stealth_actions.push(format!("Params(-{})", removed_params.len()));
            }
    }

    // 4. Prepare outbound request with Stealth Mode headers
    req.headers.remove("proxy-connection");
    req.headers.remove(PROXY_AUTHORIZATION);
    req.headers.remove(TRANSFER_ENCODING);
    req.headers
        .insert(CONNECTION, HeaderValue::from_static("close"));

    if cfg.protection_enabled {
        let hdr_actions = apply_request_stealth(&mut req.headers, &cfg.stealth, ctx.is_third_party);
        if !hdr_actions.is_empty() {
            modified_privacy = true;
            stealth_actions.extend(hdr_actions);
        }
    }

    let wants_cosmetic = cfg.protection_enabled
        && cfg.stealth.enabled
        && cfg.stealth.cosmetic_filtering
        && resource_type == ResourceType::Document;
    if wants_cosmetic {
        req.headers
            .insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));
    }

    let uri: Uri = effective_pq.parse().unwrap_or_else(|_| Uri::from_static("/"));
    let mut out_req = Request::builder().method(method.clone()).uri(uri);
    for (k, v) in &req.headers {
        out_req = out_req.header(k, v);
    }
    if !req.headers.contains_key(HOST) {
        let host_hdr = if (protocol == Protocol::Https && port == 443)
            || (protocol == Protocol::Http && port == 80)
        {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        out_req = out_req.header(HOST, host_hdr);
    }

    let out_req = match out_req.body(Full::new(req.body)) {
        Ok(r) => r,
        Err(e) => return text_error(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };

    // 5. Forward upstream
    let upstream_resp = match protocol {
        Protocol::Http => send_upstream_http(&host, port, out_req).await,
        Protocol::Https => {
            send_upstream_https(&host, port, out_req, Arc::clone(&runtime.upstream_tls)).await
        }
        Protocol::Dns => Err("Invalid protocol".to_string()),
    };

    let resp = match upstream_resp {
        Ok(r) => r,
        Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("Upstream error: {e}")),
    };

    let (mut resp_parts, resp_body) = resp.into_parts();
    let mut body_bytes = match resp_body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(e) => return text_error(StatusCode::BAD_GATEWAY, &format!("Upstream body error: {e}")),
    };

    // 6. Response Stealth Mode (3P Set-Cookie stripping)
    if cfg.protection_enabled
        && let Some(tag) =
            apply_response_stealth(&mut resp_parts.headers, &cfg.stealth, ctx.is_third_party)
        {
            modified_privacy = true;
            stealth_actions.push(tag.to_string());
        }

    // 7. HTML Cosmetic Filtering & Privacy Scriptlet Injection
    let mut cosmetic_injected = false;
    if cfg.protection_enabled
        && cfg.stealth.enabled
        && cfg.stealth.cosmetic_filtering
        && is_html_content_type(&resp_parts.headers)
    {
        let cosmetic = engine.cosmetic_for_host(&host, &effective_url);
        if !cosmetic.elemhide_disabled
            && let Some(payload) = build_html_injection_payload(
                &cosmetic,
                cfg.stealth.block_webrtc_leak,
                cfg.stealth.send_gpc,
            )
                && let Some(modified_body) =
                    inject_into_html_response(&mut resp_parts.headers, body_bytes.clone(), &payload)
                {
                    body_bytes = modified_body;
                    cosmetic_injected = true;
                }
    }

    resp_parts.headers.remove("transfer-encoding");
    if let Ok(len_val) = HeaderValue::from_str(&body_bytes.len().to_string()) {
        resp_parts.headers.insert(CONTENT_LENGTH, len_val);
    }

    let action = if cosmetic_injected {
        FilterAction::CosmeticInjected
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
            matched_rule: None,
            filter_list: None,
            stealth_actions,
            saved_bytes: 0,
        },
        false,
    );

    Response::from_parts(resp_parts, Full::new(body_bytes))
}

async fn send_upstream_http(
    host: &str,
    port: u16,
    req: Request<Full<Bytes>>,
) -> Result<Response<Incoming>, String> {
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("TCP connect {host}:{port}: {e}"))?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("HTTP handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| format!("HTTP send: {e}"))
}

async fn send_upstream_https(
    host: &str,
    port: u16,
    req: Request<Full<Bytes>>,
    tls_cfg: Arc<rustls::ClientConfig>,
) -> Result<Response<Incoming>, String> {
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("TCP connect {host}:{port}: {e}"))?;
    let sname = ServerName::try_from(host.to_string())
        .map_err(|_| format!("Invalid TLS server name: {host}"))?;
    let connector = TlsConnector::from(tls_cfg);
    let tls_stream = connector
        .connect(sname, stream)
        .await
        .map_err(|e| format!("TLS connect {host}:{port}: {e}"))?;
    let io = TokioIo::new(tls_stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| format!("HTTPS handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(|e| format!("HTTPS send: {e}"))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && let Ok(port) = p.parse::<u16>() {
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

fn text_error(status: StatusCode, msg: &str) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(msg.to_string())))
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
                    "<html><head><title>OK</title></head><body>uri={}|dnt={has_dnt}|gpc={has_gpc}|xcd={has_xcd}</body></html>",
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
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let _ = write_http_response(&mut stream, resp, false).await;
        }
    }

    #[tokio::test]
    async fn end_to_end_http_proxy_blocks_ads_strips_params_and_injects_cosmetic() {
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

        // 1. Blocked ad script
        let mut s1 = TcpStream::connect(proxy_addr).await.unwrap();
        s1.write_all(
            b"GET http://ads.doubleclick.net/banner.js HTTP/1.1\r\nHost: ads.doubleclick.net\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut buf1 = String::new();
        s1.read_to_string(&mut buf1).await.unwrap();
        assert!(buf1.to_ascii_lowercase().contains("x-renoadblock: blocked"));
        assert!(buf1.contains("Blocked by RenoAdblock"));

        // 2. Allowed HTML page with tracking params & headers stripped + cosmetic injected
        let mut s2 = TcpStream::connect(proxy_addr).await.unwrap();
        let req2 = format!(
            "GET http://{upstream_addr}/news?id=7&utm_source=ads&fbclid=xyz HTTP/1.1\r\nHost: {upstream_addr}\r\nAccept: text/html\r\nX-Client-Data: secret123\r\nConnection: close\r\n\r\n"
        );
        s2.write_all(req2.as_bytes()).await.unwrap();
        let mut buf2 = String::new();
        s2.read_to_string(&mut buf2).await.unwrap();
        assert!(buf2.contains("uri=/news?id=7|dnt=true|gpc=true|xcd=false"));
        assert!(buf2.contains("data-renoadblock=\"cosmetic\""));
        assert!(buf2.contains("data-renoadblock=\"scriptlets\""));

        let snap = telemetry.snapshot();
        assert_eq!(snap.blocked_requests, 1);
        assert_eq!(snap.cosmetic_injected, 1);

        let _ = tx.send(true);
        let _ = proxy_task.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn end_to_end_https_mitm_filters_subpath_and_forwards_clean_request() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("reno_proxy_https_{nonce}"));
        let paths = AppPaths::from_root(&tmp);
        let ca = CertAuthority::load_or_create(&paths).unwrap();

        let upstream_tls_cfg = ca.server_config_for_host("127.0.0.1").unwrap();
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();

        tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(upstream_tls_cfg);
            if let Ok((tcp, _)) = upstream_listener.accept().await
                && let Ok(tls) = acceptor.accept(tcp).await {
                    serve_mock_upstream_once(tls, false).await;
                }
        });

        let mut cfg = AppConfig::default();
        cfg.proxy.https_bypass_domains.clear();
        cfg.proxy.https_filtering = true;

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
        let connect_resp = String::from_utf8_lossy(&hdr_buf[..n]);
        assert!(connect_resp.starts_with("HTTP/1.1 200"));

        let mut roots = RootCertStore::empty();
        roots
            .add(rustls_pki_types::CertificateDer::from(
                ca.ca_cert_der().to_vec(),
            ))
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let client_tls_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = TlsConnector::from(client_tls_cfg);
        let mut tls = connector
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .expect("MITM TLS handshake must succeed");

        // 1. Blocked HTTPS sub-path inside keep-alive MITM tunnel
        tls.write_all(
            b"GET /secret-tracker.js HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp1_buf = vec![0u8; 1024];
        let n1 = tls.read(&mut resp1_buf).await.unwrap();
        let resp1 = String::from_utf8_lossy(&resp1_buf[..n1]);
        assert!(resp1.contains("Blocked by RenoAdblock"));

        // 2. Allowed HTTPS request forwarded to real TLS upstream with fbclid stripped
        tls.write_all(
            b"GET /clean-page?x=1&fbclid=track HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp2_buf = String::new();
        tls.read_to_string(&mut resp2_buf).await.unwrap();
        assert!(resp2_buf.contains("upstream-https-ok:/clean-page?x=1"));

        let _ = tx.send(true);
        let _ = proxy_task.await;
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
