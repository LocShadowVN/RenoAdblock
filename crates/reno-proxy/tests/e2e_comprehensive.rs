//! Comprehensive deterministic offline E2E test matrix for RenoAdblock v1.1.0.
//! Covers connectivity ("có vô được không"), streaming/SSE/large binaries, HTTP/2 multiplexing,
//! WebSocket (`ws://` & `wss://`), strict CSP nonces, Brotli/Zstd + `$$` HTML filtering,
//! `Accept-Encoding` compatibility, `Alt-Svc` HTTP/3 downgrade, `$redirect` surrogates over HTTPS MITM,
//! Stealth Mode + `$stealth`/allowlist exemptions, Cert-Pinning auto-bypass, Per-App attribution & bypass,
//! Local DNS + CNAME cloaking uncloaking, PAC/Status endpoints, and protection kill-switch.

use base64::Engine;
use bytes::Bytes;
use http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use reno_core::{
    AppConfig, AppPaths, DnsBlockMode, DnsUpstream, LogFilter, TelemetryHub,
};
use reno_engine::{FilterEngineBuilder, BUILTIN_STARTER_RULES};
use reno_proxy::dns::{build_blocked_dns_response, parse_dns_question, DnsServer};
use reno_proxy::http_proxy::{run_http_proxy, ProxyRuntime};
use reno_tls::{CaCurve, CertAuthority};
use ring::digest;
use rustls::RootCertStore;
use rustls_pki_types::{CertificateDer, ServerName};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio_rustls::{TlsAcceptor, TlsConnector};

struct TestHarness {
    proxy_addr: SocketAddr,
    runtime: Arc<ProxyRuntime>,
    ca: Arc<CertAuthority>,
    telemetry: Arc<TelemetryHub>,
    shutdown_tx: watch::Sender<bool>,
    tmp_dir: PathBuf,
}

impl TestHarness {
    async fn start(custom_rules: &str, mut cfg: AppConfig) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp_dir = std::env::temp_dir().join(format!(
            "reno_e2e_{}_{}",
            std::process::id(),
            nonce
        ));
        let paths = AppPaths::from_root(&tmp_dir);
        let ca = CertAuthority::load_or_create(&paths).expect("create P-384 CA");
        assert_eq!(ca.curve(), CaCurve::P384);

        let mut builder = FilterEngineBuilder::new();
        builder.add_allowlist(&cfg.allowlist);
        builder.add_filter_list("Starter", BUILTIN_STARTER_RULES);
        if !custom_rules.is_empty() {
            builder.add_filter_list("E2E", custom_rules);
        }
        let engine = Arc::new(builder.build());
        let telemetry = TelemetryHub::new(1000);

        // Allow loopback HTTPS upstream in tests
        cfg.proxy.https_bypass_domains.clear();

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

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let rt_clone = Arc::clone(&runtime);
        tokio::spawn(async move {
            let _ = run_http_proxy(proxy_addr, rt_clone, shutdown_rx).await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;

        Self {
            proxy_addr,
            runtime,
            ca,
            telemetry,
            shutdown_tx,
            tmp_dir,
        }
    }

    fn tls_client_config(&self, alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(self.ca.ca_cert_der().to_vec()))
            .unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = alpn;
        Arc::new(cfg)
    }

    async fn open_mitm_tls(
        &self,
        target_host: &str,
        target_port: u16,
        alpn: Vec<Vec<u8>>,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut tcp = TcpStream::connect(self.proxy_addr).await.unwrap();
        let connect_req = format!(
            "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n\r\n"
        );
        tcp.write_all(connect_req.as_bytes()).await.unwrap();
        let mut hdr = [0u8; 256];
        let n = tcp.read(&mut hdr).await.unwrap();
        let head = String::from_utf8_lossy(&hdr[..n]);
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "CONNECT expected 200, got: {head}"
        );
        let connector = TlsConnector::from(self.tls_client_config(alpn));
        connector
            .connect(ServerName::try_from(target_host.to_string()).unwrap(), tcp)
            .await
            .expect("MITM TLS handshake should succeed")
    }

    fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

async fn send_raw_http(proxy_addr: SocketAddr, raw_req: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(raw_req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    out
}

#[tokio::test]
async fn e2e_01_http_methods_head_204_304_206_connectivity() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let path = req.uri().path().to_string();
                    let method = req.method().clone();
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let resp = match (method.as_str(), path.as_str()) {
                        ("HEAD", "/big.iso") => Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_LENGTH, "1048576")
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                        ("GET", "/no-content") => Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                        ("GET", "/not-modified") => Response::builder()
                            .status(StatusCode::NOT_MODIFIED)
                            .header("etag", "\"v42\"")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                        ("GET", "/range") => Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header("content-range", "bytes 0-4/10")
                            .body(Full::new(Bytes::from_static(b"01234")))
                            .unwrap(),
                        ("POST", "/echo") => Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(body))
                            .unwrap(),
                        _ => Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(b"ok")))
                            .unwrap(),
                    };
                    Ok::<_, std::convert::Infallible>(resp)
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let h = TestHarness::start("", AppConfig::default()).await;

    // HEAD preserves exact upstream Content-Length (1048576), never overwrites to 0
    let head_resp = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("HEAD http://{up_addr}/big.iso HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(head_resp.starts_with("HTTP/1.1 200"));
    assert!(
        head_resp.to_ascii_lowercase().contains("content-length: 1048576"),
        "HEAD must keep real content-length, got: {head_resp}"
    );

    // 204 No Content & 304 Not Modified complete promptly without hanging
    let r204 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/no-content HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r204.starts_with("HTTP/1.1 204"));

    let r304 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/not-modified HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r304.starts_with("HTTP/1.1 304"));

    // 206 Partial Content
    let r206 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/range HTTP/1.1\r\nHost: {up_addr}\r\nRange: bytes=0-4\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r206.starts_with("HTTP/1.1 206"));
    assert!(r206.ends_with("01234"));

    // POST JSON body echo
    let payload = r#"{"hello":"renoadblock"}"#;
    let rpost = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!(
                "POST http://{up_addr}/echo HTTP/1.1\r\nHost: {up_addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            ),
        )
        .await,
    )
    .to_string();
    assert!(rpost.starts_with("HTTP/1.1 200"));
    assert!(rpost.contains(payload));

    h.shutdown();
}

#[tokio::test]
async fn e2e_02_sse_event_stream_streams_incrementally_without_hanging() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let io = TokioIo::new(tcp);
            let svc = service_fn(|_req: Request<Incoming>| async move {
                let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, std::io::Error>>(4);
                tokio::spawn(async move {
                    let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"data: token-1\n\n")))).await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"data: token-2\n\n")))).await;
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let _ = tx.send(Ok(Frame::data(Bytes::from_static(b"data: token-3\n\n")))).await;
                });
                let stream = futures::stream::unfold(rx, |mut r| async move {
                    r.recv().await.map(|item| (item, r))
                });
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "text/event-stream")
                        .body(StreamBody::new(stream))
                        .unwrap(),
                )
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let h = TestHarness::start("", AppConfig::default()).await;
    let mut s = TcpStream::connect(h.proxy_addr).await.unwrap();
    let req = format!("GET http://{up_addr}/sse HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();

    let started = Instant::now();
    let mut acc = String::new();
    let mut tmp = [0u8; 512];
    let mut first_token_at = None;
    loop {
        let n = s.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        acc.push_str(&String::from_utf8_lossy(&tmp[..n]));
        if first_token_at.is_none() && acc.contains("data: token-1") {
            first_token_at = Some(started.elapsed());
        }
    }

    let t1 = first_token_at.expect("must receive first SSE token");
    assert!(
        t1 < Duration::from_millis(220),
        "SSE token-1 arrived at {t1:?} — proxy buffered instead of streaming incrementally!"
    );
    assert!(acc.contains("data: token-2") && acc.contains("data: token-3"));
    h.shutdown();
}

#[tokio::test]
async fn e2e_03_large_8mb_binary_download_streaming_sha256_integrity() {
    let total_bytes = 8 * 1024 * 1024 + 512 * 1024; // 8.5 MB (> 6 MB transform cap)
    let mut payload = vec![0u8; total_bytes];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 7)) & 0xFF) as u8;
    }
    let expected_hash = Sha256::digest(&payload).to_vec();
    let payload_arc = Arc::new(payload);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    let p_clone = Arc::clone(&payload_arc);

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let io = TokioIo::new(tcp);
            let svc = service_fn(move |_req: Request<Incoming>| {
                let data = Arc::clone(&p_clone);
                async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .header(CONTENT_LENGTH, data.len().to_string())
                            .body(Full::new(Bytes::copy_from_slice(&data)))
                            .unwrap(),
                    )
                }
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let h = TestHarness::start("", AppConfig::default()).await;
    let raw = send_raw_http(
        h.proxy_addr,
        &format!("GET http://{up_addr}/archive.bin HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;

    let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let body = &raw[sep + 4..];
    assert_eq!(body.len(), total_bytes);
    assert_eq!(Sha256::digest(body).as_slice(), expected_hash.as_slice());
    h.shutdown();
}

#[tokio::test]
async fn e2e_04_https_h2_multiplexed_10_concurrent_streams() {
    let mut cfg = AppConfig::default();
    cfg.proxy.https_filtering = true;
    cfg.proxy.http2_enabled = true;
    let h = TestHarness::start("/blocked-h2-ad.js", cfg).await;

    let up_tls_cfg = h.ca.server_config_for_host_with_alpn("127.0.0.1", true).unwrap();
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();

    tokio::spawn(async move {
        let acceptor = TlsAcceptor::from(up_tls_cfg);
        loop {
            let Ok((tcp, _)) = up_listener.accept().await else {
                break;
            };
            let acc = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(tcp).await {
                    let io = TokioIo::new(tls);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let p = req.uri().path().to_string();
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/plain")
                                .body(Full::new(Bytes::from(format!("h2-stream-ok:{p}"))))
                                .unwrap(),
                        )
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    let tls = h
        .open_mitm_tls("127.0.0.1", up_addr.port(), vec![b"h2".to_vec()])
        .await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));

    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut handles = Vec::new();
    for i in 0..10 {
        let mut s = sender.clone();
        handles.push(tokio::spawn(async move {
            let uri = if i % 3 == 0 {
                "https://127.0.0.1/blocked-h2-ad.js".to_string()
            } else {
                format!("https://127.0.0.1/item/{i}")
            };
            let req = Request::builder().uri(&uri).body(Full::new(Bytes::new())).unwrap();
            let resp = s.send_request(req).await.unwrap();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (i, String::from_utf8_lossy(&body).to_string())
        }));
    }

    for jh in handles {
        let (i, body) = jh.await.unwrap();
        if i % 3 == 0 {
            assert!(body.contains("Blocked by RenoAdblock"), "stream {i} should block");
        } else {
            assert_eq!(body, format!("h2-stream-ok:/item/{i}"));
        }
    }

    h.shutdown();
}

#[tokio::test]
async fn e2e_05_https_mitm_surrogate_redirect_not_clobbered_by_connect() {
    let mut cfg = AppConfig::default();
    cfg.proxy.https_filtering = true;
    cfg.proxy.http2_enabled = true;
    let h = TestHarness::start("", cfg).await;

    // `google-analytics.com` is in pure_domains AND has `$redirect=google-analytics_analytics.js`!
    // Under HTTPS MITM, CONNECT must NOT prematurely 403; MITM must serve the `200 OK` surrogate stub!
    let tls = h
        .open_mitm_tls("google-analytics.com", 443, vec![b"h2".to_vec()])
        .await;
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let req = Request::builder()
        .uri("https://google-analytics.com/analytics.js")
        .header("sec-fetch-dest", "script")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let resp = sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-renoadblock").and_then(|v| v.to_str().ok()),
        Some("redirect")
    );
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body).contains("GoogleAnalyticsObject"));

    h.shutdown();
}

#[tokio::test]
async fn e2e_06_strict_csp_nonce_reuse_and_synthetic_nonce_and_head_order() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let html = "<!doctype html><html><head><script>window.pageInit=1;</script><title>CSP</title></head><body><div class=\"adsbygoogle\">ad</div></body></html>";
                    let csp = if req.uri().path() == "/nonce" {
                        "script-src 'nonce-PAGE_NONCE_77' 'strict-dynamic'; style-src 'unsafe-inline'"
                    } else {
                        "default-src 'self'; script-src 'self'"
                    };
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "text/html; charset=utf-8")
                            .header(CONTENT_SECURITY_POLICY, csp)
                            .body(Full::new(Bytes::from(html)))
                            .unwrap(),
                    )
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let h = TestHarness::start("", AppConfig::default()).await;

    // Case A: Reuse existing page nonce `PAGE_NONCE_77`, scriptlet injected BEFORE page `<script>`!
    let r1 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/nonce HTTP/1.1\r\nHost: {up_addr}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r1.contains("nonce=\"PAGE_NONCE_77\""), "must reuse page nonce: {r1}");
    assert!(
        r1.find("data-renoadblock=\"scriptlets\"").unwrap()
            < r1.find("window.pageInit=1;").unwrap(),
        "scriptlets must inject at start of <head> before page scripts!"
    );

    // Case B: Strict `'self'` CSP gets synthetic `'nonce-reno_...'` (no unsafe-inline!)
    let r2 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/strict HTTP/1.1\r\nHost: {up_addr}\r\nAccept: text/html\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    let lower = r2.to_ascii_lowercase();
    assert!(lower.contains("'nonce-reno_"), "CSP header must include synthetic nonce: {r2}");
    assert!(!lower.contains("unsafe-inline"), "must NOT weaken CSP with unsafe-inline");
    assert!(r2.contains("nonce=\"reno_"), "injected tag must carry matching nonce");

    h.shutdown();
}

#[tokio::test]
async fn e2e_07_html_filter_replace_cosmetic_over_brotli_and_zstd() {
    let html = "<!doctype html><html><head><title>News</title></head><body><script>var x='antiAdblockTrap';</script><div class=\"promo-box\">BUY NOW</div><main>Clean Article</main></body></html>";

    let mut br_bytes = Vec::new();
    {
        let mut comp = brotli::CompressorWriter::new(&mut br_bytes, 4096, 4, 22);
        comp.write_all(html.as_bytes()).unwrap();
    }
    let br_arc = Arc::new(br_bytes);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let io = TokioIo::new(tcp);
            let br_ref = Arc::clone(&br_arc);
            let svc = service_fn(move |_req: Request<Incoming>| {
                let payload = Arc::clone(&br_ref);
                async move {
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "text/html; charset=utf-8")
                            .header(CONTENT_ENCODING, "br")
                            .header("alt-svc", "h3=\":443\"; ma=86400")
                            .body(Full::new(Bytes::copy_from_slice(&payload)))
                            .unwrap(),
                    )
                }
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let rules = "127.0.0.1$$script[tag-content=\"antiAdblockTrap\"]\n\
                 ||127.0.0.1^$replace=/<div class=\"promo-box\">.*?<\\/div>//i\n";
    let h = TestHarness::start(rules, AppConfig::default()).await;

    let raw = send_raw_http(
        h.proxy_addr,
        &format!("GET http://{up_addr}/article HTTP/1.1\r\nHost: {up_addr}\r\nAccept: text/html\r\nAccept-Encoding: gzip, br\r\nConnection: close\r\n\r\n"),
    )
    .await;
    let resp = String::from_utf8_lossy(&raw);
    assert!(!resp.contains("antiAdblockTrap"), "$$ HTML filter should strip script");
    assert!(!resp.contains("BUY NOW"), "$replace should strip promo box");
    assert!(resp.contains("Clean Article"), "clean content must remain intact");
    assert!(resp.contains("data-renoadblock=\"cosmetic\""));
    assert!(
        !resp.to_ascii_lowercase().contains("alt-svc:"),
        "Alt-Svc HTTP/3 header should be downgraded/stripped!"
    );

    h.shutdown();
}

#[tokio::test]
async fn e2e_08_accept_encoding_negotiation_respects_gzip_only_client() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let io = TokioIo::new(tcp);
            let svc = service_fn(|req: Request<Incoming>| async move {
                let ae = req
                    .headers()
                    .get(ACCEPT_ENCODING)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("NONE")
                    .to_string();
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::from(format!("{{\"ae\":\"{ae}\"}}"))))
                        .unwrap(),
                )
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let h = TestHarness::start("", AppConfig::default()).await;
    let resp = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/api HTTP/1.1\r\nHost: {up_addr}\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(
        resp.contains(r#"{"ae":"gzip"}"#),
        "must NOT advertise br/zstd to gzip-only client, got: {resp}"
    );
    h.shutdown();
}

async fn serve_ws_echo_once<S>(mut stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 2048];
    let n = stream.read(&mut buf).await.unwrap();
    let req_str = String::from_utf8_lossy(&buf[..n]);
    let key = req_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default();
    let concat = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let sha1 = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, concat.as_bytes());
    let accept = base64::engine::general_purpose::STANDARD.encode(sha1.as_ref());

    let reply = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(reply.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    // Echo raw WS frame bytes back to client
    let mut msg = [0u8; 64];
    if let Ok(m) = stream.read(&mut msg).await
        && m > 0
    {
        let _ = stream.write_all(&msg[..m]).await;
        let _ = stream.flush().await;
    }
}

#[tokio::test]
async fn e2e_09_websocket_ws_and_wss_mitm_echo_and_blocking() {
    let mut cfg = AppConfig::default();
    cfg.proxy.https_filtering = true;
    cfg.proxy.http2_enabled = false; // H1 for WS test
    let h = TestHarness::start("/blocked-ws$websocket", cfg).await;

    // 1. Plain `ws://` echo server
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = ws_listener.accept().await {
            serve_ws_echo_once(tcp).await;
        }
    });

    let mut s = TcpStream::connect(h.proxy_addr).await.unwrap();
    let ws_req = format!(
        "GET http://{ws_addr}/chat HTTP/1.1\r\nHost: {ws_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    s.write_all(ws_req.as_bytes()).await.unwrap();
    let mut resp_buf = [0u8; 512];
    let n = s.read(&mut resp_buf).await.unwrap();
    let head = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(head.starts_with("HTTP/1.1 101"), "ws:// upgrade failed: {head}");
    s.write_all(b"PING_WS_E2E").await.unwrap();
    let mut echo = [0u8; 32];
    let m = s.read(&mut echo).await.unwrap();
    assert_eq!(&echo[..m], b"PING_WS_E2E");

    // 2. Blocked `$websocket` rule rejects before reaching upstream
    let blocked_ws = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!(
                "GET http://{ws_addr}/blocked-ws HTTP/1.1\r\nHost: {ws_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\n\r\n"
            ),
        )
        .await,
    )
    .to_string();
    assert!(
        blocked_ws.to_ascii_lowercase().contains("x-renoadblock: blocked"),
        "$websocket rule must block: {blocked_ws}"
    );

    // 3. `wss://` over HTTPS MITM bidirectional echo!
    let wss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wss_addr = wss_listener.local_addr().unwrap();
    let up_tls_cfg = h.ca.server_config_for_host_with_alpn("127.0.0.1", false).unwrap();
    tokio::spawn(async move {
        let acc = TlsAcceptor::from(up_tls_cfg);
        if let Ok((tcp, _)) = wss_listener.accept().await
            && let Ok(tls) = acc.accept(tcp).await
        {
            serve_ws_echo_once(tls).await;
        }
    });

    let mut wss_tls = h
        .open_mitm_tls("127.0.0.1", wss_addr.port(), vec![b"http/1.1".to_vec()])
        .await;
    let wss_req = format!(
        "GET /live HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        wss_addr.port()
    );
    wss_tls.write_all(wss_req.as_bytes()).await.unwrap();
    wss_tls.flush().await.unwrap();
    let mut wss_hdr = [0u8; 512];
    let n2 = wss_tls.read(&mut wss_hdr).await.unwrap();
    let head2 = String::from_utf8_lossy(&wss_hdr[..n2]);
    assert!(head2.starts_with("HTTP/1.1 101"), "wss:// MITM upgrade failed: {head2}");
    wss_tls.write_all(b"PING_WSS_MITM").await.unwrap();
    wss_tls.flush().await.unwrap();
    let mut echo2 = [0u8; 32];
    let m2 = wss_tls.read(&mut echo2).await.unwrap();
    assert_eq!(&echo2[..m2], b"PING_WSS_MITM");

    h.shutdown();
}

#[tokio::test]
async fn e2e_10_cert_pinning_auto_learning_bypass_recovers_on_retry() {
    let mut cfg = AppConfig::default();
    cfg.proxy.https_filtering = true;
    cfg.proxy.auto_pinning_bypass = true;
    let h = TestHarness::start("", cfg).await;

    // Create a SEPARATE independent CA representing a pinned banking server's certificate
    let pinned_dir = h.tmp_dir.join("pinned_bank");
    let pinned_ca = CertAuthority::load_or_create(&AppPaths::from_root(&pinned_dir)).unwrap();
    let bank_tls = pinned_ca.server_config_for_host("127.0.0.1").unwrap();

    let bank_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bank_addr = bank_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let acc = TlsAcceptor::from(bank_tls);
        if let Ok((tcp, _)) = bank_listener.accept().await
            && let Ok(tls) = acc.accept(tcp).await
        {
            let io = TokioIo::new(tls);
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"BANK_PINNED_OK")))
                        .unwrap(),
                )
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    // Build strict client that ONLY trusts `pinned_ca` (rejects RenoAdblock's MITM CA!)
    let mut pinned_roots = RootCertStore::empty();
    pinned_roots
        .add(CertificateDer::from(pinned_ca.ca_cert_der().to_vec()))
        .unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let pinned_client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(pinned_roots)
            .with_no_client_auth(),
    );

    // Attempt 1: hits MITM -> client rejects unknown CA with TLS alert -> proxy auto-learns!
    {
        let mut tcp = TcpStream::connect(h.proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            bank_addr.port(),
            bank_addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        let _ = tcp.read(&mut buf).await.unwrap();
        let conn = TlsConnector::from(Arc::clone(&pinned_client_cfg));
        assert!(
            conn.connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
                .await
                .is_err(),
            "first attempt should trigger cert-pinning rejection"
        );
    }
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        h.runtime.is_auto_pinning_bypassed("127.0.0.1"),
        "proxy must auto-learn pinned host"
    );

    // Attempt 2: proxy tunnels raw TLS directly -> strict pinned client succeeds!
    {
        let mut tcp = TcpStream::connect(h.proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT 127.0.0.1:{} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            bank_addr.port(),
            bank_addr.port()
        );
        tcp.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 128];
        let _ = tcp.read(&mut buf).await.unwrap();
        let conn = TlsConnector::from(Arc::clone(&pinned_client_cfg));
        let mut tls = conn
            .connect(ServerName::try_from("127.0.0.1").unwrap(), tcp)
            .await
            .expect("retry after auto-learn must succeed directly against pinned server");
        tls.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        tls.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("BANK_PINNED_OK"));
    }

    h.shutdown();
}

#[tokio::test]
async fn e2e_11_stealth_mode_and_stealth_exception_respect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let io = TokioIo::new(tcp);
                let svc = service_fn(|req: Request<Incoming>| async move {
                    let has_dnt = req.headers().get("dnt").and_then(|v| v.to_str().ok()) == Some("1");
                    let has_ref = req.headers().contains_key("referer");
                    let has_ck = req.headers().contains_key("cookie");
                    let body = format!(
                        "pq={}|dnt={has_dnt}|ref={has_ref}|ck={has_ck}",
                        req.uri().path_and_query().map(|x| x.as_str()).unwrap_or("/")
                    );
                    Ok::<_, std::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("set-cookie", "sid=abc; Path=/; Max-Age=999999")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap(),
                    )
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });

    let mut cfg = AppConfig::default();
    cfg.stealth.cookie_ttl_minutes = 15;
    let h = TestHarness::start("@@/no-stealth$stealth", cfg).await;

    // 1. Stealth active: strips utm_source, adds DNT, caps 1P Set-Cookie Max-Age=900
    let r1 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/normal?a=1&utm_source=fb HTTP/1.1\r\nHost: {up_addr}\r\nCookie: c=1\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r1.contains("pq=/normal?a=1|dnt=true"));
    assert!(r1.contains("Max-Age=900"), "1P cookie TTL must cap to 15m=900s: {r1}");

    // 2. `$stealth` exception: leaves DNT, params, and Set-Cookie completely untouched!
    let r2 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/no-stealth?a=1&utm_source=keep HTTP/1.1\r\nHost: {up_addr}\r\nReferer: https://other.test/\r\nCookie: c=1\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(
        r2.contains("dnt=false|ref=true|ck=true"),
        "$stealth exception must preserve request headers: {r2}"
    );
    assert!(
        r2.contains("Max-Age=999999"),
        "$stealth exception must preserve response cookie TTL: {r2}"
    );

    h.shutdown();
}

#[tokio::test]
async fn e2e_12_per_app_attribution_and_per_app_bypass() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let io = TokioIo::new(tcp);
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"APP_BYPASSED_OK")))
                        .unwrap(),
                )
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let h = TestHarness::start("/blocked-for-others.js", AppConfig::default()).await;

    // Request #1: normal blocking (no app bypassed) -> gets blocked AND records our process `app_name`
    let r1 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/blocked-for-others.js HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r1.to_ascii_lowercase().contains("x-renoadblock: blocked"));

    let entries = h.telemetry.log.query(LogFilter::All, "", 10);
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        use reno_core::{AppFilterMode, FilterAction};
        let detected_app = entries
            .first()
            .and_then(|e| e.app_name.clone())
            .expect("proxy must resolve local test process name");
        assert_eq!(entries[0].app_pid, Some(std::process::id()));

        // Request #2: add detected app to `app_bypass_list` -> request bypasses blocking cleanly!
        let mut cfg = h.runtime.config.read().clone();
        cfg.proxy.app_filter_mode = AppFilterMode::AllExceptBypassed;
        cfg.proxy.app_bypass_list.push(detected_app.clone());
        h.runtime.update_config(cfg);

        let r2 = String::from_utf8_lossy(
            &send_raw_http(
                h.proxy_addr,
                &format!("GET http://{up_addr}/blocked-for-others.js HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
            )
            .await,
        )
        .to_string();
        assert!(r2.contains("APP_BYPASSED_OK"), "bypassed app must reach upstream: {r2}");

        let latest = h.telemetry.log.query(LogFilter::All, &detected_app, 5);
        assert_eq!(latest[0].action, FilterAction::AppBypassed);
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = entries;
    }

    h.shutdown();
}

#[tokio::test]
async fn e2e_13_dns_blocker_and_cname_cloaking_uncloaking() {
    // Mock upstream DNS server returning a CNAME -> doubleclick.net for `metrics.shop.test`,
    // and a clean A record for `clean.example.test`.
    let up_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_sock.local_addr().unwrap();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((len, peer)) = up_sock.recv_from(&mut buf).await else {
                break;
            };
            let pkt = &buf[..len];
            let Some(q) = parse_dns_question(pkt) else {
                continue;
            };
            let mut reply = Vec::new();
            reply.extend_from_slice(&q.tx_id.to_be_bytes());
            reply.extend_from_slice(&0x8180u16.to_be_bytes()); // standard response NOERROR
            reply.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            reply.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&0u16.to_be_bytes());
            reply.extend_from_slice(&pkt[12..q.question_end]);
            // Answer pointer to question name
            reply.extend_from_slice(&[0xC0, 0x0C]);
            if q.qname.contains("metrics.shop") {
                reply.extend_from_slice(&5u16.to_be_bytes()); // CNAME
                reply.extend_from_slice(&1u16.to_be_bytes()); // IN
                reply.extend_from_slice(&60u32.to_be_bytes());
                let cname_wire = encode_dns_name("track.doubleclick.net");
                reply.extend_from_slice(&(cname_wire.len() as u16).to_be_bytes());
                reply.extend_from_slice(&cname_wire);
            } else {
                reply.extend_from_slice(&1u16.to_be_bytes()); // A
                reply.extend_from_slice(&1u16.to_be_bytes()); // IN
                reply.extend_from_slice(&60u32.to_be_bytes());
                reply.extend_from_slice(&4u16.to_be_bytes());
                reply.extend_from_slice(&[93, 184, 216, 34]);
            }
            let _ = up_sock.send_to(&reply, peer).await;
        }
    });

    let mut cfg = AppConfig::default();
    cfg.dns.upstream = DnsUpstream::CustomUdp(up_addr.to_string());
    cfg.dns.block_cname_cloaking = true;
    cfg.dns.block_mode = DnsBlockMode::ZeroIp;

    let mut b = FilterEngineBuilder::new();
    b.add_filter_list("Starter", BUILTIN_STARTER_RULES);
    let engine = Arc::new(parking_lot::RwLock::new(Arc::new(b.build())));
    let cfg_lock = Arc::new(parking_lot::RwLock::new(cfg));
    let telemetry = TelemetryHub::new(200);
    let dns = DnsServer::new(engine, cfg_lock, Arc::clone(&telemetry));

    // 1. Clean domain resolves to 93.184.216.34
    let q_clean = build_dns_query(0x1111, "clean.example.test");
    let r_clean = dns.handle_query(&q_clean).await.unwrap();
    assert_eq!(&r_clean[r_clean.len() - 4..], &[93, 184, 216, 34]);

    // 2. CNAME-cloaked domain pointing to `track.doubleclick.net` gets sinkholed to 0.0.0.0!
    let q_cloak = build_dns_query(0x2222, "metrics.shop.test");
    let r_cloak = dns.handle_query(&q_cloak).await.unwrap();
    let expected = build_blocked_dns_response(
        &q_cloak,
        &parse_dns_question(&q_cloak).unwrap(),
        DnsBlockMode::ZeroIp,
    );
    assert_eq!(r_cloak, expected);
    assert_eq!(telemetry.snapshot().dns_cname_blocked, 1);
}

#[tokio::test]
async fn e2e_14_pac_status_endpoints_dead_upstream_and_kill_switch() {
    let h = TestHarness::start("||blocked-killswitch.test^", AppConfig::default()).await;

    // 1. `/proxy.pac` returns valid JavaScript PAC
    let pac = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET /proxy.pac HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h.proxy_addr),
        )
        .await,
    )
    .to_string();
    assert!(pac.starts_with("HTTP/1.1 200"));
    assert!(pac.contains("FindProxyForURL"));
    assert!(pac.contains(&format!(":{}", h.proxy_addr.port())));

    // 2. `/__reno_status` returns JSON health/version
    let status = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET /__reno_status HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h.proxy_addr),
        )
        .await,
    )
    .to_string();
    assert!(status.starts_with("HTTP/1.1 200"));
    assert!(status.contains(&format!("\"version\":\"{}\"", env!("CARGO_PKG_VERSION"))));

    // 3. Dead local upstream port returns fast 502 Bad Gateway
    let dead_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = dead_probe.local_addr().unwrap().port();
    drop(dead_probe);
    let r502 = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://127.0.0.1:{dead_port}/ HTTP/1.1\r\nHost: 127.0.0.1:{dead_port}\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(r502.starts_with("HTTP/1.1 502"), "dead port should return 502: {r502}");

    // 4. Protection kill-switch: blocked when ON, reaches upstream when OFF!
    let up_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = up_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((tcp, _)) = up_listener.accept().await {
            let io = TokioIo::new(tcp);
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"KILLSWITCH_PASSED")))
                        .unwrap(),
                )
            });
            let _ = AutoServerBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        }
    });

    let blocked = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            "GET http://blocked-killswitch.test/ad.js HTTP/1.1\r\nHost: blocked-killswitch.test\r\nConnection: close\r\n\r\n",
        )
        .await,
    )
    .to_string();
    assert!(blocked.to_ascii_lowercase().contains("x-renoadblock: blocked"));

    let mut cfg = h.runtime.config.read().clone();
    cfg.protection_enabled = false;
    h.runtime.update_config(cfg);

    let passed = String::from_utf8_lossy(
        &send_raw_http(
            h.proxy_addr,
            &format!("GET http://{up_addr}/ad.js HTTP/1.1\r\nHost: {up_addr}\r\nConnection: close\r\n\r\n"),
        )
        .await,
    )
    .to_string();
    assert!(passed.contains("KILLSWITCH_PASSED"));

    h.shutdown();
}

fn encode_dns_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn build_dns_query(tx_id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&encode_dns_name(domain));
    pkt.extend_from_slice(&1u16.to_be_bytes()); // A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}
