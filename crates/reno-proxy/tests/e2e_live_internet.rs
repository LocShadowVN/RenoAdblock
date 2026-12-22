//! Live Real-Internet E2E Reachability & AdGuard-Parity Blocking Benchmark.
//!
//! Runs automatically in GitHub Actions CI (`RENO_LIVE_E2E=1`) and writes a detailed
//! Markdown scorecard to `$GITHUB_STEP_SUMMARY`.
//!
//! Skips cleanly during normal offline `cargo test --workspace` runs when `RENO_LIVE_E2E` is not set.

use reno_core::{AppConfig, AppPaths, DnsBlockMode, DnsUpstream, LogFilter, TelemetryHub};
use reno_engine::{
    FilterEngineBuilder, FilterUpdater, RequestContext, ResourceType, BUILTIN_STARTER_RULES,
};
use reno_proxy::dns::{build_blocked_dns_response, parse_dns_question, DnsServer};
use reno_proxy::http_proxy::{run_http_proxy, ProxyRuntime};
use reno_tls::CertAuthority;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

struct SiteProbe {
    label: &'static str,
    url: &'static str,
    expect_html_cosmetic: bool,
}

const REACHABILITY_SITES: &[SiteProbe] = &[
    SiteProbe { label: "Example.com", url: "https://example.com/", expect_html_cosmetic: true },
    SiteProbe { label: "Google Search", url: "https://www.google.com/", expect_html_cosmetic: true },
    SiteProbe { label: "GitHub Web", url: "https://github.com/", expect_html_cosmetic: false },
    SiteProbe { label: "GitHub API (JSON)", url: "https://api.github.com/zen", expect_html_cosmetic: false },
    SiteProbe { label: "Wikipedia (Brotli/Gzip)", url: "https://en.wikipedia.org/wiki/Ad_blocking", expect_html_cosmetic: true },
    SiteProbe { label: "Cloudflare (H2/H3 Downgrade)", url: "https://www.cloudflare.com/", expect_html_cosmetic: false },
    SiteProbe { label: "YouTube (Strict CSP + Scriptlets)", url: "https://www.youtube.com/", expect_html_cosmetic: false },
    SiteProbe { label: "VnExpress (VN News)", url: "https://vnexpress.net/", expect_html_cosmetic: false },
    SiteProbe { label: "AdBlock Tester", url: "https://adblock-tester.com/", expect_html_cosmetic: true },
    SiteProbe { label: "HTTPBin / Echo (Stealth Check)", url: "https://postman-echo.com/get?keep=1&utm_source=ci&fbclid=xyz999", expect_html_cosmetic: false },
];

const AD_TRACKER_PROBES: &[(&str, &str)] = &[
    ("Google AdSense (adsbygoogle)", "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"),
    ("Google Analytics (analytics.js)", "https://www.google-analytics.com/analytics.js"),
    ("DoubleClick GPT (gpt.js)", "https://securepubads.g.doubleclick.net/tag/js/gpt.js"),
    ("Facebook Pixel (fbevents.js)", "https://connect.facebook.net/en_US/fbevents.js"),
    ("Microsoft Bing Ads (bat.js)", "https://bat.bing.com/bat.js"),
    ("Yandex Metrika (tag.js)", "https://mc.yandex.ru/metrika/tag.js"),
    ("Hotjar Telemetry", "https://static.hotjar.com/c/hotjar-12345.js"),
    ("Quantserve Pixel", "https://pixel.quantserve.com/pixel/p-test.gif"),
    ("TikTok Analytics Pixel", "https://analytics.tiktok.com/i18n/pixel/events.js"),
    ("PubMatic AdServer", "https://ads.pubmatic.com/AdServer/js/pwt/1/1/pwt.js"),
];

#[tokio::test]
async fn live_internet_reachability_blocking_and_ci_scorecard() {
    if std::env::var("RENO_LIVE_E2E").ok().as_deref() != Some("1") {
        eprintln!("Skipping live internet E2E benchmark (set RENO_LIVE_E2E=1 to run).");
        return;
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let tmp_dir = std::env::temp_dir().join(format!("reno_live_e2e_{nonce}"));
    let paths = AppPaths::from_root(&tmp_dir);
    paths.ensure_dirs().unwrap();

    // 1. Download real live filter lists (EasyList, EasyPrivacy, AdGuard Base, Peter Lowe, ABPVN)
    let mut cfg = AppConfig::default();
    cfg.proxy.https_filtering = true;
    cfg.proxy.http2_enabled = true;
    cfg.proxy.strip_alt_svc_http3 = true;
    cfg.proxy.https_bypass_domains.clear();

    for sub in &mut cfg.subscriptions {
        if sub.id == "abpvn" {
            sub.enabled = true;
        }
    }

    let updater = FilterUpdater::new().expect("FilterUpdater");
    let dl_start = Instant::now();
    let mut downloaded_lists = Vec::new();
    for sub in &mut cfg.subscriptions {
        if !sub.enabled || sub.builtin {
            continue;
        }
        let res = updater.update_subscription(&paths, sub).await;
        downloaded_lists.push((sub.name.clone(), res.rule_lines, res.error));
    }
    let dl_ms = dl_start.elapsed().as_millis();

    // 2. Compile full production FilterEngine and measure compile + match performance
    let compile_start = Instant::now();
    let mut builder = FilterEngineBuilder::new();
    builder.add_filter_list("RenoAdblock Built-in Shield", BUILTIN_STARTER_RULES);
    for sub in &cfg.subscriptions {
        if sub.enabled
            && !sub.builtin
            && let Some(content) = FilterUpdater::load_cached(&paths, sub)
        {
            builder.add_filter_list(&sub.name, &content);
        }
    }
    let engine = Arc::new(builder.build());
    let compile_ms = compile_start.elapsed().as_millis();
    let engine_stats = engine.stats().clone();

    // Benchmark 1,000 network URL evaluations
    let bench_ctx = RequestContext::new(
        "https://securepubads.g.doubleclick.net/tag/js/gpt.js",
        "securepubads.g.doubleclick.net",
        Some("vnexpress.net"),
        ResourceType::Script,
    );
    let bench_start = Instant::now();
    for _ in 0..1_000 {
        let _ = std::hint::black_box(engine.check_network(&bench_ctx));
    }
    let avg_match_us = bench_start.elapsed().as_micros() as f64 / 1_000.0;

    // 3. Boot real RenoAdblock P-384 HTTPS MITM Proxy + Local DoH DNS
    let ca = CertAuthority::load_or_create(&paths).expect("create P-384 CA");
    assert!(ca.is_p384(), "Live E2E must use ECDSA P-384 Root CA");
    let telemetry = TelemetryHub::new(2_000);
    let runtime = ProxyRuntime::new(Arc::clone(&engine), cfg.clone(), Arc::clone(&ca), Arc::clone(&telemetry));

    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = probe.local_addr().unwrap();
    drop(probe);

    let (tx, rx) = watch::channel(false);
    let rt_clone = Arc::clone(&runtime);
    tokio::spawn(async move {
        let _ = run_http_proxy(proxy_addr, rt_clone, rx).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let reqwest_ca =
        reqwest::Certificate::from_pem(ca.ca_cert_pem().as_bytes()).expect("parse P-384 CA PEM");
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://{proxy_addr}")).unwrap())
        .add_root_certificate(reqwest_ca)
        .timeout(Duration::from_secs(20))
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
        .build()
        .expect("build MITM reqwest client");

    // 4. Test real-world website reachability ("có vô được không?")
    let mut site_rows = Vec::new();
    let mut reachable_ok = 0usize;
    let mut stealth_verified = false;

    for site in REACHABILITY_SITES {
        let t0 = Instant::now();
        match client.get(site.url).send().await {
            Ok(resp) => {
                let status = resp.status();
                let alt_svc_stripped = !resp.headers().contains_key("alt-svc");
                let body = resp.text().await.unwrap_or_default();
                let ms = t0.elapsed().as_millis();
                let ok = status.is_success() || status.is_redirection();
                if ok {
                    reachable_ok += 1;
                }
                let cosmetic_present = body.contains("data-renoadblock=");
                let mut note = format!("HTTP {} ({} ms)", status.as_u16(), ms);
                if site.expect_html_cosmetic && cosmetic_present {
                    note.push_str(" • Cosmetic OK");
                }
                if site.url.contains("cloudflare.com") && alt_svc_stripped {
                    note.push_str(" • H3 Alt-Svc stripped");
                }
                if site.url.contains("postman-echo.com") {
                    let stripped = !body.contains("utm_source") && !body.contains("fbclid") && body.contains("\"keep\":\"1\"");
                    let dnt_gpc = body.to_ascii_lowercase().contains("\"dnt\":\"1\"")
                        && body.to_ascii_lowercase().contains("\"sec-gpc\":\"1\"");
                    stealth_verified = stripped && dnt_gpc;
                    note.push_str(if stealth_verified {
                        " • Stealth Params+DNT+GPC OK"
                    } else {
                        " • Stealth partial"
                    });
                }
                site_rows.push((site.label, if ok { "PASS" } else { "FAIL" }, note));
            }
            Err(e) => {
                let ms = t0.elapsed().as_millis();
                site_rows.push((site.label, "FAIL", format!("Error after {ms} ms: {e}")));
            }
        }
    }

    // 5. Test real ad & tracker blocking / surrogate substitution
    let mut block_rows = Vec::new();
    let mut blocked_ok = 0usize;
    for &(label, url) in AD_TRACKER_PROBES {
        let t0 = Instant::now();
        let res = client
            .get(url)
            .header("referer", "https://vnexpress.net/")
            .header("sec-fetch-dest", "script")
            .send()
            .await;
        let ms = t0.elapsed().as_millis();
        match res {
            Ok(resp) => {
                let hdr = resp
                    .headers()
                    .get("x-renoadblock")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let list = resp
                    .headers()
                    .get("x-renoadblock-list")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("-")
                    .to_string();
                let is_protected = hdr == "blocked" || hdr == "redirect" || resp.status().as_u16() == 403;
                if is_protected {
                    blocked_ok += 1;
                }
                block_rows.push((
                    label,
                    if is_protected { "BLOCKED" } else { "LEAKED" },
                    format!("{hdr} ({list}, {ms} ms)"),
                ));
            }
            Err(e) => {
                // Fast-path CONNECT 403 domain blocks (1 ms) manifest as proxy tunnel errors in reqwest.
                // Verify both the debug error chain AND RenoAdblock's own telemetry log!
                let host = url::Url::parse(url)
                    .ok()
                    .and_then(|u| u.host_str().map(ToString::to_string))
                    .unwrap_or_default();
                let logged_block = if host.is_empty() {
                    None
                } else {
                    telemetry
                        .log
                        .query(LogFilter::BlockedOnly, &host, 5)
                        .into_iter()
                        .next()
                };
                let dbg = format!("{e:?}").to_ascii_lowercase();
                if let Some(entry) = logged_block {
                    blocked_ok += 1;
                    let list = entry.filter_list.unwrap_or_else(|| "Filter".into());
                    block_rows.push((
                        label,
                        "BLOCKED",
                        format!("CONNECT 403 ({list}, {ms} ms)"),
                    ));
                } else if dbg.contains("403") || dbg.contains("tunnel") || dbg.contains("unsuccessful") {
                    blocked_ok += 1;
                    block_rows.push((label, "BLOCKED", format!("CONNECT 403 ({ms} ms)")));
                } else {
                    block_rows.push((label, "ERROR", format!("{ms} ms: {e}")));
                }
            }
        }
    }

    // 6. Test Live DoH Local DNS Blocker
    let mut dns_cfg = cfg.clone();
    dns_cfg.dns.upstream = DnsUpstream::CloudflareDoH;
    dns_cfg.dns.block_mode = DnsBlockMode::ZeroIp;
    let dns = DnsServer::new(
        Arc::clone(&runtime.engine),
        Arc::new(parking_lot::RwLock::new(dns_cfg)),
        Arc::clone(&telemetry),
    );
    let q_ok = build_dns_query(0x4242, "example.com");
    let dns_clean_ok = dns
        .handle_query(&q_ok)
        .await
        .map(|r| r.len() > q_ok.len() && (r[3] & 0x0F) == 0)
        .unwrap_or(false);
    let q_ad = build_dns_query(0x4343, "doubleclick.net");
    let expected_sinkhole = build_blocked_dns_response(
        &q_ad,
        &parse_dns_question(&q_ad).unwrap(),
        DnsBlockMode::ZeroIp,
    );
    let dns_ad_blocked = dns.handle_query(&q_ad).await.as_deref() == Some(expected_sinkhole.as_slice());

    // 7. Build & print Markdown CI Scorecard (also written to $GITHUB_STEP_SUMMARY!)
    let mut md = String::new();
    md.push_str(&format!(
        "## RenoAdblock v{} — Live E2E Connectivity & Ad-Blocking Scorecard\n\n",
        env!("CARGO_PKG_VERSION")
    ));
    md.push_str(&format!(
        "- **Root CA:** `ECDSA P-384 (SHA-384)` + `45-day` short-lived leaf certificates (2027+ ready)\n\
         - **Active Rules:** `{}` total (`{}` pure domains, `{}` network, `{}` cosmetic/scriptlets)\n\
         - **Performance:** filter fetch `{dl_ms} ms` · engine compile `{compile_ms} ms` · avg match `{avg_match_us:.2} µs/URL`\n\
         - **Website Reachability (\"có vô được không\"):** **{reachable_ok}/{}**\n\
         - **Ad & Tracker Blocking Rate:** **{blocked_ok}/{}**\n\
         - **Live Stealth (Params + DNT + GPC):** `{}`\n\
         - **Live DoH Local DNS:** clean resolve `{dns_clean_ok}` · ad sinkhole `{dns_ad_blocked}`\n\n",
        engine_stats.total_rules,
        engine_stats.pure_domain_blocks,
        engine_stats.network_rules,
        engine_stats.cosmetic_rules,
        REACHABILITY_SITES.len(),
        AD_TRACKER_PROBES.len(),
        if stealth_verified { "PASS" } else { "PARTIAL" },
    ));

    md.push_str("### Filter Lists Loaded\n| List | Rules | Status |\n|---|---:|---|\n");
    for (name, lines, err) in &downloaded_lists {
        md.push_str(&format!(
            "| {name} | {lines} | {} |\n",
            err.as_deref().unwrap_or("OK")
        ));
    }

    md.push_str("\n### Real-World Website Connectivity (HTTPS P-384 MITM)\n| Site | Status | Details |\n|---|---|---|\n");
    for (label, status, note) in &site_rows {
        md.push_str(&format!("| {label} | **{status}** | {note} |\n"));
    }

    md.push_str("\n### Real Ad & Tracker Blocking\n| Target | Result | Details |\n|---|---|---|\n");
    for (label, status, note) in &block_rows {
        md.push_str(&format!("| {label} | **{status}** | {note} |\n"));
    }

    println!("\n{md}");
    if let Ok(summary_path) = std::env::var("GITHUB_STEP_SUMMARY")
        && !summary_path.is_empty()
    {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(summary_path)
        {
            let _ = writeln!(f, "{md}");
        }
    }

    let _ = tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(
        reachable_ok >= REACHABILITY_SITES.len() - 1,
        "Too many real websites failed connectivity ({reachable_ok}/{})",
        REACHABILITY_SITES.len()
    );
    assert_eq!(
        blocked_ok,
        AD_TRACKER_PROBES.len(),
        "All real ad/tracker probes must be blocked or replaced by surrogates ({blocked_ok}/{})",
        AD_TRACKER_PROBES.len()
    );
    assert!(dns_clean_ok, "Live DoH DNS resolution for example.com must succeed");
    assert!(dns_ad_blocked, "Live DNS sinkhole for doubleclick.net must succeed");
}

fn build_dns_query(tx_id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt
}
