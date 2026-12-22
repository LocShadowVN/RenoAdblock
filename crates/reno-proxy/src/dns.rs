use chrono::Utc;
use lru::LruCache;
use parking_lot::{Mutex, RwLock};
use reno_core::{
    AppConfig, DnsBlockMode, DnsUpstream, FilterAction, Protocol, RequestLogEntry, TelemetryHub,
};
use reno_engine::{normalize_host, FilterEngine};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{debug, info, warn};

const TYPE_A: u16 = 1;
const TYPE_CNAME: u16 = 5;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;

#[derive(Debug, Clone)]
pub struct DnsQuestion {
    pub tx_id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
}

struct CachedDns {
    packet: Vec<u8>,
    expires_at: Instant,
}

pub struct DnsServer {
    engine: Arc<RwLock<Arc<FilterEngine>>>,
    config: Arc<RwLock<AppConfig>>,
    telemetry: Arc<TelemetryHub>,
    cache: Mutex<LruCache<(String, u16), CachedDns>>,
    http_client: reqwest::Client,
}

impl DnsServer {
    pub fn new(
        engine: Arc<RwLock<Arc<FilterEngine>>>,
        config: Arc<RwLock<AppConfig>>,
        telemetry: Arc<TelemetryHub>,
    ) -> Arc<Self> {
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("reqwest DoH client");
        Arc::new(Self {
            engine,
            config,
            telemetry,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(2048).unwrap())),
            http_client,
        })
    }

    pub fn flush_cache(&self) {
        self.cache.lock().clear();
    }

    pub fn cache_len(&self) -> usize {
        self.cache.lock().len()
    }

    pub async fn run(
        self: Arc<Self>,
        bind_addr: SocketAddr,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), std::io::Error> {
        let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
        info!("RenoAdblock DNS blocker listening on udp://{bind_addr}");

        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        info!("DNS blocker shutting down");
                        break;
                    }
                }
                res = socket.recv_from(&mut buf) => {
                    match res {
                        Ok((len, peer)) => {
                            let packet = buf[..len].to_vec();
                            let srv = Arc::clone(&self);
                            let sock = Arc::clone(&socket);
                            tokio::spawn(async move {
                                if let Some(reply) = srv.handle_query(&packet).await {
                                    let _ = sock.send_to(&reply, peer).await;
                                }
                            });
                        }
                        Err(e) => warn!("DNS recv error: {e}"),
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn handle_query(&self, query: &[u8]) -> Option<Vec<u8>> {
        let q = parse_dns_question(query)?;
        let domain = normalize_host(&q.qname);
        let cfg = self.config.read().clone();
        let engine = Arc::clone(&self.engine.read());

        // 1. Direct domain block check
        if cfg.protection_enabled && !domain.is_empty()
            && let Some(matched) = engine.check_domain(&domain) {
                self.telemetry.record_event(
                    RequestLogEntry {
                        id: 0,
                        timestamp: Utc::now(),
                        action: FilterAction::DnsBlocked,
                        protocol: Protocol::Dns,
                        method: qtype_label(q.qtype).to_string(),
                        host: domain,
                        url: format!("dns://{}", q.qname),
                        resource_type: "dns".to_string(),
                        matched_rule: Some(matched.raw),
                        filter_list: Some(matched.filter_list),
                        stealth_actions: Vec::new(),
                        saved_bytes: 4_096,
                        app_name: None,
                        app_pid: None,
                    },
                    false,
                );
                return Some(build_blocked_dns_response(query, &q, cfg.dns.block_mode));
            }

        // 2. Local TTL cache check
        let cache_key = (domain.clone(), q.qtype);
        {
            let mut cache = self.cache.lock();
            if let Some(entry) = cache.get(&cache_key)
                && entry.expires_at > Instant::now() {
                    let mut reply = entry.packet.clone();
                    if reply.len() >= 2 {
                        reply[0] = (q.tx_id >> 8) as u8;
                        reply[1] = (q.tx_id & 0xFF) as u8;
                    }
                    return Some(reply);
                }
        }

        // 3. Forward to DoH or UDP upstream
        let upstream_reply = match self.forward_upstream(query, &cfg.dns.upstream).await {
            Ok(pkt) => pkt,
            Err(err) => {
                debug!("DNS upstream failed for {}: {err}", q.qname);
                return Some(build_servfail(query, &q));
            }
        };

        // 4. CNAME Cloaking Defense: inspect answer RRs for CNAME pointing to a blocked tracker!
        if cfg.protection_enabled && cfg.dns.block_cname_cloaking {
            let cnames = extract_cname_targets(&upstream_reply);
            for target in cnames {
                let norm_target = normalize_host(&target);
                if let Some(matched) = engine.check_domain(&norm_target) {
                    self.telemetry.record_event(
                        RequestLogEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            action: FilterAction::DnsBlocked,
                            protocol: Protocol::Dns,
                            method: qtype_label(q.qtype).to_string(),
                            host: domain,
                            url: format!("dns://{} -> CNAME {}", q.qname, norm_target),
                            resource_type: "dns-cname".to_string(),
                            matched_rule: Some(format!("CNAME -> {} ({})", norm_target, matched.raw)),
                            filter_list: Some(matched.filter_list),
                            stealth_actions: vec!["CNAME-Uncloak".to_string()],
                            saved_bytes: 8_192,
                            app_name: None,
                            app_pid: None,
                        },
                        true,
                    );
                    return Some(build_blocked_dns_response(query, &q, cfg.dns.block_mode));
                }
            }
        }

        // 5. Cache allowed response and record telemetry
        {
            let mut cache = self.cache.lock();
            cache.put(
                cache_key,
                CachedDns {
                    packet: upstream_reply.clone(),
                    expires_at: Instant::now() + Duration::from_secs(120),
                },
            );
        }

        self.telemetry.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::DnsAllowed,
                protocol: Protocol::Dns,
                method: qtype_label(q.qtype).to_string(),
                host: domain,
                url: format!("dns://{}", q.qname),
                resource_type: "dns".to_string(),
                matched_rule: None,
                filter_list: None,
                stealth_actions: Vec::new(),
                saved_bytes: 0,
                app_name: None,
                app_pid: None,
            },
            false,
        );

        Some(upstream_reply)
    }

    async fn forward_upstream(&self, query: &[u8], upstream: &DnsUpstream) -> Result<Vec<u8>, String> {
        if let Some(doh_url) = upstream.doh_url() {
            let resp = self
                .http_client
                .post(doh_url)
                .header("content-type", "application/dns-message")
                .header("accept", "application/dns-message")
                .body(query.to_vec())
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if resp.status().is_success() {
                let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
                if bytes.len() >= 12 {
                    return Ok(bytes.to_vec());
                }
            }
        }

        // UDP upstream forwarding
        let target = upstream.udp_fallback();
        let sock = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
        sock.send_to(query, target).await.map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf))
            .await
            .map_err(|_| "UDP upstream timeout".to_string())?
            .map_err(|e| e.to_string())?;
        buf.truncate(n);
        Ok(buf)
    }
}

pub fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let (qname, next_pos) = read_dns_name(packet, 12)?;
    if next_pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[next_pos], packet[next_pos + 1]]);
    let qclass = u16::from_be_bytes([packet[next_pos + 2], packet[next_pos + 3]]);

    Some(DnsQuestion {
        tx_id,
        flags,
        qname,
        qtype,
        qclass,
        question_end: next_pos + 4,
    })
}

/// Reads an RFC 1035 domain name supporting pointer compression (`0xC0`).
pub fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end_pos = None;
    let mut jumps = 0;

    loop {
        if pos >= packet.len() || jumps > 16 {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            let final_pos = end_pos.unwrap_or(pos + 1);
            return Some((labels.join("."), final_pos));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let offset = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            pos = offset;
            jumps += 1;
        } else {
            let label_len = len as usize;
            if pos + 1 + label_len > packet.len() {
                return None;
            }
            let label = std::str::from_utf8(&packet[pos + 1..pos + 1 + label_len]).ok()?;
            labels.push(label.to_string());
            pos += 1 + label_len;
        }
    }
}

/// Extracts all CNAME targets from a DNS response's Answer section (for CNAME cloaking detection).
pub fn extract_cname_targets(packet: &[u8]) -> Vec<String> {
    let mut targets = Vec::new();
    if packet.len() < 12 {
        return targets;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12;

    for _ in 0..qdcount {
        let Some((_, next)) = read_dns_name(packet, pos) else {
            return targets;
        };
        if next + 4 > packet.len() {
            return targets;
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let Some((_, next)) = read_dns_name(packet, pos) else {
            break;
        };
        if next + 10 > packet.len() {
            break;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        if rdata_start + rdlen > packet.len() {
            break;
        }
        if rtype == TYPE_CNAME
            && let Some((cname, _)) = read_dns_name(packet, rdata_start) {
                targets.push(cname);
            }
        pos = rdata_start + rdlen;
    }

    targets
}

/// Builds a sinkhole DNS response (`0.0.0.0` / `::` or `NXDOMAIN`).
pub fn build_blocked_dns_response(
    query: &[u8],
    q: &DnsQuestion,
    mode: DnsBlockMode,
) -> Vec<u8> {
    let rd = q.flags & 0x0100;
    let question_bytes = &query[12..q.question_end];

    if mode == DnsBlockMode::NxDomain || (q.qtype != TYPE_A && q.qtype != TYPE_AAAA) {
        let mut resp = Vec::with_capacity(12 + question_bytes.len());
        let rcode = if mode == DnsBlockMode::NxDomain { 3u16 } else { 0u16 };
        let flags = 0x8080 | rd | rcode; // QR=1, RA=1
        resp.extend_from_slice(&q.tx_id.to_be_bytes());
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(question_bytes);
        return resp;
    }

    let rdata: &[u8] = if q.qtype == TYPE_A {
        &[0, 0, 0, 0]
    } else {
        &[0u8; 16]
    };

    let mut resp = Vec::with_capacity(12 + question_bytes.len() + 12 + rdata.len());
    let flags = 0x8080 | rd; // QR=1, RA=1, NOERROR
    resp.extend_from_slice(&q.tx_id.to_be_bytes());
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(question_bytes);
    // Answer RR: pointer to QNAME at offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&q.qtype.to_be_bytes());
    resp.extend_from_slice(&CLASS_IN.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL=60s
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(rdata);
    resp
}

fn build_servfail(query: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let rd = q.flags & 0x0100;
    let flags = 0x8082 | rd; // QR=1, RA=1, SERVFAIL=2
    let mut resp = Vec::with_capacity(q.question_end);
    resp.extend_from_slice(&q.tx_id.to_be_bytes());
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&query[12..q.question_end]);
    resp
}

fn qtype_label(qtype: u16) -> &'static str {
    match qtype {
        TYPE_A => "A",
        TYPE_AAAA => "AAAA",
        TYPE_CNAME => "CNAME",
        16 => "TXT",
        65 => "HTTPS",
        _ => "DNS",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use reno_engine::FilterEngineBuilder;

    fn build_query_packet(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&tx_id.to_be_bytes());
        pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0; 6]);
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt
    }

    #[test]
    fn parses_dns_question_and_builds_zero_ip_sinkhole() {
        let pkt = build_query_packet(0xABCD, "ads.doubleclick.net", TYPE_A);
        let q = parse_dns_question(&pkt).expect("parse question");
        assert_eq!(q.tx_id, 0xABCD);
        assert_eq!(q.qname, "ads.doubleclick.net");
        assert_eq!(q.qtype, TYPE_A);

        let reply = build_blocked_dns_response(&pkt, &q, DnsBlockMode::ZeroIp);
        assert_eq!(u16::from_be_bytes([reply[0], reply[1]]), 0xABCD);
        assert_eq!(u16::from_be_bytes([reply[6], reply[7]]), 1); // ANCOUNT=1
        assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);
    }

    #[test]
    fn extracts_cname_cloaking_target_from_answer() {
        let mut pkt = build_query_packet(0x1234, "metrics.shop.com", TYPE_A);
        pkt[2] = 0x81; // QR=1
        pkt[3] = 0x80;
        pkt[7] = 1; // ANCOUNT=1
        // Answer: pointer to metrics.shop.com -> CNAME tracker.omtrdc.net
        pkt.extend_from_slice(&[0xC0, 0x0C]);
        pkt.extend_from_slice(&TYPE_CNAME.to_be_bytes());
        pkt.extend_from_slice(&CLASS_IN.to_be_bytes());
        pkt.extend_from_slice(&300u32.to_be_bytes());
        let mut rdata = Vec::new();
        for label in ["tracker", "omtrdc", "net"] {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);
        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&rdata);

        let cnames = extract_cname_targets(&pkt);
        assert_eq!(cnames, vec!["tracker.omtrdc.net".to_string()]);
    }

    #[tokio::test]
    async fn dns_server_sinkholes_blocked_domain_directly() {
        let mut b = FilterEngineBuilder::new();
        b.add_filter_list("EasyPrivacy", "||tracker.example.test^");
        let engine = Arc::new(RwLock::new(Arc::new(b.build())));
        let config = Arc::new(RwLock::new(AppConfig::default()));
        let telemetry = TelemetryHub::new(64);
        let srv = DnsServer::new(engine, config, Arc::clone(&telemetry));

        let query = build_query_packet(0x4242, "sub.tracker.example.test", TYPE_A);
        let reply = srv.handle_query(&query).await.expect("reply");
        assert_eq!(&reply[reply.len() - 4..], &[0, 0, 0, 0]);
        assert_eq!(telemetry.snapshot().dns_blocked, 1);
    }
}
