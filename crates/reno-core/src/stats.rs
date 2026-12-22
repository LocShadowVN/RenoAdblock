use crate::log::{FilterAction, FilteringLog, RequestLogEntry};
use chrono::Utc;
use parking_lot::RwLock;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

const BUCKET_WINDOW_SECS: usize = 60;

#[derive(Debug, Clone, Copy, Default)]
pub struct TrafficBucket {
    pub timestamp_sec: i64,
    pub blocked: u32,
    pub allowed: u32,
    pub modified: u32,
}

#[derive(Debug, Clone, Default)]
pub struct StatsSnapshot {
    pub total_requests: u64,
    pub blocked_requests: u64,
    pub redirected_requests: u64,
    pub privacy_stripped: u64,
    pub cosmetic_injected: u64,
    pub csp_injected: u64,
    pub body_replaced: u64,
    pub dns_blocked: u64,
    pub dns_cname_blocked: u64,
    pub pinning_bypassed: u64,
    pub estimated_bytes_saved: u64,
    pub active_rules: usize,
    pub active_cosmetic_rules: usize,
    pub top_blocked_domains: Vec<(String, u64)>,
    pub timeline: Vec<TrafficBucket>,
}

struct InnerStats {
    total_requests: u64,
    blocked_requests: u64,
    redirected_requests: u64,
    privacy_stripped: u64,
    cosmetic_injected: u64,
    csp_injected: u64,
    body_replaced: u64,
    dns_blocked: u64,
    dns_cname_blocked: u64,
    pinning_bypassed: u64,
    estimated_bytes_saved: u64,
    active_rules: usize,
    active_cosmetic_rules: usize,
    top_blocked: HashMap<String, u64>,
    buckets: VecDeque<TrafficBucket>,
}

impl Default for InnerStats {
    fn default() -> Self {
        Self {
            total_requests: 0,
            blocked_requests: 0,
            redirected_requests: 0,
            privacy_stripped: 0,
            cosmetic_injected: 0,
            csp_injected: 0,
            body_replaced: 0,
            dns_blocked: 0,
            dns_cname_blocked: 0,
            pinning_bypassed: 0,
            estimated_bytes_saved: 0,
            active_rules: 0,
            active_cosmetic_rules: 0,
            top_blocked: HashMap::new(),
            buckets: VecDeque::with_capacity(BUCKET_WINDOW_SECS),
        }
    }
}

pub struct TelemetryHub {
    stats: RwLock<InnerStats>,
    pub log: FilteringLog,
}

impl TelemetryHub {
    pub fn new(log_capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            stats: RwLock::new(InnerStats::default()),
            log: FilteringLog::new(log_capacity),
        })
    }

    pub fn set_rule_counts(&self, network_rules: usize, cosmetic_rules: usize) {
        let mut s = self.stats.write();
        s.active_rules = network_rules;
        s.active_cosmetic_rules = cosmetic_rules;
    }

    pub fn record_event(&self, entry: RequestLogEntry, is_cname_block: bool) {
        let now_sec = entry.timestamp.timestamp();
        {
            let mut s = self.stats.write();
            s.total_requests += 1;
            match entry.action {
                FilterAction::Blocked => {
                    s.blocked_requests += 1;
                    s.estimated_bytes_saved += entry.saved_bytes;
                    *s.top_blocked.entry(entry.host.clone()).or_insert(0) += 1;
                }
                FilterAction::Redirected => {
                    s.blocked_requests += 1;
                    s.redirected_requests += 1;
                    s.estimated_bytes_saved += entry.saved_bytes;
                    *s.top_blocked.entry(entry.host.clone()).or_insert(0) += 1;
                }
                FilterAction::DnsBlocked => {
                    s.blocked_requests += 1;
                    s.dns_blocked += 1;
                    if is_cname_block {
                        s.dns_cname_blocked += 1;
                    }
                    s.estimated_bytes_saved += entry.saved_bytes.max(4_096);
                    *s.top_blocked.entry(entry.host.clone()).or_insert(0) += 1;
                }
                FilterAction::Modified => {
                    s.privacy_stripped += 1;
                }
                FilterAction::CosmeticInjected => {
                    s.cosmetic_injected += 1;
                }
                FilterAction::CspInjected => {
                    s.csp_injected += 1;
                    s.privacy_stripped += 1;
                }
                FilterAction::BodyReplaced | FilterAction::HtmlFiltered => {
                    s.body_replaced += 1;
                    s.cosmetic_injected += 1;
                }
                FilterAction::PinningBypassed => {
                    s.pinning_bypassed += 1;
                }
                FilterAction::Allowed
                | FilterAction::DnsAllowed
                | FilterAction::Bypassed
                | FilterAction::AppBypassed => {}
            }

            if !entry.stealth_actions.is_empty() && entry.action != FilterAction::Modified {
                s.privacy_stripped += 1;
            }

            Self::record_bucket(&mut s.buckets, now_sec, entry.action);
        }
        self.log.push(entry);
    }

    fn record_bucket(buckets: &mut VecDeque<TrafficBucket>, sec: i64, action: FilterAction) {
        if let Some(last) = buckets.back_mut()
            && last.timestamp_sec == sec {
                Self::bump_bucket(last, action);
                return;
            }
        let mut bucket = TrafficBucket {
            timestamp_sec: sec,
            ..Default::default()
        };
        Self::bump_bucket(&mut bucket, action);
        buckets.push_back(bucket);
        while buckets.len() > BUCKET_WINDOW_SECS {
            buckets.pop_front();
        }
    }

    fn bump_bucket(bucket: &mut TrafficBucket, action: FilterAction) {
        match action {
            FilterAction::Blocked | FilterAction::DnsBlocked | FilterAction::Redirected => {
                bucket.blocked += 1
            }
            FilterAction::Modified
            | FilterAction::CosmeticInjected
            | FilterAction::CspInjected
            | FilterAction::BodyReplaced
            | FilterAction::HtmlFiltered => bucket.modified += 1,
            FilterAction::Allowed
            | FilterAction::DnsAllowed
            | FilterAction::Bypassed
            | FilterAction::PinningBypassed
            | FilterAction::AppBypassed => bucket.allowed += 1,
        }
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let now_sec = Utc::now().timestamp();
        let s = self.stats.read();

        let mut top: Vec<(String, u64)> = s
            .top_blocked
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top.truncate(8);

        // Normalize a continuous 60-second window ending at `now_sec`
        let start_sec = now_sec - (BUCKET_WINDOW_SECS as i64 - 1);
        let mut by_sec = HashMap::with_capacity(s.buckets.len());
        for b in &s.buckets {
            if b.timestamp_sec >= start_sec {
                by_sec.insert(b.timestamp_sec, *b);
            }
        }
        let mut timeline = Vec::with_capacity(BUCKET_WINDOW_SECS);
        for offset in 0..BUCKET_WINDOW_SECS as i64 {
            let sec = start_sec + offset;
            timeline.push(by_sec.get(&sec).copied().unwrap_or(TrafficBucket {
                timestamp_sec: sec,
                ..Default::default()
            }));
        }

        StatsSnapshot {
            total_requests: s.total_requests,
            blocked_requests: s.blocked_requests,
            redirected_requests: s.redirected_requests,
            privacy_stripped: s.privacy_stripped,
            cosmetic_injected: s.cosmetic_injected,
            csp_injected: s.csp_injected,
            body_replaced: s.body_replaced,
            dns_blocked: s.dns_blocked,
            dns_cname_blocked: s.dns_cname_blocked,
            pinning_bypassed: s.pinning_bypassed,
            estimated_bytes_saved: s.estimated_bytes_saved,
            active_rules: s.active_rules,
            active_cosmetic_rules: s.active_cosmetic_rules,
            top_blocked_domains: top,
            timeline,
        }
    }

    pub fn reset_stats(&self) {
        let mut s = self.stats.write();
        s.total_requests = 0;
        s.blocked_requests = 0;
        s.redirected_requests = 0;
        s.privacy_stripped = 0;
        s.cosmetic_injected = 0;
        s.csp_injected = 0;
        s.body_replaced = 0;
        s.dns_blocked = 0;
        s.dns_cname_blocked = 0;
        s.pinning_bypassed = 0;
        s.estimated_bytes_saved = 0;
        s.top_blocked.clear();
        s.buckets.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::Protocol;

    #[test]
    fn telemetry_tracks_counts_top_domains_and_timeline() {
        let hub = TelemetryHub::new(200);
        hub.set_rule_counts(120_000, 14_000);

        for _ in 0..3 {
            hub.record_event(
                RequestLogEntry {
                    id: 0,
                    timestamp: Utc::now(),
                    action: FilterAction::Blocked,
                    protocol: Protocol::Https,
                    method: "GET".into(),
                    host: "doubleclick.net".into(),
                    url: "https://doubleclick.net/ad.js".into(),
                    resource_type: "script".into(),
                    matched_rule: Some("||doubleclick.net^".into()),
                    filter_list: Some("EasyList".into()),
                    stealth_actions: vec![],
                    saved_bytes: 25_000,
                    app_name: None,
                    app_pid: None,
                },
                false,
            );
        }

        hub.record_event(
            RequestLogEntry {
                id: 0,
                timestamp: Utc::now(),
                action: FilterAction::DnsBlocked,
                protocol: Protocol::Dns,
                method: "A".into(),
                host: "metrics.shop.com".into(),
                url: "dns://metrics.shop.com".into(),
                resource_type: "dns".into(),
                matched_rule: Some("CNAME -> omtrdc.net".into()),
                filter_list: Some("EasyPrivacy".into()),
                stealth_actions: vec![],
                saved_bytes: 4_096,
                app_name: None,
                app_pid: None,
            },
            true,
        );

        let snap = hub.snapshot();
        assert_eq!(snap.total_requests, 4);
        assert_eq!(snap.blocked_requests, 4);
        assert_eq!(snap.dns_blocked, 1);
        assert_eq!(snap.dns_cname_blocked, 1);
        assert_eq!(snap.active_rules, 120_000);
        assert_eq!(snap.top_blocked_domains[0], ("doubleclick.net".into(), 3));
        assert_eq!(snap.timeline.len(), 60);
    }
}
