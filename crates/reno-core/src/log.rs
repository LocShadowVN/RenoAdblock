use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilterAction {
    Allowed,
    Blocked,
    Redirected,
    Modified,
    CosmeticInjected,
    CspInjected,
    BodyReplaced,
    HtmlFiltered,
    DnsBlocked,
    DnsAllowed,
    Bypassed,
    PinningBypassed,
    AppBypassed,
}

impl FilterAction {
    pub fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked | Self::DnsBlocked | Self::Redirected)
    }

    pub fn is_modified(self) -> bool {
        matches!(
            self,
            Self::Modified
                | Self::CosmeticInjected
                | Self::CspInjected
                | Self::BodyReplaced
                | Self::HtmlFiltered
        )
    }

    pub fn badge(self) -> &'static str {
        match self {
            Self::Allowed => "ALLOWED",
            Self::Blocked => "BLOCKED",
            Self::Redirected => "REDIRECT",
            Self::Modified => "PRIVACY",
            Self::CosmeticInjected => "COSMETIC",
            Self::CspInjected => "CSP",
            Self::BodyReplaced => "REPLACE",
            Self::HtmlFiltered => "HTML-FLT",
            Self::DnsBlocked => "DNS BLOCK",
            Self::DnsAllowed => "DNS OK",
            Self::Bypassed => "BYPASS",
            Self::PinningBypassed => "PIN-BYPASS",
            Self::AppBypassed => "APP-BYPASS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Protocol {
    Http,
    Https,
    Dns,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Https => "HTTPS",
            Self::Dns => "DNS",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestLogEntry {
    pub id: u64,
    pub timestamp: DateTime<Utc>,
    pub action: FilterAction,
    pub protocol: Protocol,
    pub method: String,
    pub host: String,
    pub url: String,
    pub resource_type: String,
    pub matched_rule: Option<String>,
    pub filter_list: Option<String>,
    pub stealth_actions: Vec<String>,
    pub saved_bytes: u64,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub app_pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFilter {
    #[default]
    All,
    BlockedOnly,
    PrivacyModified,
    AllowedOnly,
}

pub struct FilteringLog {
    capacity: usize,
    next_id: AtomicU64,
    entries: RwLock<VecDeque<RequestLogEntry>>,
}

impl FilteringLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(64),
            next_id: AtomicU64::new(1),
            entries: RwLock::new(VecDeque::with_capacity(capacity.min(1024))),
        }
    }

    pub fn push(&self, mut entry: RequestLogEntry) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        entry.id = id;
        let mut guard = self.entries.write();
        if guard.len() >= self.capacity {
            guard.pop_front();
        }
        guard.push_back(entry);
        id
    }

    pub fn clear(&self) {
        self.entries.write().clear();
    }

    pub fn len(&self) -> usize {
        self.entries.read().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.read().is_empty()
    }

    pub fn query(&self, filter: LogFilter, search: &str, limit: usize) -> Vec<RequestLogEntry> {
        let needle = search.trim().to_ascii_lowercase();
        let guard = self.entries.read();
        guard
            .iter()
            .rev()
            .filter(|e| match filter {
                LogFilter::All => true,
                LogFilter::BlockedOnly => e.action.is_blocked(),
                LogFilter::PrivacyModified => e.action.is_modified(),
                LogFilter::AllowedOnly => {
                    matches!(
                        e.action,
                        FilterAction::Allowed
                            | FilterAction::DnsAllowed
                            | FilterAction::Bypassed
                            | FilterAction::PinningBypassed
                            | FilterAction::AppBypassed
                    )
                }
            })
            .filter(|e| {
                if needle.is_empty() {
                    return true;
                }
                e.host.to_ascii_lowercase().contains(&needle)
                    || e.url.to_ascii_lowercase().contains(&needle)
                    || e.app_name
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.matched_rule
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || e.filter_list
                        .as_deref()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .contains(&needle)
            })
            .take(limit)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(host: &str, action: FilterAction) -> RequestLogEntry {
        RequestLogEntry {
            id: 0,
            timestamp: Utc::now(),
            action,
            protocol: Protocol::Https,
            method: "GET".into(),
            host: host.into(),
            url: format!("https://{host}/track.js"),
            resource_type: "script".into(),
            matched_rule: Some(format!("||{host}^")),
            filter_list: Some("EasyPrivacy".into()),
            stealth_actions: Vec::new(),
            saved_bytes: 12_400,
            app_name: Some("firefox".into()),
            app_pid: Some(4242),
        }
    }

    #[test]
    fn ring_buffer_caps_and_filters() {
        let log = FilteringLog::new(64);
        for i in 0..80 {
            let action = if i % 2 == 0 {
                FilterAction::Blocked
            } else {
                FilterAction::Allowed
            };
            log.push(sample_entry(&format!("host{i}.example.com"), action));
        }
        assert_eq!(log.len(), 64);

        let blocked = log.query(LogFilter::BlockedOnly, "", 100);
        assert_eq!(blocked.len(), 32);
        assert_eq!(blocked[0].host, "host78.example.com");

        let searched = log.query(LogFilter::All, "host79", 10);
        assert_eq!(searched.len(), 1);
        assert_eq!(searched[0].host, "host79.example.com");
    }
}
