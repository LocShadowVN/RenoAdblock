use crate::starter::BUILTIN_STARTER_RULES;
use chrono::Utc;
use reno_core::{AppPaths, FilterSubscription};
use std::fs;
use std::path::Path;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("HTTP status {0} downloading {1}")]
    Status(u16, String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid filter payload: empty or HTML error page")]
    InvalidPayload,
}

#[derive(Debug, Clone)]
pub struct FilterUpdateResult {
    pub subscription_id: String,
    pub rule_lines: usize,
    pub bytes: usize,
    pub error: Option<String>,
}

pub struct FilterUpdater {
    client: reqwest::Client,
}

impl FilterUpdater {
    pub fn new() -> Result<Self, UpdateError> {
        let client = reqwest::Client::builder()
            .user_agent("RenoAdblock/0.1 (Cross-Platform Rust Privacy Shield)")
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self { client })
    }

    /// Reads a cached filter list from disk (or built-in starter content).
    pub fn load_cached(paths: &AppPaths, sub: &FilterSubscription) -> Option<String> {
        if sub.builtin || sub.url == "builtin://starter" {
            return Some(BUILTIN_STARTER_RULES.to_string());
        }
        let cache = paths.filter_cache_file(&sub.id);
        fs::read_to_string(cache).ok()
    }

    /// Downloads (or loads from local path) and atomically caches a subscription filter list.
    pub async fn update_subscription(
        &self,
        paths: &AppPaths,
        sub: &mut FilterSubscription,
    ) -> FilterUpdateResult {
        if sub.builtin || sub.url == "builtin://starter" {
            let count = count_valid_lines(BUILTIN_STARTER_RULES);
            sub.rule_count = count;
            sub.last_updated = Some(Utc::now());
            sub.last_error = None;
            return FilterUpdateResult {
                subscription_id: sub.id.clone(),
                rule_lines: count,
                bytes: BUILTIN_STARTER_RULES.len(),
                error: None,
            };
        }

        match self.fetch_content(&sub.url).await {
            Ok(content) => {
                if let Err(e) = paths.ensure_dirs() {
                    let msg = e.to_string();
                    sub.last_error = Some(msg.clone());
                    return FilterUpdateResult {
                        subscription_id: sub.id.clone(),
                        rule_lines: 0,
                        bytes: 0,
                        error: Some(msg),
                    };
                }
                let target = paths.filter_cache_file(&sub.id);
                let tmp = target.with_extension("txt.tmp");
                if let Err(e) = fs::write(&tmp, &content).and_then(|_| fs::rename(&tmp, &target)) {
                    let msg = e.to_string();
                    sub.last_error = Some(msg.clone());
                    return FilterUpdateResult {
                        subscription_id: sub.id.clone(),
                        rule_lines: 0,
                        bytes: 0,
                        error: Some(msg),
                    };
                }
                let count = count_valid_lines(&content);
                sub.rule_count = count;
                sub.last_updated = Some(Utc::now());
                sub.last_error = None;
                FilterUpdateResult {
                    subscription_id: sub.id.clone(),
                    rule_lines: count,
                    bytes: content.len(),
                    error: None,
                }
            }
            Err(e) => {
                let msg = e.to_string();
                sub.last_error = Some(msg.clone());
                FilterUpdateResult {
                    subscription_id: sub.id.clone(),
                    rule_lines: sub.rule_count,
                    bytes: 0,
                    error: Some(msg),
                }
            }
        }
    }

    async fn fetch_content(&self, url: &str) -> Result<String, UpdateError> {
        let trimmed = url.trim();
        if let Some(local) = trimmed.strip_prefix("file://") {
            return read_local_filter(Path::new(local));
        }
        if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
            let path = Path::new(trimmed);
            if path.exists() {
                return read_local_filter(path);
            }
        }

        let resp = self.client.get(trimmed).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(UpdateError::Status(status.as_u16(), trimmed.to_string()));
        }
        let body = resp.text().await?;
        validate_filter_payload(&body)?;
        Ok(body)
    }
}

fn read_local_filter(path: &Path) -> Result<String, UpdateError> {
    let content = fs::read_to_string(path)?;
    validate_filter_payload(&content)?;
    Ok(content)
}

fn validate_filter_payload(body: &str) -> Result<(), UpdateError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err(UpdateError::InvalidPayload);
    }
    let head = trimmed.chars().take(128).collect::<String>().to_ascii_lowercase();
    if head.starts_with("<!doctype html") || head.starts_with("<html") {
        return Err(UpdateError::InvalidPayload);
    }
    Ok(())
}

fn count_valid_lines(text: &str) -> usize {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('!') && !l.starts_with('['))
        .count()
}
