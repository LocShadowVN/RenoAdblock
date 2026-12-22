use http::header::{HeaderName, HeaderValue, COOKIE, REFERER, SET_COOKIE, USER_AGENT};
use http::HeaderMap;
use reno_core::StealthConfig;

const TRACKING_HEADERS: &[&str] = &[
    "x-client-data",
    "x-forwarded-for",
    "via",
    "forwarded",
    "x-real-ip",
    "x-wap-profile",
];

const CLIENT_HINT_HEADERS: &[&str] = &[
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-ch-ua-platform-version",
    "sec-ch-ua-full-version",
    "sec-ch-ua-full-version-list",
    "sec-ch-ua-arch",
    "sec-ch-ua-bitness",
    "sec-ch-ua-model",
    "sec-ch-ua-wow64",
    "device-memory",
    "dpr",
    "viewport-width",
    "width",
];

/// Applies AdGuard-equivalent Stealth Mode request protections and returns a list of applied tags.
pub fn apply_request_stealth(
    headers: &mut HeaderMap,
    stealth: &StealthConfig,
    is_third_party: bool,
) -> Vec<String> {
    if !stealth.enabled {
        return Vec::new();
    }

    let mut actions = Vec::new();

    if stealth.send_dnt {
        headers.insert(HeaderName::from_static("dnt"), HeaderValue::from_static("1"));
        actions.push("DNT".to_string());
    }

    if stealth.send_gpc {
        headers.insert(
            HeaderName::from_static("sec-gpc"),
            HeaderValue::from_static("1"),
        );
        actions.push("GPC".to_string());
    }

    if stealth.hide_referrer_third_party && is_third_party && headers.remove(REFERER).is_some() {
        actions.push("Hide-Referer".to_string());
    }

    if stealth.block_third_party_cookies && is_third_party && headers.remove(COOKIE).is_some() {
        actions.push("Block-3P-Cookie".to_string());
    }

    if stealth.strip_tracking_headers {
        let mut stripped_any = false;
        for name in TRACKING_HEADERS {
            if let Ok(hn) = HeaderName::from_bytes(name.as_bytes())
                && headers.remove(hn).is_some() {
                    stripped_any = true;
                }
        }
        if is_third_party
            && headers
                .remove(HeaderName::from_static("x-requested-with"))
                .is_some()
        {
            stripped_any = true;
        }
        if stripped_any {
            actions.push("Strip-Headers".to_string());
        }
    }

    if stealth.mask_client_hints {
        let mut stripped_ch = false;
        for name in CLIENT_HINT_HEADERS {
            if let Ok(hn) = HeaderName::from_bytes(name.as_bytes())
                && headers.remove(hn).is_some() {
                    stripped_ch = true;
                }
        }
        if stripped_ch {
            actions.push("Mask-ClientHints".to_string());
        }
    }

    if stealth.mask_user_agent && !stealth.custom_user_agent.trim().is_empty()
        && let Ok(val) = HeaderValue::from_str(stealth.custom_user_agent.trim()) {
            headers.insert(USER_AGENT, val);
            actions.push("Mask-UA".to_string());
        }

    actions
}

/// Strips third-party `Set-Cookie` headers and optionally enforces first-party cookie TTL cap.
pub fn apply_response_stealth(
    headers: &mut HeaderMap,
    stealth: &StealthConfig,
    is_third_party: bool,
) -> Option<&'static str> {
    if !stealth.enabled {
        return None;
    }
    if stealth.block_third_party_cookies && is_third_party && headers.remove(SET_COOKIE).is_some() {
        return Some("Strip-3P-SetCookie");
    }

    if !is_third_party && stealth.cookie_ttl_minutes > 0 && headers.contains_key(SET_COOKIE) {
        let max_age_secs = u64::from(stealth.cookie_ttl_minutes) * 60;
        let rewritten: Vec<HeaderValue> = headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .filter_map(|raw| {
                let mut parts: Vec<String> = raw
                    .split(';')
                    .map(str::trim)
                    .filter(|p| {
                        let low = p.to_ascii_lowercase();
                        !low.starts_with("expires=") && !low.starts_with("max-age=")
                    })
                    .map(ToString::to_string)
                    .collect();
                parts.push(format!("Max-Age={max_age_secs}"));
                HeaderValue::from_str(&parts.join("; ")).ok()
            })
            .collect();
        if !rewritten.is_empty() {
            headers.remove(SET_COOKIE);
            for v in rewritten {
                headers.append(SET_COOKIE, v);
            }
            return Some("Cap-1P-CookieTTL");
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stealth_strips_tracking_headers_and_3p_cookies() {
        let cfg = StealthConfig::default();
        let mut req_headers = HeaderMap::new();
        req_headers.insert(REFERER, HeaderValue::from_static("https://news.example/article"));
        req_headers.insert(COOKIE, HeaderValue::from_static("tracker_id=999"));
        req_headers.insert(
            HeaderName::from_static("x-client-data"),
            HeaderValue::from_static("CJC2yQE="),
        );
        req_headers.insert(
            HeaderName::from_static("sec-ch-ua"),
            HeaderValue::from_static("\"Chromium\";v=\"131\""),
        );

        let actions = apply_request_stealth(&mut req_headers, &cfg, true);
        assert_eq!(req_headers.get("dnt").unwrap(), "1");
        assert_eq!(req_headers.get("sec-gpc").unwrap(), "1");
        assert!(req_headers.get(REFERER).is_none());
        assert!(req_headers.get(COOKIE).is_none());
        assert!(req_headers.get("x-client-data").is_none());
        assert!(req_headers.get("sec-ch-ua").is_none());
        assert!(actions.contains(&"Block-3P-Cookie".to_string()));
        assert!(actions.contains(&"Hide-Referer".to_string()));

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert(SET_COOKIE, HeaderValue::from_static("uid=abc; Path=/"));
        assert_eq!(
            apply_response_stealth(&mut resp_headers, &cfg, true),
            Some("Strip-3P-SetCookie")
        );
        assert!(resp_headers.get(SET_COOKIE).is_none());
    }
}
