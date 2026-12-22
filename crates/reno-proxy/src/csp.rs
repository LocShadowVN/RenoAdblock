//! AdGuard-style strict Content-Security-Policy (CSP) compatibility for injected
//! `<script data-renoadblock="scriptlets">` and `<style data-renoadblock="cosmetic">` tags.
//!
//! When an HTML document carries a strict `Content-Security-Policy` header (such as YouTube,
//! GitHub, or Google using `'nonce-...' 'strict-dynamic'` or `'self'`), browsers silently
//! reject injected inline scriptlets/styles unless they carry an authorized nonce.
//!
//! This module:
//! 1. Reuses the page's existing `'nonce-...'` token when present (preserving `'strict-dynamic'`), OR
//! 2. Generates a fresh 128-bit cryptographic nonce (`reno_<b64>`) and adds ONLY `'nonce-reno_...'`
//!    to the governing directive (`script-src-elem`/`script-src`/`default-src` or `style-src-elem`/`style-src`/`default-src`),
//!    without ever weakening CSP with blanket `'unsafe-inline'`.

use base64::Engine;
use http::header::{HeaderValue, CONTENT_SECURITY_POLICY};
use http::HeaderMap;
use rand::RngCore;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CspInjectionPlan {
    pub script_nonce: Option<String>,
    pub style_nonce: Option<String>,
}

/// Inspects (and minimally updates if necessary) `Content-Security-Policy` response headers so
/// RenoAdblock's injected `<script>` and `<style>` tags are allowed to execute on strict-CSP sites.
pub fn prepare_csp_for_injection(
    headers: &mut HeaderMap,
    need_script: bool,
    need_style: bool,
) -> CspInjectionPlan {
    if !need_script && !need_style {
        return CspInjectionPlan::default();
    }

    let raw_policies: Vec<String> = headers
        .get_all(CONTENT_SECURITY_POLICY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(ToString::to_string)
        .collect();

    if raw_policies.is_empty() {
        return CspInjectionPlan::default();
    }

    let mut script_nonce: Option<String> = None;
    let mut style_nonce: Option<String> = None;
    let mut need_synthetic_script = false;
    let mut need_synthetic_style = false;

    // Pass 1: inspect every CSP header to see if inline script/style is restricted,
    // and whether a single shared page nonce already exists across all restrictive policies.
    if need_script {
        let mut restrictive_count = 0usize;
        let mut common_existing: Option<String> = None;
        let mut existing_consistent = true;

        for pol in &raw_policies {
            let dirs = parse_directives(pol);
            if let Some(tokens) = governing_tokens(&dirs, &["script-src-elem", "script-src", "default-src"])
                && !allows_plain_inline(tokens)
            {
                restrictive_count += 1;
                match extract_first_nonce(tokens) {
                    Some(n) => match &common_existing {
                        None => common_existing = Some(n),
                        Some(prev) if prev == &n => {}
                        Some(_) => existing_consistent = false,
                    },
                    None => existing_consistent = false,
                }
            }
        }

        if restrictive_count > 0 {
            if existing_consistent && let Some(n) = common_existing {
                script_nonce = Some(n);
            } else {
                let fresh = generate_nonce();
                script_nonce = Some(fresh);
                need_synthetic_script = true;
            }
        }
    }

    if need_style {
        let mut restrictive_count = 0usize;
        let mut common_existing: Option<String> = None;
        let mut existing_consistent = true;

        for pol in &raw_policies {
            let dirs = parse_directives(pol);
            if let Some(tokens) = governing_tokens(&dirs, &["style-src-elem", "style-src", "default-src"])
                && !allows_plain_inline(tokens)
            {
                restrictive_count += 1;
                match extract_first_nonce(tokens) {
                    Some(n) => match &common_existing {
                        None => common_existing = Some(n),
                        Some(prev) if prev == &n => {}
                        Some(_) => existing_consistent = false,
                    },
                    None => existing_consistent = false,
                }
            }
        }

        if restrictive_count > 0 {
            if existing_consistent && let Some(n) = common_existing {
                style_nonce = Some(n);
            } else {
                let fresh = generate_nonce();
                style_nonce = Some(fresh);
                need_synthetic_style = true;
            }
        }
    }

    // Pass 2: if synthetic nonces are needed, inject ONLY `'nonce-<token>'` into restrictive policies.
    if need_synthetic_script || need_synthetic_style {
        let mut updated_headers = Vec::with_capacity(raw_policies.len());
        for pol in &raw_policies {
            let mut dirs = parse_directives(pol);

            if need_synthetic_script
                && let Some(ref sn) = script_nonce
            {
                inject_nonce_into_governing(
                    &mut dirs,
                    &["script-src-elem", "script-src", "default-src"],
                    sn,
                );
            }
            if need_synthetic_style
                && let Some(ref stn) = style_nonce
            {
                inject_nonce_into_governing(
                    &mut dirs,
                    &["style-src-elem", "style-src", "default-src"],
                    stn,
                );
            }

            let serialized = serialize_directives(&dirs);
            if let Ok(val) = HeaderValue::from_str(&serialized) {
                updated_headers.push(val);
            }
        }

        if updated_headers.len() == raw_policies.len() {
            headers.remove(CONTENT_SECURITY_POLICY);
            for v in updated_headers {
                headers.append(CONTENT_SECURITY_POLICY, v);
            }
        }
    }

    CspInjectionPlan {
        script_nonce,
        style_nonce,
    }
}

fn parse_directives(policy: &str) -> Vec<(String, Vec<String>)> {
    policy
        .split(';')
        .filter_map(|part| {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut iter = trimmed.split_whitespace();
            let name = iter.next()?.to_ascii_lowercase();
            let tokens: Vec<String> = iter.map(ToString::to_string).collect();
            Some((name, tokens))
        })
        .collect()
}

fn serialize_directives(dirs: &[(String, Vec<String>)]) -> String {
    dirs.iter()
        .map(|(name, tokens)| {
            if tokens.is_empty() {
                name.clone()
            } else {
                format!("{name} {}", tokens.join(" "))
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn governing_tokens<'a>(
    dirs: &'a [(String, Vec<String>)],
    priority: &[&str],
) -> Option<&'a [String]> {
    for &wanted in priority {
        if let Some((_, tokens)) = dirs.iter().find(|(n, _)| n == wanted) {
            return Some(tokens.as_slice());
        }
    }
    None
}

/// Returns `true` if a CSP directive permits inline elements WITHOUT a nonce/hash.
/// Note: in CSP Level 2/3, presence of any `'nonce-...'`, `'sha256-...'`, or `'strict-dynamic'`
/// causes browsers to IGNORE `'unsafe-inline'`, so we return `false` in that case!
fn allows_plain_inline(tokens: &[String]) -> bool {
    let mut has_unsafe_inline = false;
    for tok in tokens {
        let low = tok.to_ascii_lowercase();
        if low == "'unsafe-inline'" {
            has_unsafe_inline = true;
        } else if low.starts_with("'nonce-")
            || low.starts_with("'sha256-")
            || low.starts_with("'sha384-")
            || low.starts_with("'sha512-")
            || low == "'strict-dynamic'"
        {
            return false;
        }
    }
    has_unsafe_inline
}

fn extract_first_nonce(tokens: &[String]) -> Option<String> {
    for tok in tokens {
        if tok.len() > 9 {
            let prefix = &tok[..7];
            if prefix.eq_ignore_ascii_case("'nonce-") && tok.ends_with('\'') {
                let inner = &tok[7..tok.len() - 1];
                if !inner.is_empty() {
                    return Some(inner.to_string());
                }
            }
        }
    }
    None
}

fn inject_nonce_into_governing(
    dirs: &mut [(String, Vec<String>)],
    priority: &[&str],
    nonce: &str,
) {
    let nonce_tok = format!("'nonce-{nonce}'");
    for &wanted in priority {
        if let Some((_, tokens)) = dirs.iter_mut().find(|(n, _)| n == wanted) {
            if !allows_plain_inline(tokens) {
                // Remove `'none'` if it was the sole restrictive source so our nonce takes effect
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("'none'") {
                    tokens.clear();
                }
                if !tokens.iter().any(|t| t == &nonce_tok) {
                    tokens.push(nonce_tok);
                }
            }
            return;
        }
    }
}

fn generate_nonce() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    format!("reno_{encoded}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_existing_page_nonce_on_strict_dynamic_csp() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "script-src 'nonce-YT_SECRET_123' 'strict-dynamic' https:; style-src 'unsafe-inline'",
            ),
        );

        let plan = prepare_csp_for_injection(&mut headers, true, true);
        assert_eq!(plan.script_nonce.as_deref(), Some("YT_SECRET_123"));
        assert_eq!(plan.style_nonce, None);
        // Header should remain completely untouched when reusing page nonce
        assert_eq!(
            headers.get(CONTENT_SECURITY_POLICY).unwrap().to_str().unwrap(),
            "script-src 'nonce-YT_SECRET_123' 'strict-dynamic' https:; style-src 'unsafe-inline'"
        );
    }

    #[test]
    fn injects_synthetic_nonce_into_strict_self_csp_without_unsafe_inline() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'self'; script-src 'self' https://cdn.example"),
        );

        let plan = prepare_csp_for_injection(&mut headers, true, true);
        let sn = plan.script_nonce.expect("script nonce generated");
        let stn = plan.style_nonce.expect("style nonce generated");
        assert!(sn.starts_with("reno_"));
        assert!(stn.starts_with("reno_"));

        let csp = headers
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains(&format!("'nonce-{sn}'")));
        assert!(csp.contains(&format!("'nonce-{stn}'")));
        assert!(!csp.contains("unsafe-inline"));
    }

    #[test]
    fn noop_when_no_csp_or_unsafe_inline() {
        let mut empty = HeaderMap::new();
        assert_eq!(
            prepare_csp_for_injection(&mut empty, true, true),
            CspInjectionPlan::default()
        );

        let mut relaxed = HeaderMap::new();
        relaxed.insert(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'"),
        );
        assert_eq!(
            prepare_csp_for_injection(&mut relaxed, true, true),
            CspInjectionPlan::default()
        );
    }
}
