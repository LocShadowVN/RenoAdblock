//! Decompression (gzip, deflate, Brotli `br`, Zstandard `zstd`), `$replace` body rewriting,
//! and HTML cosmetic CSS / ExtendedCSS / scriptlet injection.

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG};
use http::HeaderMap;
use reno_engine::{HtmlFilterAction, HtmlInjectionParts, ReplaceAction};
use std::io::Read;

pub const MAX_TRANSFORM_BYTES: usize = 6 * 1024 * 1024;

pub fn is_html_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("text/html") || lower.contains("application/xhtml+xml")
        })
        .unwrap_or(false)
}

pub fn is_text_rewritable_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let lower = s.to_ascii_lowercase();
            lower.contains("text/")
                || lower.contains("application/javascript")
                || lower.contains("application/x-javascript")
                || lower.contains("application/json")
                || lower.contains("application/xhtml")
                || lower.contains("application/xml")
        })
        .unwrap_or(false)
}

/// Decompresses `gzip`, `deflate`, `br` (Brotli), or `zstd` response payloads cleanly.
pub fn decompress_body(headers: &HeaderMap, body: &[u8]) -> Option<Vec<u8>> {
    let encoding = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match encoding.as_str() {
        "" | "identity" => Some(body.to_vec()),
        "gzip" | "x-gzip" => {
            let mut dec = GzDecoder::new(body);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(body);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        "br" => {
            let mut dec = brotli::Decompressor::new(body, 4096);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        "zstd" => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(body).ok()?;
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

/// Applies AdGuard `$replace` regex rules, `$$` HTML element filtering rules, and
/// `<head>`-start scriptlet + `</head>`-end cosmetic CSS injection across
/// `gzip`, `deflate`, `br` (Brotli), and `zstd` responses.
pub struct BodyTransformOutcome {
    pub body: Bytes,
    pub replaced: bool,
    pub html_filtered: bool,
    pub cosmetic_injected: bool,
}

pub fn transform_response_body(
    headers: &mut HeaderMap,
    body: Bytes,
    replace_actions: &[ReplaceAction],
    html_rules: &[HtmlFilterAction],
    injection: Option<&HtmlInjectionParts>,
) -> Option<BodyTransformOutcome> {
    let want_replace = !replace_actions.is_empty() && is_text_rewritable_content_type(headers);
    let is_html = is_html_content_type(headers);
    let want_html_filter = !html_rules.is_empty() && is_html;
    let want_cosmetic = injection.is_some() && is_html;

    if (!want_replace && !want_html_filter && !want_cosmetic)
        || body.is_empty()
        || body.len() > MAX_TRANSFORM_BYTES
    {
        return None;
    }

    let raw_bytes = decompress_body(headers, &body)?;
    let mut text = String::from_utf8(raw_bytes).ok()?;
    let mut replaced = false;
    let mut html_filtered = false;
    let mut cosmetic_injected = false;

    if want_replace {
        for act in replace_actions {
            let next = act.regex.replace_all(&text, act.replacement.as_str());
            if let std::borrow::Cow::Owned(changed) = next {
                text = changed;
                replaced = true;
            }
        }
    }

    if want_html_filter {
        let (filtered, changed) = apply_html_filters(&text, html_rules);
        if changed {
            text = filtered;
            html_filtered = true;
        }
    }

    if let Some(parts) = injection
        && want_cosmetic
    {
        if let Some(script) = &parts.head_start_script {
            text = insert_after_head_open(&text, script);
            cosmetic_injected = true;
        }
        if let Some(style) = &parts.head_end_style {
            text = insert_before_head_close(&text, style);
            cosmetic_injected = true;
        }
    }

    if !replaced && !html_filtered && !cosmetic_injected {
        return None;
    }

    headers.remove(CONTENT_ENCODING);
    headers.remove(ETAG);
    let out_bytes = Bytes::from(text.into_bytes());
    if let Ok(len_val) = http::HeaderValue::from_str(&out_bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }

    Some(BodyTransformOutcome {
        body: out_bytes,
        replaced,
        html_filtered,
        cosmetic_injected,
    })
}

/// Strips HTML elements matching AdGuard `$$` HTML filtering rules (e.g. `$$script[tag-content="adblock"]`).
pub fn apply_html_filters(html: &str, rules: &[HtmlFilterAction]) -> (String, bool) {
    let mut current = html.to_string();
    let mut any_changed = false;

    for rule in rules {
        let spec = &rule.spec;
        let open_needle = format!("<{}", spec.tag);
        let close_needle = format!("</{}>", spec.tag);
        let mut cursor = 0usize;
        let mut out = String::with_capacity(current.len());
        let mut changed_this = false;
        let lower = current.to_ascii_lowercase();

        while let Some(rel_start) = lower[cursor..].find(&open_needle) {
            let start = cursor + rel_start;
            let after_tag = start + open_needle.len();
            // Ensure tag name boundary (whitespace, '>', or '/')
            let next_byte = lower.as_bytes().get(after_tag).copied();
            if !matches!(next_byte, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
                out.push_str(&current[cursor..after_tag]);
                cursor = after_tag;
                continue;
            }
            let Some(rel_open_end) = lower[after_tag..].find('>') else {
                break;
            };
            let open_end = after_tag + rel_open_end + 1;
            let open_tag_slice = &current[start..open_end];
            let self_closing = open_tag_slice.trim_end().ends_with("/>");

            let (elem_end, inner_content) = if self_closing {
                (open_end, "")
            } else if let Some(rel_close) = lower[open_end..].find(&close_needle) {
                let close_start = open_end + rel_close;
                (close_start + close_needle.len(), &current[open_end..close_start])
            } else {
                out.push_str(&current[cursor..open_end]);
                cursor = open_end;
                continue;
            };

            let elem_len = elem_end - start;
            let max_ok = spec.max_length.map(|m| elem_len <= m).unwrap_or(true);
            let open_lower = open_tag_slice.to_ascii_lowercase();
            let attrs_ok = spec.attr_filters.iter().all(|(k, v)| match v {
                Some(val) => {
                    let val_low = val.to_ascii_lowercase();
                    open_lower.contains(&format!("{k}=")) && open_lower.contains(&val_low)
                }
                None => open_lower.contains(k.as_str()),
            });
            let content_ok = spec
                .tag_content
                .as_deref()
                .map(|needle| inner_content.contains(needle))
                .unwrap_or(true);

            if max_ok && attrs_ok && content_ok {
                out.push_str(&current[cursor..start]);
                cursor = elem_end;
                changed_this = true;
            } else {
                out.push_str(&current[cursor..open_end]);
                cursor = open_end;
            }
        }

        if changed_this {
            out.push_str(&current[cursor..]);
            current = out;
            any_changed = true;
        }
    }

    (current, any_changed)
}

/// Inserts scriptlets immediately after `<head ...>` so they execute BEFORE any page `<script>`.
fn insert_after_head_open(html: &str, payload: &str) -> String {
    let lower = html.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("<head") {
        let pos = search_from + rel;
        let next = lower.as_bytes().get(pos + 5).copied();
        if matches!(next, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n'))
            && let Some(rel_end) = lower[pos..].find('>')
        {
            let insert_at = pos + rel_end + 1;
            let mut out = String::with_capacity(html.len() + payload.len());
            out.push_str(&html[..insert_at]);
            out.push_str(payload);
            out.push_str(&html[insert_at..]);
            return out;
        }
        search_from = pos + 5;
    }
    insert_before_head_close(html, payload)
}

fn insert_before_head_close(html: &str, payload: &str) -> String {
    let lower = html.to_ascii_lowercase();
    if let Some(pos) = lower.find("</head>") {
        let mut out = String::with_capacity(html.len() + payload.len());
        out.push_str(&html[..pos]);
        out.push_str(payload);
        out.push_str(&html[pos..]);
        return out;
    }
    if let Some(pos) = lower.find("<body")
        && let Some(rel_end) = lower[pos..].find('>')
    {
        let insert_at = pos + rel_end + 1;
        let mut out = String::with_capacity(html.len() + payload.len());
        out.push_str(&html[..insert_at]);
        out.push_str(payload);
        out.push_str(&html[insert_at..]);
        return out;
    }
    let mut out = String::with_capacity(html.len() + payload.len());
    out.push_str(payload);
    out.push_str(html);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn injects_cosmetic_payload_into_gzipped_html() {
        let html = "<!doctype html><html><head><title>News</title></head><body><div class=\"adsbygoogle\">ad</div></body></html>";
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(html.as_bytes()).unwrap();
        let gz = enc.finish().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            http::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        headers.insert(CONTENT_ENCODING, http::HeaderValue::from_static("gzip"));

        let parts = HtmlInjectionParts {
            head_start_script: Some(
                "<script data-renoadblock=\"scriptlets\">window.__reno=1;</script>".into(),
            ),
            head_end_style: Some(
                "<style data-renoadblock=\"cosmetic\">.adsbygoogle{display:none!important;}</style>"
                    .into(),
            ),
        };
        let out = transform_response_body(&mut headers, Bytes::from(gz), &[], &[], Some(&parts))
            .expect("should inject");

        assert!(out.cosmetic_injected);
        let text = String::from_utf8(out.body.to_vec()).unwrap();
        // Scriptlet must run at start of <head>, BEFORE <title> / page scripts
        assert!(text.find("window.__reno=1;").unwrap() < text.find("<title>").unwrap());
        // Style sits right before </head>
        assert!(text.find(".adsbygoogle").unwrap() < text.find("</head>").unwrap());
        assert!(headers.get(CONTENT_ENCODING).is_none());
    }

    #[test]
    fn decompresses_brotli_and_applies_replace_html_filter_and_cosmetic() {
        let html = "<html><head></head><body><script>var bad='antiAdblock';</script><div class=\"promo\">SPAM</div><p>Article</p></body></html>";
        let mut br_buf = Vec::new();
        {
            let mut comp = brotli::CompressorWriter::new(&mut br_buf, 4096, 4, 22);
            comp.write_all(html.as_bytes()).unwrap();
        }

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, http::HeaderValue::from_static("text/html"));
        headers.insert(CONTENT_ENCODING, http::HeaderValue::from_static("br"));

        let replace = vec![ReplaceAction {
            regex: regex::Regex::new(r#"<div class="promo">.*?</div>"#).unwrap(),
            replacement: String::new(),
            raw: "$replace".into(),
            filter_list: "Test".into(),
        }];
        let html_rules = vec![HtmlFilterAction {
            spec: reno_engine::HtmlFilterSpec {
                tag: "script".into(),
                attr_filters: vec![],
                tag_content: Some("antiAdblock".into()),
                max_length: Some(500),
            },
            raw: "$$script[tag-content=\"antiAdblock\"]".into(),
            filter_list: "Test".into(),
        }];
        let parts = HtmlInjectionParts {
            head_start_script: None,
            head_end_style: Some("<style>.ad{display:none}</style>".into()),
        };

        let out = transform_response_body(
            &mut headers,
            Bytes::from(br_buf),
            &replace,
            &html_rules,
            Some(&parts),
        )
        .expect("brotli transform");

        assert!(out.replaced);
        assert!(out.html_filtered);
        assert!(out.cosmetic_injected);
        let text = String::from_utf8(out.body.to_vec()).unwrap();
        assert!(!text.contains("SPAM"));
        assert!(!text.contains("antiAdblock"));
        assert!(text.contains("<p>Article</p>"));
        assert!(text.contains("<style>.ad{display:none}</style></head>"));
    }
}
