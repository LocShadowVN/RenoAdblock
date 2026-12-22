//! Decompression (gzip, deflate, Brotli `br`, Zstandard `zstd`), `$replace` body rewriting,
//! and HTML cosmetic CSS / ExtendedCSS / scriptlet injection.

use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use http::HeaderMap;
use reno_engine::ReplaceAction;
use std::io::Read;

const MAX_TRANSFORM_BYTES: usize = 6 * 1024 * 1024;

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

/// Applies AdGuard `$replace` regex rules and/or HTML cosmetic/scriptlet injection across
/// `gzip`, `deflate`, `br` (Brotli), and `zstd` responses.
pub struct BodyTransformOutcome {
    pub body: Bytes,
    pub replaced: bool,
    pub cosmetic_injected: bool,
}

pub fn transform_response_body(
    headers: &mut HeaderMap,
    body: Bytes,
    replace_actions: &[ReplaceAction],
    cosmetic_payload: Option<&str>,
) -> Option<BodyTransformOutcome> {
    let want_replace = !replace_actions.is_empty() && is_text_rewritable_content_type(headers);
    let want_cosmetic = cosmetic_payload.is_some() && is_html_content_type(headers);

    if (!want_replace && !want_cosmetic) || body.is_empty() || body.len() > MAX_TRANSFORM_BYTES {
        return None;
    }

    let raw_bytes = decompress_body(headers, &body)?;
    let mut text = String::from_utf8(raw_bytes).ok()?;
    let mut replaced = false;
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

    if let Some(payload) = cosmetic_payload
        && want_cosmetic
    {
        text = insert_before_head_close(&text, payload);
        cosmetic_injected = true;
    }

    if !replaced && !cosmetic_injected {
        return None;
    }

    headers.remove(CONTENT_ENCODING);
    let out_bytes = Bytes::from(text.into_bytes());
    if let Ok(len_val) = http::HeaderValue::from_str(&out_bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }

    Some(BodyTransformOutcome {
        body: out_bytes,
        replaced,
        cosmetic_injected,
    })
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

        let payload = "<style data-renoadblock=\"cosmetic\">.adsbygoogle{display:none!important;}</style>";
        let out = transform_response_body(&mut headers, Bytes::from(gz), &[], Some(payload))
            .expect("should inject");

        assert!(out.cosmetic_injected);
        let text = String::from_utf8(out.body.to_vec()).unwrap();
        assert!(text.contains(payload));
        assert!(text.find(payload).unwrap() < text.find("</head>").unwrap());
        assert!(headers.get(CONTENT_ENCODING).is_none());
    }

    #[test]
    fn decompresses_brotli_and_applies_replace_and_cosmetic() {
        let html = "<html><head></head><body><div class=\"promo\">SPAM</div><p>Article</p></body></html>";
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

        let out = transform_response_body(
            &mut headers,
            Bytes::from(br_buf),
            &replace,
            Some("<style>.ad{display:none}</style>"),
        )
        .expect("brotli transform");

        assert!(out.replaced);
        assert!(out.cosmetic_injected);
        let text = String::from_utf8(out.body.to_vec()).unwrap();
        assert!(!text.contains("SPAM"));
        assert!(text.contains("<p>Article</p>"));
        assert!(text.contains("<style>.ad{display:none}</style></head>"));
    }
}
