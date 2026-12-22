use bytes::Bytes;
use flate2::read::{DeflateDecoder, GzDecoder};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use http::HeaderMap;
use std::io::Read;

const MAX_HTML_INJECT_BYTES: usize = 4 * 1024 * 1024;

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

/// Decompresses gzip/deflate HTML body (if needed), injects cosmetic CSS & scriptlets before `</head>`,
/// updates `Content-Length` / `Content-Encoding`, and returns modified bytes if injection occurred.
pub fn inject_into_html_response(
    headers: &mut HeaderMap,
    body: Bytes,
    payload: &str,
) -> Option<Bytes> {
    if body.is_empty() || body.len() > MAX_HTML_INJECT_BYTES || !is_html_content_type(headers) {
        return None;
    }

    let encoding = headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let raw_bytes: Vec<u8> = match encoding.as_str() {
        "" | "identity" => body.to_vec(),
        "gzip" | "x-gzip" => {
            let mut dec = GzDecoder::new(body.as_ref());
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            out
        }
        "deflate" => {
            let mut dec = DeflateDecoder::new(body.as_ref());
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok()?;
            out
        }
        // Leave brotli/zstd untouched if server ignored our Accept-Encoding rewrite
        _ => return None,
    };

    let html = String::from_utf8(raw_bytes).ok()?;
    let injected = insert_before_head_close(&html, payload);

    headers.remove(CONTENT_ENCODING);
    let out_bytes = Bytes::from(injected.into_bytes());
    if let Ok(len_val) = http::HeaderValue::from_str(&out_bytes.len().to_string()) {
        headers.insert(CONTENT_LENGTH, len_val);
    }
    Some(out_bytes)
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
        && let Some(rel_end) = lower[pos..].find('>') {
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
        headers.insert(CONTENT_TYPE, http::HeaderValue::from_static("text/html; charset=utf-8"));
        headers.insert(CONTENT_ENCODING, http::HeaderValue::from_static("gzip"));

        let payload = "<style data-renoadblock=\"cosmetic\">.adsbygoogle{display:none!important;}</style>";
        let out = inject_into_html_response(&mut headers, Bytes::from(gz), payload)
            .expect("should inject");

        let text = String::from_utf8(out.to_vec()).unwrap();
        assert!(text.contains(payload));
        assert!(text.find(payload).unwrap() < text.find("</head>").unwrap());
        assert!(headers.get(CONTENT_ENCODING).is_none());
    }
}
