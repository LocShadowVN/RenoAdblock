use bytes::Bytes;
use http::header::{HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_TYPE};
use http::{Response, StatusCode};
use http_body_util::Full;
use reno_engine::{lookup_surrogate, MatchedRule, ResourceType};

/// Builds a `200 OK` AdGuard/uBO `$redirect` surrogate response (mock adsbygoogle, analytics, ima3, transparent gif, etc.).
pub fn build_redirect_response(resource_name: &str, rule: &MatchedRule) -> Response<Full<Bytes>> {
    let surrogate = lookup_surrogate(resource_name);
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, surrogate.content_type)
        .header(CACHE_CONTROL, "no-store")
        .header(
            HeaderName::from_static("x-renoadblock"),
            HeaderValue::from_static("redirect"),
        )
        .header(
            HeaderName::from_static("x-renoadblock-resource"),
            HeaderValue::from_static(surrogate.canonical_name),
        );

    if let Ok(val) = HeaderValue::from_str(&rule.filter_list) {
        builder = builder.header(HeaderName::from_static("x-renoadblock-list"), val);
    }

    builder
        .body(Full::new(Bytes::from_static(surrogate.body)))
        .unwrap()
}

/// 1x1 transparent GIF (43 bytes) used to neutralize blocked ad/tracker pixels cleanly.
const TRANSPARENT_1X1_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xFF, 0xFF,
    0xFF, 0x00, 0x00, 0x00, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
];

pub fn build_blocked_response(
    resource_type: ResourceType,
    host: &str,
    rule: &MatchedRule,
) -> Response<Full<Bytes>> {
    if rule.empty {
        return make_resp(StatusCode::OK, "text/plain; charset=utf-8", Bytes::new(), rule);
    }

    match resource_type {
        ResourceType::Image => make_resp(
            StatusCode::OK,
            "image/gif",
            Bytes::from_static(TRANSPARENT_1X1_GIF),
            rule,
        ),
        ResourceType::Script => make_resp(
            StatusCode::OK,
            "application/javascript; charset=utf-8",
            Bytes::from_static(b"/* Blocked by RenoAdblock */\n"),
            rule,
        ),
        ResourceType::Stylesheet => make_resp(
            StatusCode::OK,
            "text/css; charset=utf-8",
            Bytes::from_static(b"/* Blocked by RenoAdblock */\n"),
            rule,
        ),
        ResourceType::Document => {
            let escaped_host = html_escape(host);
            let escaped_rule = html_escape(&rule.raw);
            let escaped_list = html_escape(&rule.filter_list);
            let body = format!(
                r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blocked by RenoAdblock</title>
<style>
  body {{ margin:0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:#0F172A; color:#F8FAFC; display:flex; align-items:center; justify-content:center; min-height:100vh; }}
  .card {{ background:#192134; border:1px solid rgba(255,255,255,0.08); border-radius:14px; padding:32px; max-width:520px; width:90%; box-shadow:0 20px 40px rgba(0,0,0,0.4); }}
  .badge {{ display:inline-block; background:rgba(34,197,94,0.16); color:#22C55E; padding:4px 10px; border-radius:999px; font-size:12px; font-weight:600; letter-spacing:0.04em; }}
  h1 {{ margin:14px 0 8px; font-size:22px; }}
  p {{ color:#94A3B8; line-height:1.6; margin:0 0 18px; }}
  .meta {{ background:#10192E; border-radius:8px; padding:12px 14px; font-family:ui-monospace, monospace; font-size:13px; color:#E2E8F0; word-break:break-all; }}
  .label {{ color:#94A3B8; font-size:11px; text-transform:uppercase; margin-bottom:4px; }}
</style>
</head>
<body>
  <div class="card">
    <span class="badge">RENOADBLOCK SHIELD</span>
    <h1>Connection blocked</h1>
    <p>RenoAdblock blocked access to <strong>{escaped_host}</strong> to protect your privacy and security.</p>
    <div class="meta">
      <div class="label">Filter List</div>
      <div>{escaped_list}</div>
      <div class="label" style="margin-top:10px;">Matched Rule</div>
      <div>{escaped_rule}</div>
    </div>
  </div>
</body>
</html>"#
            );
            make_resp(
                StatusCode::FORBIDDEN,
                "text/html; charset=utf-8",
                Bytes::from(body),
                rule,
            )
        }
        _ => make_resp(StatusCode::NO_CONTENT, "text/plain", Bytes::new(), rule),
    }
}

fn make_resp(
    status: StatusCode,
    content_type: &'static str,
    body: Bytes,
    rule: &MatchedRule,
) -> Response<Full<Bytes>> {
    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .header(CACHE_CONTROL, "no-store")
        .header(
            HeaderName::from_static("x-renoadblock"),
            HeaderValue::from_static("blocked"),
        );

    if let Ok(val) = HeaderValue::from_str(&rule.filter_list) {
        builder = builder.header(HeaderName::from_static("x-renoadblock-list"), val);
    }

    builder.body(Full::new(body)).unwrap()
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
