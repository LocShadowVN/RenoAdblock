use std::net::IpAddr;

/// Common two-label public suffixes for accurate first-party vs third-party detection
/// without shipping a multi-megabyte PSL binary.
const TWO_PART_SUFFIXES: &[&str] = &[
    "ac.jp", "ac.uk", "ac.nz", "ac.kr", "ac.id", "ac.vn", "co.uk", "co.jp", "co.kr", "co.nz",
    "co.in", "co.id", "co.za", "co.il", "co.th", "com.au", "com.br", "com.cn", "com.hk", "com.mx",
    "com.my", "com.ph", "com.sg", "com.tr", "com.tw", "com.ua", "com.vn", "edu.au", "edu.cn",
    "edu.tw", "edu.vn", "go.jp", "go.kr", "go.id", "gov.au", "gov.uk", "gov.vn", "ne.jp", "net.au",
    "net.br", "net.cn", "net.tw", "net.vn", "or.jp", "or.kr", "org.au", "org.tw", "org.uk",
    "org.vn", "eu.org", "github.io", "gitlab.io", "pages.dev", "workers.dev", "vercel.app",
    "netlify.app", "cloudfront.net", "appspot.com", "herokuapp.com", "firebaseapp.com",
];

/// Normalizes a hostname or authority (`Host:Port`, `[::1]:443`, `Example.COM.`) to lowercase ASCII.
pub fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let without_port = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if trimmed.matches(':').count() == 1 {
        trimmed.split(':').next().unwrap_or(trimmed)
    } else {
        trimmed
    };

    let stripped = without_port.trim_end_matches('.');
    if stripped.is_ascii() {
        stripped.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii(stripped).unwrap_or_else(|_| stripped.to_lowercase())
    }
}

/// Extracts eTLD+1 (registrable domain) for party comparison.
pub fn extract_registrable_domain(host: &str) -> &str {
    let host = host.trim_end_matches('.');
    if host.is_empty() || host.parse::<IpAddr>().is_ok() {
        return host;
    }

    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() <= 2 {
        return host;
    }

    let last_two_start = host.len() - labels[labels.len() - 1].len() - labels[labels.len() - 2].len() - 1;
    let last_two = &host[last_two_start..];
    if TWO_PART_SUFFIXES.contains(&last_two) && labels.len() >= 3 {
        let start = last_two_start - labels[labels.len() - 3].len() - 1;
        return &host[start..];
    }

    last_two
}

/// Returns true if `request_host` is third-party relative to `source_host`.
pub fn is_third_party(request_host: &str, source_host: Option<&str>) -> bool {
    let Some(src) = source_host else {
        return false;
    };
    let req_norm = normalize_host(request_host);
    let src_norm = normalize_host(src);
    if req_norm.is_empty() || src_norm.is_empty() {
        return false;
    }
    extract_registrable_domain(&req_norm) != extract_registrable_domain(&src_norm)
}

/// Checks if `host` equals `rule_domain` or is a subdomain of `rule_domain`.
#[inline]
pub fn domain_matches(host: &str, rule_domain: &str) -> bool {
    if host.eq_ignore_ascii_case(rule_domain) {
        return true;
    }
    if host.len() > rule_domain.len() {
        let offset = host.len() - rule_domain.len();
        host.as_bytes()[offset - 1] == b'.' && host[offset..].eq_ignore_ascii_case(rule_domain)
    } else {
        false
    }
}

/// Iterates over a domain and its parent suffixes: `"a.b.com"` -> `"a.b.com"`, `"b.com"`, `"com"`.
pub struct HostAncestors<'a> {
    current: Option<&'a str>,
}

pub fn host_ancestors(host: &str) -> HostAncestors<'_> {
    let trimmed = host.trim_end_matches('.');
    HostAncestors {
        current: if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        },
    }
}

impl<'a> Iterator for HostAncestors<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        let out = self.current?;
        self.current = out.find('.').map(|idx| &out[idx + 1..]).filter(|s| !s.is_empty());
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_hosts_ports_and_trailing_dots() {
        assert_eq!(normalize_host("Ads.Google.COM:443"), "ads.google.com");
        assert_eq!(normalize_host("tracker.example.net."), "tracker.example.net");
        assert_eq!(normalize_host("[::1]:8888"), "::1");
    }

    #[test]
    fn registrable_domain_handles_multipart_tlds() {
        assert_eq!(extract_registrable_domain("ads.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(extract_registrable_domain("cdn.vnexpress.com.vn"), "vnexpress.com.vn");
        assert_eq!(extract_registrable_domain("sub.example.com"), "example.com");
        assert_eq!(extract_registrable_domain("127.0.0.1"), "127.0.0.1");
    }

    #[test]
    fn third_party_and_subdomain_matching() {
        assert!(!is_third_party("cdn.example.com", Some("www.example.com")));
        assert!(is_third_party("doubleclick.net", Some("www.example.com")));
        assert!(domain_matches("ads.doubleclick.net", "doubleclick.net"));
        assert!(!domain_matches("notdoubleclick.net", "doubleclick.net"));
        let anc: Vec<&str> = host_ancestors("a.b.example.com").collect();
        assert_eq!(anc, vec!["a.b.example.com", "b.example.com", "example.com", "com"]);
    }
}
