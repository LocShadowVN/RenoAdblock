use crate::domain::normalize_host;
use crate::types::{HtmlFilterSpec, ResourceType, ScriptletCall};
use regex::{Regex, RegexBuilder};
use std::sync::OnceLock;

fn compile_bounded_regex(expr: &str) -> Option<Regex> {
    if expr.len() > 256 {
        return None;
    }
    RegexBuilder::new(expr)
        .size_limit(256 * 1024)
        .dfa_size_limit(256 * 1024)
        .build()
        .ok()
}

/// Distinguishes genuine regex rules (`/ads[0-9]+\.js/`) from common plain path substrings (`/ads/banner/`).
fn is_likely_regex_body(inner: &str) -> bool {
    inner.bytes().any(|b| {
        matches!(
            b,
            b'\\' | b'[' | b']' | b'(' | b')' | b'{' | b'}' | b'+' | b'?' | b'^' | b'$' | b'|'
        )
    }) || inner.contains(".*")
}

fn empty_match_regex() -> Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new("^$").expect("static regex"))
        .clone()
}

#[derive(Debug, Clone)]
pub enum PatternMatcher {
    DomainAnchor {
        domain: String,
        suffix_wildcard: Option<String>,
        match_case: bool,
    },
    UrlPrefix {
        pattern: String,
        match_case: bool,
    },
    Wildcard {
        pattern: String,
        match_case: bool,
    },
    Regex(Regex),
}

#[derive(Debug, Clone)]
pub enum RemoveParamSpec {
    All,
    Exact(String),
    NegatedExact(String),
    Regex(Regex),
}

#[derive(Debug, Clone)]
pub struct ReplaceSpec {
    pub regex: Regex,
    pub replacement: String,
}

#[derive(Debug, Clone)]
pub struct DomainConstraints {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl DomainConstraints {
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }
}

#[derive(Debug, Clone, Default)]
pub struct MethodConstraints {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl MethodConstraints {
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    pub fn matches(&self, method_lower: &str) -> bool {
        if self.exclude.iter().any(|m| m == method_lower) {
            return false;
        }
        if self.include.is_empty() {
            return true;
        }
        self.include.iter().any(|m| m == method_lower)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartyConstraint {
    Any,
    ThirdPartyOnly,
    FirstPartyOnly,
}

#[derive(Debug, Clone)]
pub struct NetworkRule {
    pub raw: String,
    pub filter_list: String,
    pub is_exception: bool,
    pub is_badfilter: bool,
    pub canonical_key: String,
    pub matcher: PatternMatcher,
    pub anchor_domain: Option<String>,
    pub index_token: Option<String>,
    pub include_types: u16,
    pub exclude_types: u16,
    pub party: PartyConstraint,
    pub domains: DomainConstraints,
    pub denyallow: Vec<String>,
    pub methods: MethodConstraints,
    pub important: bool,
    pub empty: bool,
    pub redirect: Option<String>,
    pub csp: Option<String>,
    pub replace: Option<ReplaceSpec>,
    pub responseheader: Option<String>,
    pub document_exception: bool,
    pub elemhide_exception: bool,
    pub generichide_exception: bool,
    pub stealth_exception: bool,
    pub removeparam: Option<RemoveParamSpec>,
}

#[derive(Debug, Clone)]
pub struct CosmeticRule {
    pub raw: String,
    pub filter_list: String,
    pub is_exception: bool,
    pub domains: DomainConstraints,
    pub kind: CosmeticKind,
}

#[derive(Debug, Clone)]
pub enum CosmeticKind {
    HideSelector(String),
    CssInjection(String),
    Procedural(String),
    Scriptlet(ScriptletCall),
    HtmlFilter(HtmlFilterSpec),
}

#[derive(Debug, Clone)]
pub enum ParsedRule {
    PureDomainBlock {
        domain: String,
        raw: String,
        filter_list: String,
    },
    Network(Box<NetworkRule>),
    Cosmetic(CosmeticRule),
}

pub fn parse_filter_line(raw_line: &str, filter_list: &str) -> Option<ParsedRule> {
    let line = raw_line.trim();
    if line.is_empty() || line.len() > 1024 || line.starts_with('!') || line.starts_with('[') {
        return None;
    }

    if line.starts_with('#')
        && !line.starts_with("##")
        && !line.starts_with("#@#")
        && !line.starts_with("#$#")
        && !line.starts_with("#@$#")
        && !line.starts_with("#%#")
        && !line.starts_with("#@%#")
        && !line.starts_with("#?#")
        && !line.starts_with("#@?#")
    {
        return None;
    }

    // 1. Hosts file format
    if let Some(domain) = parse_hosts_line(line) {
        return Some(ParsedRule::PureDomainBlock {
            domain,
            raw: line.to_string(),
            filter_list: filter_list.to_string(),
        });
    }

    // 2. Cosmetic / ExtendedCSS / Procedural / Scriptlet rules
    if let Some(cosmetic) = try_parse_cosmetic(line, filter_list) {
        return Some(ParsedRule::Cosmetic(cosmetic));
    }

    // 3. Plain domain line (OISD style)
    if is_plain_domain(line) {
        return Some(ParsedRule::PureDomainBlock {
            domain: normalize_host(line),
            raw: format!("||{line}^"),
            filter_list: filter_list.to_string(),
        });
    }

    // 4. Network / Response modifier rule (ABP / EasyList / EasyPrivacy / AdGuard)
    parse_network_rule(line, filter_list)
}

fn parse_hosts_line(line: &str) -> Option<String> {
    let mut parts = line.split_whitespace();
    let ip = parts.next()?;
    if ip != "0.0.0.0" && ip != "127.0.0.1" && ip != "::" && ip != "::1" {
        return None;
    }
    let host_raw = parts.next()?;
    let host_clean = host_raw.split('#').next()?.trim();
    if host_clean.is_empty()
        || host_clean == "localhost"
        || host_clean == "localhost.localdomain"
        || host_clean == "broadcasthost"
        || host_clean == "ip6-localhost"
        || host_clean == "ip6-loopback"
        || !host_clean.contains('.')
    {
        return None;
    }
    let host = normalize_host(host_clean);
    if is_valid_hostname(&host) {
        Some(host)
    } else {
        None
    }
}

fn is_plain_domain(line: &str) -> bool {
    if !line.contains('.')
        || line.contains('/')
        || line.contains('$')
        || line.contains('*')
        || line.contains('|')
        || line.contains('^')
        || line.contains('#')
        || line.contains(' ')
        || line.contains('@')
        || line.contains(':')
    {
        return false;
    }
    is_valid_hostname(&line.to_ascii_lowercase())
}

fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.starts_with('-')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

fn try_parse_cosmetic(line: &str, filter_list: &str) -> Option<CosmeticRule> {
    // Markers: 0=hide/procedural, 1=css injection, 2=scriptlet, 3=AdGuard ExtendedCSS (#?#), 4=AdGuard HTML filtering ($$)
    let markers: &[(&str, bool, u8)] = &[
        ("#@$#", true, 1),
        ("#@%#", true, 2),
        ("#@?#", true, 3),
        ("#@#", true, 0),
        ("#$#", false, 1),
        ("#%#", false, 2),
        ("#?#", false, 3),
        ("##", false, 0),
        ("$@$", true, 4),
        ("$$", false, 4),
    ];

    let mut best: Option<(usize, &str, bool, u8)> = None;
    for &(marker, is_exc, kind_tag) in markers {
        if let Some(pos) = line.find(marker) {
            let prefix = &line[..pos];
            if prefix.contains('/')
                || prefix.contains('?')
                || prefix.contains('|')
                || prefix.contains(' ')
                || (kind_tag == 4 && (prefix.contains('$') || prefix.contains('^') || prefix.contains('*')))
            {
                continue;
            }
            if best
                .map(|b| pos < b.0 || (pos == b.0 && marker.len() > b.1.len()))
                .unwrap_or(true)
            {
                best = Some((pos, marker, is_exc, kind_tag));
            }
        }
    }

    let (pos, marker, is_exception, kind_tag) = best?;
    let prefix = &line[..pos];
    let body = line[pos + marker.len()..].trim();
    if body.is_empty() {
        return None;
    }

    let domains = parse_domain_list(prefix, ',');

    let kind = match kind_tag {
        0 => {
            if let Some(inner) = body.strip_prefix("+js(").and_then(|s| s.strip_suffix(')')) {
                let call = parse_ubo_scriptlet(inner)?;
                CosmeticKind::Scriptlet(call)
            } else if let Some((sel, style_body)) = parse_ubo_style_modifier(body) {
                CosmeticKind::CssInjection(format!("{sel} {{ {style_body} }}"))
            } else if is_procedural_selector(body) {
                CosmeticKind::Procedural(body.to_string())
            } else {
                CosmeticKind::HideSelector(body.to_string())
            }
        }
        1 => CosmeticKind::CssInjection(body.to_string()),
        2 => {
            let call = parse_adguard_scriptlet(body)?;
            CosmeticKind::Scriptlet(call)
        }
        3 => CosmeticKind::Procedural(body.to_string()),
        4 => {
            let spec = parse_html_filter_spec(body)?;
            CosmeticKind::HtmlFilter(spec)
        }
        _ => return None,
    };

    Some(CosmeticRule {
        raw: line.to_string(),
        filter_list: filter_list.to_string(),
        is_exception,
        domains,
        kind,
    })
}

fn parse_html_filter_spec(body: &str) -> Option<HtmlFilterSpec> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return None;
    }
    let tag_end = trimmed.find('[').unwrap_or(trimmed.len());
    let tag = trimmed[..tag_end].trim().to_ascii_lowercase();
    if tag.is_empty()
        || !tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return None;
    }

    let mut attr_filters = Vec::new();
    let mut tag_content = None;
    let mut max_length = None;
    let mut rest = &trimmed[tag_end..];

    while let Some(open) = rest.find('[') {
        let after_open = &rest[open + 1..];
        let close = after_open.find(']')?;
        let expr = after_open[..close].trim();
        rest = &after_open[close + 1..];
        if expr.is_empty() {
            continue;
        }
        if let Some((raw_k, raw_v)) = expr.split_once('=') {
            let key = raw_k
                .trim()
                .trim_end_matches(['*', '^', '$', '~'])
                .to_ascii_lowercase();
            let val = raw_v
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string();
            match key.as_str() {
                "tag-content" => {
                    if !val.is_empty() {
                        tag_content = Some(val);
                    }
                }
                "max-length" => {
                    if let Ok(n) = val.parse::<usize>() {
                        max_length = Some(n);
                    }
                }
                "min-length" | "wildcard" => {}
                _ => {
                    if !key.is_empty() {
                        attr_filters.push((key, Some(val)));
                    }
                }
            }
        } else {
            let key = expr.to_ascii_lowercase();
            if !key.is_empty() {
                attr_filters.push((key, None));
            }
        }
    }

    // Require at least one attribute or tag-content filter so we never blindly strip all `<div>` or `<script>`!
    if attr_filters.is_empty() && tag_content.is_none() {
        return None;
    }

    Some(HtmlFilterSpec {
        tag,
        attr_filters,
        tag_content,
        max_length,
    })
}

fn is_procedural_selector(body: &str) -> bool {
    body.contains(":has-text(")
        || body.contains(":contains(")
        || body.contains(":-abp-contains(")
        || body.contains(":-abp-has(")
        || body.contains(":upward(")
        || body.contains(":xpath(")
        || body.contains(":matches-css(")
        || body.contains(":remove()")
}

fn parse_ubo_style_modifier(body: &str) -> Option<(String, String)> {
    let idx = body.find(":style(")?;
    if !body.ends_with(')') {
        return None;
    }
    let selector = body[..idx].trim();
    let style = body[idx + 7..body.len() - 1].trim();
    if selector.is_empty() || style.is_empty() || is_procedural_selector(selector) {
        return None;
    }
    Some((selector.to_string(), style.to_string()))
}

fn parse_ubo_scriptlet(inner: &str) -> Option<ScriptletCall> {
    let mut parts = inner
        .split(',')
        .map(|s| s.trim().trim_matches('\'').trim_matches('"'));
    let raw_name = parts.next()?.trim();
    if raw_name.is_empty() {
        return None;
    }
    let name = raw_name
        .strip_suffix(".js")
        .unwrap_or(raw_name)
        .to_ascii_lowercase();
    let args = parts.map(|s| s.to_string()).collect();
    Some(ScriptletCall { name, args })
}

fn parse_adguard_scriptlet(body: &str) -> Option<ScriptletCall> {
    let inner = body
        .strip_prefix("//scriptlet(")
        .and_then(|s| s.strip_suffix(')'))?;
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in inner.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '\'' || ch == '"' => quote = Some(ch),
            None if ch == ',' => {
                args.push(current.trim().to_string());
                current.clear();
            }
            None => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        args.push(current.trim().to_string());
    }
    if args.is_empty() {
        return None;
    }
    let name = args.remove(0).to_ascii_lowercase();
    Some(ScriptletCall { name, args })
}

fn parse_network_rule(line: &str, filter_list: &str) -> Option<ParsedRule> {
    let (is_exception, body) = if let Some(rest) = line.strip_prefix("@@") {
        (true, rest)
    } else {
        (false, line)
    };

    let (pattern_raw, options_raw) = split_pattern_and_options(body);
    let pattern_trimmed = pattern_raw.trim();

    let mut include_types: u16 = 0;
    let mut exclude_types: u16 = 0;
    let mut party = PartyConstraint::Any;
    let mut domains = DomainConstraints {
        include: Vec::new(),
        exclude: Vec::new(),
    };
    let mut denyallow: Vec<String> = Vec::new();
    let mut methods = MethodConstraints::default();
    let mut important = false;
    let mut match_case = false;
    let mut is_badfilter = false;
    let mut empty = false;
    let mut redirect: Option<String> = None;
    let mut csp: Option<String> = None;
    let mut replace: Option<ReplaceSpec> = None;
    let mut responseheader: Option<String> = None;
    let mut document_exception = false;
    let mut elemhide_exception = false;
    let mut generichide_exception = false;
    let mut stealth_exception = false;
    let mut removeparam: Option<RemoveParamSpec> = None;

    if let Some(opts) = options_raw {
        for opt in split_options(opts) {
            let opt = opt.trim();
            if opt.is_empty() {
                continue;
            }
            let lower = opt.to_ascii_lowercase();
            if let Some(val) = opt
                .strip_prefix("domain=")
                .or_else(|| opt.strip_prefix("from="))
                .or_else(|| opt.strip_prefix("DOMAIN="))
            {
                domains = parse_domain_list(val, '|');
                continue;
            }
            if let Some(val) = opt.strip_prefix("denyallow=") {
                denyallow = val
                    .split('|')
                    .map(normalize_host)
                    .filter(|s| !s.is_empty())
                    .collect();
                continue;
            }
            if let Some(val) = opt.strip_prefix("method=") {
                for m in val.split('|') {
                    let m = m.trim().to_ascii_lowercase();
                    if let Some(neg) = m.strip_prefix('~') {
                        methods.exclude.push(neg.to_string());
                    } else if !m.is_empty() {
                        methods.include.push(m);
                    }
                }
                continue;
            }
            if let Some(val) = opt
                .strip_prefix("removeparam=")
                .or_else(|| opt.strip_prefix("queryprune="))
            {
                removeparam = parse_removeparam(val);
                continue;
            }
            if lower == "removeparam" || lower == "queryprune" {
                removeparam = Some(RemoveParamSpec::All);
                continue;
            }
            if let Some(val) = opt
                .strip_prefix("redirect=")
                .or_else(|| opt.strip_prefix("redirect-rule="))
            {
                let v = val.trim();
                if !v.is_empty() {
                    redirect = Some(v.to_string());
                }
                continue;
            }
            if let Some(val) = opt.strip_prefix("csp=") {
                let v = val.trim();
                if !v.is_empty() {
                    csp = Some(v.to_string());
                }
                continue;
            }
            if let Some(val) = opt.strip_prefix("replace=") {
                if let Some(spec) = parse_replace_spec(val) {
                    replace = Some(spec);
                } else if !is_exception {
                    return None;
                }
                continue;
            }
            if let Some(val) = opt.strip_prefix("responseheader=") {
                let v = val.trim().to_ascii_lowercase();
                if !v.is_empty() {
                    responseheader = Some(v);
                }
                continue;
            }
            match lower.as_str() {
                "third-party" | "3p" => party = PartyConstraint::ThirdPartyOnly,
                "~third-party" | "first-party" | "1p" => party = PartyConstraint::FirstPartyOnly,
                "important" => important = true,
                "match-case" => match_case = true,
                "badfilter" => is_badfilter = true,
                "empty" => empty = true,
                "all" => include_types |= ResourceType::ALL_MASK,
                "document" | "doc" => {
                    if is_exception {
                        document_exception = true;
                    } else {
                        include_types |= ResourceType::Document.bit();
                    }
                }
                "elemhide" | "ehide" => {
                    if is_exception {
                        elemhide_exception = true;
                    }
                }
                "generichide" | "ghide" => {
                    if is_exception {
                        generichide_exception = true;
                    }
                }
                "stealth" => {
                    if is_exception {
                        stealth_exception = true;
                    }
                }
                "popup" | "popunder" => include_types |= ResourceType::Document.bit(),
                "csp" | "replace" | "redirect" | "redirect-rule" => {
                    if is_exception {
                        if lower == "csp" {
                            csp = Some(String::new());
                        } else if lower == "replace" {
                            // `@@||site^$replace` disables replace rules on site
                            replace = Some(ReplaceSpec {
                                regex: empty_match_regex(),
                                replacement: String::new(),
                            });
                        }
                    } else {
                        return None;
                    }
                }
                _ => {
                    if lower.starts_with("permissions=") || lower.starts_with("header=") {
                        if !is_exception {
                            return None;
                        }
                        continue;
                    }
                    if let Some(neg) = lower.strip_prefix('~') {
                        if let Some(rt) = ResourceType::from_option_name(neg) {
                            exclude_types |= rt.bit();
                        }
                    } else if let Some(rt) = ResourceType::from_option_name(&lower) {
                        include_types |= rt.bit();
                    }
                }
            }
        }
    }

    if pattern_trimmed.is_empty()
        && removeparam.is_none()
        && csp.is_none()
        && replace.is_none()
        && responseheader.is_none()
    {
        return None;
    }

    // Fast-path: pure domain block (`||example.com^` with no options & not exception/badfilter)
    if !is_exception
        && !is_badfilter
        && options_raw.is_none()
        && pattern_trimmed.starts_with("||")
        && pattern_trimmed.ends_with('^')
    {
        let inner = &pattern_trimmed[2..pattern_trimmed.len() - 1];
        if is_valid_hostname(&inner.to_ascii_lowercase()) && inner.contains('.') {
            return Some(ParsedRule::PureDomainBlock {
                domain: normalize_host(inner),
                raw: line.to_string(),
                filter_list: filter_list.to_string(),
            });
        }
    }

    let (matcher, anchor_domain, index_token) = compile_pattern(pattern_trimmed, match_case)?;
    let canonical_key = canonicalize_rule_key(body);

    Some(ParsedRule::Network(Box::new(NetworkRule {
        raw: line.to_string(),
        filter_list: filter_list.to_string(),
        is_exception,
        is_badfilter,
        canonical_key,
        matcher,
        anchor_domain,
        index_token,
        include_types,
        exclude_types,
        party,
        domains,
        denyallow,
        methods,
        important,
        empty,
        redirect,
        csp,
        replace,
        responseheader,
        document_exception,
        elemhide_exception,
        generichide_exception,
        stealth_exception,
        removeparam,
    })))
}

/// Parses AdGuard `$replace=/regex/replacement/flags` syntax (handling escaped `\/` and `\$`).
fn parse_replace_spec(val: &str) -> Option<ReplaceSpec> {
    let trimmed = val.trim();
    if !trimmed.starts_with('/') {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in trimmed[1..].chars() {
        if escaped {
            if ch == '/' || ch == '$' {
                cur.push(ch);
            } else {
                cur.push('\\');
                cur.push(ch);
            }
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '/' && parts.len() < 2 {
            parts.push(std::mem::take(&mut cur));
            continue;
        }
        cur.push(ch);
    }
    parts.push(cur);
    if parts.len() < 2 {
        return None;
    }
    let pat = &parts[0];
    let replacement = parts[1].clone();
    let flags = parts.get(2).map(|s| s.as_str()).unwrap_or("");
    let mut prefix = String::new();
    if flags.contains('i') {
        prefix.push('i');
    }
    if flags.contains('m') {
        prefix.push('m');
    }
    if flags.contains('s') {
        prefix.push('s');
    }
    let expr = if prefix.is_empty() {
        pat.to_string()
    } else {
        format!("(?{prefix}){pat}")
    };
    let regex = compile_bounded_regex(&expr)?;
    Some(ReplaceSpec { regex, replacement })
}

fn canonicalize_rule_key(body: &str) -> String {
    if !body.contains('$') {
        return body.trim().to_string();
    }
    let (pat, opts) = split_pattern_and_options(body);
    let Some(opts) = opts else {
        return pat.trim().to_string();
    };
    let mut kept: Vec<String> = split_options(opts)
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("badfilter"))
        .collect();
    kept.sort();
    if kept.is_empty() {
        pat.trim().to_string()
    } else {
        format!("{}${}", pat.trim(), kept.join(","))
    }
}

fn split_pattern_and_options(body: &str) -> (&str, Option<&str>) {
    if !body.contains('$') {
        return (body, None);
    }
    // Regex patterns `/.../` (with genuine regex metacharacters) can contain `$` anchors inside the slashes.
    // Plain path rules starting with `/` (e.g. `/ads/banner*$image` or `/blocked-ws$websocket`)
    // MUST fall through to standard `$` option splitting!
    if body.starts_with('/') {
        let mut escaped = false;
        for (idx, ch) in body.char_indices().skip(1) {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == '/' {
                let rest = &body[idx + 1..];
                let inner = &body[1..idx];
                if rest.is_empty() {
                    return (body, None);
                }
                if let Some(opts) = rest.strip_prefix('$')
                    && is_likely_regex_body(inner)
                {
                    return (&body[..=idx], Some(opts));
                }
                break;
            }
        }
    }

    // Handle `$csp=...` and `$replace=...` which may contain spaces or `$` inside regex/replacement!
    let bytes = body.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'$' {
            // Skip escaped `\$`
            if idx > 0 && bytes[idx - 1] == b'\\' {
                continue;
            }
            let opts = &body[idx + 1..];
            if !opts.is_empty()
                && (opts.contains("csp=")
                    || opts.contains("replace=")
                    || opts.contains("removeparam=")
                    || opts.contains("redirect=")
                    || opts.contains("redirect-rule=")
                    || opts.contains("responseheader=")
                    || opts.contains("domain=")
                    || opts.contains("denyallow=")
                    || opts.contains("method=")
                    || !opts.contains(' '))
            {
                return (&body[..idx], Some(opts));
            }
        }
    }
    (body, None)
}

/// Splits comma-separated options while respecting `/regex,with,commas/` inside `removeparam=` / `replace=`.
fn split_options(opts: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = 0;
    let mut slash_depth = 0usize;
    let mut in_replace = false;
    let mut escaped = false;
    let bytes = opts.as_bytes();

    for i in 0..bytes.len() {
        if opts[start..].starts_with("replace=") {
            in_replace = true;
        }
        let b = bytes[i];
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && (slash_depth > 0 || in_replace) {
            escaped = true;
            continue;
        }
        if b == b'/' {
            slash_depth += 1;
            continue;
        }
        if b == b',' {
            let inside_regex = if in_replace {
                slash_depth > 0 && slash_depth < 3
            } else {
                slash_depth % 2 == 1
            };
            if !inside_regex {
                result.push(&opts[start..i]);
                start = i + 1;
                slash_depth = 0;
                in_replace = false;
            }
        }
    }
    if start <= opts.len() {
        result.push(&opts[start..]);
    }
    result
}

fn parse_domain_list(raw: &str, sep: char) -> DomainConstraints {
    let mut include = Vec::new();
    let mut exclude = Vec::new();
    for item in raw.split(sep) {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(neg) = trimmed.strip_prefix('~') {
            let norm = normalize_host(neg);
            if !norm.is_empty() {
                exclude.push(norm);
            }
        } else {
            let norm = normalize_host(trimmed);
            if !norm.is_empty() {
                include.push(norm);
            }
        }
    }
    DomainConstraints { include, exclude }
}

fn parse_removeparam(val: &str) -> Option<RemoveParamSpec> {
    let v = val.trim();
    if v.is_empty() {
        return Some(RemoveParamSpec::All);
    }
    if v.starts_with('/') && v.len() > 2 {
        if let Some(end) = v.rfind('/')
            && end > 0
        {
            let expr = &v[1..end];
            let flags = &v[end + 1..];
            let full_expr = if flags.contains('i') {
                format!("(?i){expr}")
            } else {
                expr.to_string()
            };
            if let Some(re) = compile_bounded_regex(&full_expr) {
                return Some(RemoveParamSpec::Regex(re));
            }
        }
        return None;
    }
    if let Some(neg) = v.strip_prefix('~') {
        Some(RemoveParamSpec::NegatedExact(neg.to_string()))
    } else {
        Some(RemoveParamSpec::Exact(v.to_string()))
    }
}

fn compile_pattern(
    pattern: &str,
    match_case: bool,
) -> Option<(PatternMatcher, Option<String>, Option<String>)> {
    if pattern.is_empty() || pattern == "*" {
        return Some((
            PatternMatcher::Wildcard {
                pattern: String::new(),
                match_case,
            },
            None,
            None,
        ));
    }

    if pattern.starts_with('/') && pattern.ends_with('/') && pattern.len() > 2 {
        let inner = &pattern[1..pattern.len() - 1];
        if is_likely_regex_body(inner) {
            let expr = if match_case {
                inner.to_string()
            } else {
                format!("(?i){inner}")
            };
            let re = compile_bounded_regex(&expr)?;
            return Some((PatternMatcher::Regex(re), None, None));
        }
    }

    if let Some(rest) = pattern.strip_prefix("||") {
        let end_idx = rest
            .find(['/', '^', '*', '?', ':', '|'])
            .unwrap_or(rest.len());
        let domain_part = &rest[..end_idx];
        if !domain_part.is_empty() && is_valid_hostname(&domain_part.to_ascii_lowercase()) {
            let domain = normalize_host(domain_part);
            let tail = &rest[end_idx..];
            let suffix = if tail.is_empty() || tail == "^" {
                None
            } else {
                Some(if match_case {
                    tail.to_string()
                } else {
                    tail.to_ascii_lowercase()
                })
            };
            return Some((
                PatternMatcher::DomainAnchor {
                    domain: domain.clone(),
                    suffix_wildcard: suffix,
                    match_case,
                },
                Some(domain),
                None,
            ));
        }
    }

    if let Some(rest) = pattern.strip_prefix('|') {
        let norm = if match_case {
            rest.to_string()
        } else {
            rest.to_ascii_lowercase()
        };
        let token = extract_best_token(&norm);
        return Some((
            PatternMatcher::UrlPrefix {
                pattern: norm,
                match_case,
            },
            None,
            token,
        ));
    }

    let norm = if match_case {
        pattern.to_string()
    } else {
        pattern.to_ascii_lowercase()
    };
    let token = extract_best_token(&norm);
    Some((
        PatternMatcher::Wildcard {
            pattern: norm,
            match_case,
        },
        None,
        token,
    ))
}

pub fn extract_best_token(pattern: &str) -> Option<String> {
    let mut best: Option<&str> = None;
    for piece in pattern.split(|c: char| !c.is_ascii_alphanumeric()) {
        if piece.len() < 3 {
            continue;
        }
        let lower = piece.to_ascii_lowercase();
        if matches!(lower.as_str(), "http" | "https" | "www" | "com" | "net" | "org") {
            continue;
        }
        if best.map(|b| piece.len() > b.len()).unwrap_or(true) {
            best = Some(piece);
        }
    }
    best.map(|s| s.to_ascii_lowercase())
}

pub fn abp_wildcard_match(pattern: &str, text: &str, anchored_start: bool) -> bool {
    let (pattern, anchored_end) = match pattern.strip_suffix('|') {
        Some(p) => (p, true),
        None => (pattern, false),
    };

    if pattern.is_empty() {
        return true;
    }

    let p = pattern.as_bytes();
    let t = text.as_bytes();

    if anchored_start {
        match_from(p, t, anchored_end)
    } else {
        for start in 0..=t.len() {
            if match_from(p, &t[start..], anchored_end) {
                return true;
            }
        }
        false
    }
}

fn match_from(p: &[u8], t: &[u8], anchored_end: bool) -> bool {
    let mut pi = 0;
    let mut ti = 0;
    let mut star_p: Option<usize> = None;
    let mut star_t: usize = 0;

    while ti < t.len() || pi < p.len() {
        if pi < p.len() {
            match p[pi] {
                b'*' => {
                    star_p = Some(pi);
                    star_t = ti;
                    pi += 1;
                    continue;
                }
                b'^' => {
                    if ti < t.len() && is_abp_separator(t[ti]) {
                        pi += 1;
                        ti += 1;
                        continue;
                    } else if ti == t.len() && pi + 1 == p.len() {
                        pi += 1;
                        continue;
                    }
                }
                b if ti < t.len() && t[ti] == b => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        } else if !anchored_end {
            return true;
        }

        if let Some(sp) = star_p
            && star_t < t.len()
        {
            star_t += 1;
            ti = star_t;
            pi = sp + 1;
            continue;
        }
        return false;
    }

    pi == p.len() && (!anchored_end || ti == t.len())
}

#[inline]
fn is_abp_separator(b: u8) -> bool {
    !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'%')
}
