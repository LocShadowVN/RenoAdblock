use crate::domain::{domain_matches, host_ancestors, normalize_host};
use crate::parser::{
    abp_wildcard_match, parse_filter_line, CosmeticKind, CosmeticRule, DomainConstraints,
    NetworkRule, ParsedRule, PartyConstraint, PatternMatcher,
};
use crate::removeparam::strip_url_params;
use crate::types::{
    CosmeticResult, MatchedRule, NetworkDecision, RequestContext, ResourceType, ScriptletCall,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct EngineStats {
    pub total_rules: usize,
    pub pure_domain_blocks: usize,
    pub network_rules: usize,
    pub exception_rules: usize,
    pub removeparam_rules: usize,
    pub cosmetic_rules: usize,
    pub per_list_counts: HashMap<String, usize>,
}

#[derive(Debug, Clone)]
pub struct TestReport {
    pub decision: NetworkDecision,
    pub cleaned_url: Option<String>,
    pub stripped_params: Vec<String>,
    pub cosmetic: CosmeticResult,
}

#[derive(Default)]
pub struct FilterEngineBuilder {
    pure_domains: HashMap<String, (String, String)>, // domain -> (raw, filter_list)
    network_rules: Vec<NetworkRule>,
    cosmetic_rules: Vec<CosmeticRule>,
    allowlist_domains: HashSet<String>,
    per_list_counts: HashMap<String, usize>,
}

impl FilterEngineBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_allowlist<I, S>(&mut self, domains: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for d in domains {
            let norm = normalize_host(d.as_ref());
            if !norm.is_empty() {
                self.allowlist_domains.insert(norm);
            }
        }
        self
    }

    pub fn add_filter_list(&mut self, list_name: &str, content: &str) -> usize {
        let mut added = 0usize;
        for line in content.lines() {
            if let Some(parsed) = parse_filter_line(line, list_name) {
                added += 1;
                match parsed {
                    ParsedRule::PureDomainBlock {
                        domain,
                        raw,
                        filter_list,
                    } => {
                        self.pure_domains.entry(domain).or_insert((raw, filter_list));
                    }
                    ParsedRule::Network(rule) => {
                        self.network_rules.push(*rule);
                    }
                    ParsedRule::Cosmetic(rule) => {
                        self.cosmetic_rules.push(rule);
                    }
                }
            }
        }
        *self
            .per_list_counts
            .entry(list_name.to_string())
            .or_insert(0) += added;
        added
    }

    pub fn build(self) -> FilterEngine {
        // Collect all $badfilter canonical keys to disable canceled rules
        let mut badfilter_keys: HashSet<String> = HashSet::new();
        for rule in &self.network_rules {
            if rule.is_badfilter {
                badfilter_keys.insert(rule.canonical_key.clone());
            }
        }

        let mut pure_domains = self.pure_domains;
        if !badfilter_keys.is_empty() {
            pure_domains.retain(|dom, _| !badfilter_keys.contains(&format!("||{dom}^")));
        }

        let mut blocking_rules = Vec::new();
        let mut exception_rules = Vec::new();
        let mut removeparam_rules = Vec::new();

        for rule in self.network_rules {
            if rule.is_badfilter {
                continue;
            }
            if !rule.is_exception && badfilter_keys.contains(&rule.canonical_key) {
                continue;
            }
            if rule.removeparam.is_some() && !rule.is_exception {
                removeparam_rules.push(rule);
            } else if rule.is_exception {
                exception_rules.push(rule);
            } else {
                blocking_rules.push(rule);
            }
        }

        let blocking_index = RuleIndex::build(&blocking_rules);
        let exception_index = RuleIndex::build(&exception_rules);

        let mut generic_hide: Vec<String> = Vec::new();
        let mut generic_hide_set: HashSet<String> = HashSet::new();
        let mut generic_css: Vec<String> = Vec::new();
        let mut generic_scriptlets: Vec<ScriptletCall> = Vec::new();
        let mut domain_cosmetic: HashMap<String, Vec<usize>> = HashMap::new();
        let mut conditional_cosmetic: Vec<usize> = Vec::new();
        let mut cosmetic_exceptions: Vec<CosmeticRule> = Vec::new();
        let mut cosmetic_active: Vec<CosmeticRule> = Vec::new();

        for rule in self.cosmetic_rules {
            if rule.is_exception {
                cosmetic_exceptions.push(rule);
                continue;
            }
            if rule.domains.is_empty() {
                match &rule.kind {
                    CosmeticKind::HideSelector(sel) => {
                        if generic_hide_set.insert(sel.clone()) {
                            generic_hide.push(sel.clone());
                        }
                    }
                    CosmeticKind::CssInjection(css) => generic_css.push(css.clone()),
                    CosmeticKind::Scriptlet(sc) => generic_scriptlets.push(sc.clone()),
                }
            } else {
                let idx = cosmetic_active.len();
                if rule.domains.include.is_empty() {
                    conditional_cosmetic.push(idx);
                } else {
                    for dom in &rule.domains.include {
                        domain_cosmetic.entry(dom.clone()).or_default().push(idx);
                    }
                }
                cosmetic_active.push(rule);
            }
        }

        let cosmetic_total =
            generic_hide.len() + generic_css.len() + generic_scriptlets.len() + cosmetic_active.len();
        let total_rules = pure_domains.len()
            + blocking_rules.len()
            + exception_rules.len()
            + removeparam_rules.len()
            + cosmetic_total;

        let stats = EngineStats {
            total_rules,
            pure_domain_blocks: pure_domains.len(),
            network_rules: blocking_rules.len(),
            exception_rules: exception_rules.len(),
            removeparam_rules: removeparam_rules.len(),
            cosmetic_rules: cosmetic_total,
            per_list_counts: self.per_list_counts,
        };

        FilterEngine {
            pure_domains,
            blocking_rules,
            blocking_index,
            exception_rules,
            exception_index,
            removeparam_rules,
            allowlist_domains: self.allowlist_domains,
            generic_hide,
            generic_css,
            generic_scriptlets,
            cosmetic_active,
            domain_cosmetic,
            conditional_cosmetic,
            cosmetic_exceptions,
            stats,
        }
    }
}

struct RuleIndex {
    by_domain: HashMap<String, Vec<usize>>,
    by_token: HashMap<String, Vec<usize>>,
    fallback: Vec<usize>,
}

impl RuleIndex {
    fn build(rules: &[NetworkRule]) -> Self {
        let mut by_domain: HashMap<String, Vec<usize>> = HashMap::new();
        let mut by_token: HashMap<String, Vec<usize>> = HashMap::new();
        let mut fallback: Vec<usize> = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            if let Some(dom) = &rule.anchor_domain {
                by_domain.entry(dom.clone()).or_default().push(idx);
            } else if let Some(tok) = &rule.index_token {
                by_token.entry(tok.clone()).or_default().push(idx);
            } else {
                fallback.push(idx);
            }
        }

        Self {
            by_domain,
            by_token,
            fallback,
        }
    }

    fn collect_candidates(&self, host: &str, url_lower: &str) -> Vec<usize> {
        let mut out = Vec::new();
        for anc in host_ancestors(host) {
            if let Some(list) = self.by_domain.get(anc) {
                out.extend_from_slice(list);
            }
        }
        for token in url_lower.split(|c: char| !c.is_ascii_alphanumeric()) {
            if token.len() >= 3
                && let Some(list) = self.by_token.get(token) {
                    out.extend_from_slice(list);
                }
        }
        out.extend_from_slice(&self.fallback);
        out
    }
}

pub struct FilterEngine {
    pure_domains: HashMap<String, (String, String)>,
    blocking_rules: Vec<NetworkRule>,
    blocking_index: RuleIndex,
    exception_rules: Vec<NetworkRule>,
    exception_index: RuleIndex,
    removeparam_rules: Vec<NetworkRule>,
    allowlist_domains: HashSet<String>,
    generic_hide: Vec<String>,
    generic_css: Vec<String>,
    generic_scriptlets: Vec<ScriptletCall>,
    cosmetic_active: Vec<CosmeticRule>,
    domain_cosmetic: HashMap<String, Vec<usize>>,
    conditional_cosmetic: Vec<usize>,
    cosmetic_exceptions: Vec<CosmeticRule>,
    stats: EngineStats,
}

impl FilterEngine {
    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    pub fn is_allowlisted(&self, host: &str, source_host: Option<&str>) -> bool {
        if self.host_in_allowlist(host) {
            return true;
        }
        if let Some(src) = source_host
            && self.host_in_allowlist(src) {
                return true;
            }
        false
    }

    fn host_in_allowlist(&self, host: &str) -> bool {
        if self.allowlist_domains.is_empty() {
            return false;
        }
        for anc in host_ancestors(host) {
            if self.allowlist_domains.contains(anc) {
                return true;
            }
        }
        false
    }

    /// Fast domain-only check for DNS sinkholing and HTTPS SNI filtering.
    pub fn check_domain(&self, raw_host: &str) -> Option<MatchedRule> {
        let host = normalize_host(raw_host);
        if host.is_empty() || self.host_in_allowlist(&host) {
            return None;
        }

        let synthetic_url = format!("https://{host}/");
        let ctx = RequestContext::new(synthetic_url, &host, None, ResourceType::Document);

        // Check `$document` / domain exception rules first
        let exc = self.find_matching_exception(&ctx, false);
        if exc.is_some() {
            // Still allow `$important` blocking rules to override normal exceptions
            if let Some(imp) = self.find_important_block(&ctx) {
                return Some(imp);
            }
            return None;
        }

        // Fast pure-domain suffix walk
        for anc in host_ancestors(&host) {
            if let Some((raw, list)) = self.pure_domains.get(anc) {
                return Some(MatchedRule {
                    raw: raw.clone(),
                    filter_list: list.clone(),
                    important: false,
                    empty: false,
                });
            }
        }

        // Check domain-anchored network rules that have no path suffix and no third-party/page-domain restriction
        for anc in host_ancestors(&host) {
            if let Some(indices) = self.blocking_index.by_domain.get(anc) {
                for &idx in indices {
                    let rule = &self.blocking_rules[idx];
                    if matches!(
                        rule.matcher,
                        PatternMatcher::DomainAnchor {
                            suffix_wildcard: None,
                            ..
                        }
                    ) && rule.party == PartyConstraint::Any
                        && rule.domains.is_empty()
                        && (rule.include_types == 0
                            || (rule.include_types & ResourceType::Document.bit()) != 0)
                        && (rule.exclude_types & ResourceType::Document.bit()) == 0
                    {
                        return Some(MatchedRule {
                            raw: rule.raw.clone(),
                            filter_list: rule.filter_list.clone(),
                            important: rule.important,
                            empty: rule.empty,
                        });
                    }
                }
            }
        }

        None
    }

    /// Evaluates a full HTTP/HTTPS network request against blocking and exception rules.
    pub fn check_network(&self, ctx: &RequestContext) -> NetworkDecision {
        if self.is_allowlisted(&ctx.host, ctx.source_host.as_deref()) {
            return NetworkDecision::Allowed {
                exception: Some(MatchedRule {
                    raw: format!("@@||{}^$document", ctx.source_host.as_deref().unwrap_or(&ctx.host)),
                    filter_list: "Allowlist".to_string(),
                    important: false,
                    empty: false,
                }),
            };
        }

        // Check document-level exception for the page source host
        if let Some(src) = &ctx.source_host {
            let doc_ctx = RequestContext::new(format!("https://{src}/"), src, None, ResourceType::Document);
            if let Some(doc_exc) = self.find_matching_exception(&doc_ctx, true) {
                return NetworkDecision::Allowed {
                    exception: Some(doc_exc),
                };
            }
        }

        // 1. Check `$important` blocking rules (these override non-important exceptions!)
        if let Some(imp) = self.find_important_block(ctx) {
            return NetworkDecision::Blocked { rule: imp };
        }

        // 2. Check normal blocking candidates
        let blocked_candidate = self.find_normal_block(ctx);
        let Some(blocked_rule) = blocked_candidate else {
            return NetworkDecision::Allowed { exception: None };
        };

        // 3. Check if an exception rule (`@@...`) whitelists this request
        if let Some(exc) = self.find_matching_exception(ctx, false) {
            return NetworkDecision::Allowed {
                exception: Some(exc),
            };
        }

        NetworkDecision::Blocked {
            rule: blocked_rule,
        }
    }

    fn find_important_block(&self, ctx: &RequestContext) -> Option<MatchedRule> {
        let url_lower = ctx.url.to_ascii_lowercase();
        let candidates = self.blocking_index.collect_candidates(&ctx.host, &url_lower);
        for idx in candidates {
            let rule = &self.blocking_rules[idx];
            if rule.important && rule_matches(rule, ctx, &url_lower) {
                return Some(MatchedRule {
                    raw: rule.raw.clone(),
                    filter_list: rule.filter_list.clone(),
                    important: true,
                    empty: rule.empty,
                });
            }
        }
        None
    }

    fn find_normal_block(&self, ctx: &RequestContext) -> Option<MatchedRule> {
        // Pure domain table first (O(labels))
        for anc in host_ancestors(&ctx.host) {
            if let Some((raw, list)) = self.pure_domains.get(anc) {
                return Some(MatchedRule {
                    raw: raw.clone(),
                    filter_list: list.clone(),
                    important: false,
                    empty: false,
                });
            }
        }

        let url_lower = ctx.url.to_ascii_lowercase();
        let candidates = self.blocking_index.collect_candidates(&ctx.host, &url_lower);
        for idx in candidates {
            let rule = &self.blocking_rules[idx];
            if !rule.important && rule_matches(rule, ctx, &url_lower) {
                return Some(MatchedRule {
                    raw: rule.raw.clone(),
                    filter_list: rule.filter_list.clone(),
                    important: false,
                    empty: rule.empty,
                });
            }
        }
        None
    }

    fn find_matching_exception(
        &self,
        ctx: &RequestContext,
        document_only: bool,
    ) -> Option<MatchedRule> {
        let url_lower = ctx.url.to_ascii_lowercase();
        let candidates = self.exception_index.collect_candidates(&ctx.host, &url_lower);
        for idx in candidates {
            let rule = &self.exception_rules[idx];
            if document_only && !rule.document_exception {
                continue;
            }
            if !document_only
                && (rule.elemhide_exception || rule.generichide_exception || rule.stealth_exception)
                && !rule.document_exception
            {
                continue;
            }
            if rule_matches(rule, ctx, &url_lower) {
                return Some(MatchedRule {
                    raw: rule.raw.clone(),
                    filter_list: rule.filter_list.clone(),
                    important: rule.important,
                    empty: false,
                });
            }
        }
        None
    }

    /// Cleans tracking query parameters using matching `$removeparam` rules + optional Stealth Mode.
    pub fn clean_url(
        &self,
        ctx: &RequestContext,
        stealth_strip_builtin: bool,
    ) -> Option<(String, Vec<String>)> {
        if !ctx.url.contains('?') || self.is_allowlisted(&ctx.host, ctx.source_host.as_deref()) {
            return None;
        }
        let url_lower = ctx.url.to_ascii_lowercase();
        let mut specs = Vec::new();
        for rule in &self.removeparam_rules {
            if rule_matches(rule, ctx, &url_lower)
                && let Some(spec) = &rule.removeparam {
                    specs.push(spec);
                }
        }
        if specs.is_empty() && !stealth_strip_builtin {
            return None;
        }
        strip_url_params(&ctx.url, &specs, stealth_strip_builtin)
    }

    /// Computes cosmetic hiding selectors, CSS injections, and scriptlets for an HTML page.
    pub fn cosmetic_for_host(&self, raw_host: &str, url: &str) -> CosmeticResult {
        let host = normalize_host(raw_host);
        if host.is_empty() || self.host_in_allowlist(&host) {
            return CosmeticResult {
                elemhide_disabled: true,
                ..Default::default()
            };
        }

        let doc_ctx = RequestContext::new(url, &host, None, ResourceType::Document);
        let url_lower = doc_ctx.url.to_ascii_lowercase();
        let exc_candidates = self.exception_index.collect_candidates(&host, &url_lower);

        let mut elemhide_disabled = false;
        let mut generichide_disabled = false;
        for idx in exc_candidates {
            let rule = &self.exception_rules[idx];
            if (rule.document_exception || rule.elemhide_exception)
                && rule_matches(rule, &doc_ctx, &url_lower)
            {
                elemhide_disabled = true;
                break;
            }
            if rule.generichide_exception && rule_matches(rule, &doc_ctx, &url_lower) {
                generichide_disabled = true;
            }
        }

        if elemhide_disabled {
            return CosmeticResult {
                elemhide_disabled: true,
                generichide_disabled,
                ..Default::default()
            };
        }

        // Gather matching cosmetic exceptions (`#@#`, `#@$#`, `#@%#`)
        let mut excluded_selectors: HashSet<&str> = HashSet::new();
        let mut excluded_css: HashSet<&str> = HashSet::new();
        let mut excluded_scriptlets: HashSet<&str> = HashSet::new();
        for exc in &self.cosmetic_exceptions {
            if domain_constraints_match(&exc.domains, &host) {
                match &exc.kind {
                    CosmeticKind::HideSelector(s) => {
                        excluded_selectors.insert(s.as_str());
                    }
                    CosmeticKind::CssInjection(c) => {
                        excluded_css.insert(c.as_str());
                    }
                    CosmeticKind::Scriptlet(sc) => {
                        excluded_scriptlets.insert(sc.name.as_str());
                    }
                }
            }
        }

        let mut hide_selectors = Vec::new();
        let mut seen_sel: HashSet<String> = HashSet::new();
        let mut css_injections = Vec::new();
        let mut scriptlets = Vec::new();

        if !generichide_disabled {
            // Cap generic rules injected per page to avoid bloating HTML payloads while covering key elements
            for sel in self.generic_hide.iter().take(500) {
                if !excluded_selectors.contains(sel.as_str()) && seen_sel.insert(sel.clone()) {
                    hide_selectors.push(sel.clone());
                }
            }
            for css in &self.generic_css {
                if !excluded_css.contains(css.as_str()) {
                    css_injections.push(css.clone());
                }
            }
            for sc in &self.generic_scriptlets {
                if !excluded_scriptlets.contains(sc.name.as_str()) {
                    scriptlets.push(sc.clone());
                }
            }
        }

        // Domain-specific cosmetic rules
        let mut candidate_indices = Vec::new();
        for anc in host_ancestors(&host) {
            if let Some(list) = self.domain_cosmetic.get(anc) {
                candidate_indices.extend_from_slice(list);
            }
        }
        candidate_indices.extend_from_slice(&self.conditional_cosmetic);

        for idx in candidate_indices {
            let rule = &self.cosmetic_active[idx];
            if !domain_constraints_match(&rule.domains, &host) {
                continue;
            }
            match &rule.kind {
                CosmeticKind::HideSelector(s) => {
                    if !excluded_selectors.contains(s.as_str()) && seen_sel.insert(s.clone()) {
                        hide_selectors.push(s.clone());
                    }
                }
                CosmeticKind::CssInjection(c) => {
                    if !excluded_css.contains(c.as_str()) {
                        css_injections.push(c.clone());
                    }
                }
                CosmeticKind::Scriptlet(sc) => {
                    if !excluded_scriptlets.contains(sc.name.as_str()) {
                        scriptlets.push(sc.clone());
                    }
                }
            }
        }

        CosmeticResult {
            hide_selectors,
            css_injections,
            scriptlets,
            elemhide_disabled: false,
            generichide_disabled,
        }
    }

    /// Runs a full diagnostic evaluation of a URL (used by GUI Rule Tester & CLI).
    pub fn test_url(
        &self,
        url: &str,
        page_host: Option<&str>,
        resource_type: ResourceType,
        stealth_strip: bool,
    ) -> TestReport {
        let host = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(normalize_host))
            .unwrap_or_else(|| normalize_host(url));

        let ctx = RequestContext::new(url, &host, page_host, resource_type);
        let decision = self.check_network(&ctx);
        let (cleaned_url, stripped_params) = match self.clean_url(&ctx, stealth_strip) {
            Some((u, params)) => (Some(u), params),
            None => (None, Vec::new()),
        };
        let cosmetic = if resource_type == ResourceType::Document {
            self.cosmetic_for_host(&host, url)
        } else {
            CosmeticResult::default()
        };

        TestReport {
            decision,
            cleaned_url,
            stripped_params,
            cosmetic,
        }
    }
}

fn rule_matches(rule: &NetworkRule, ctx: &RequestContext, url_lower: &str) -> bool {
    // 1. Resource type constraints
    let rbit = ctx.resource_type.bit();
    if rule.include_types != 0 && (rule.include_types & rbit) == 0 {
        return false;
    }
    if (rule.exclude_types & rbit) != 0 {
        return false;
    }

    // 2. Party constraints
    match rule.party {
        PartyConstraint::Any => {}
        PartyConstraint::ThirdPartyOnly if !ctx.is_third_party => return false,
        PartyConstraint::FirstPartyOnly if ctx.is_third_party => return false,
        _ => {}
    }

    // 3. Page/source domain constraints (`$domain=...`)
    if !rule.domains.is_empty() {
        let eval_host = ctx.source_host.as_deref().unwrap_or(&ctx.host);
        if !domain_constraints_match(&rule.domains, eval_host) {
            return false;
        }
    }

    // 4. URL pattern matching
    match &rule.matcher {
        PatternMatcher::DomainAnchor {
            domain,
            suffix_wildcard,
            match_case,
        } => {
            if !domain_matches(&ctx.host, domain) {
                return false;
            }
            let Some(suffix) = suffix_wildcard else {
                return true;
            };
            let target = if *match_case {
                ctx.url.as_str()
            } else {
                url_lower
            };
            // Find the matched domain inside URL authority and test the suffix after it
            let after_scheme = target.find("://").map(|i| i + 3).unwrap_or(0);
            let search_slice = &target[after_scheme..];
            if let Some(pos) = search_slice.find(domain.as_str()) {
                let tail = &search_slice[pos + domain.len()..];
                abp_wildcard_match(suffix, tail, true)
            } else {
                false
            }
        }
        PatternMatcher::UrlPrefix {
            pattern,
            match_case,
        } => {
            let target = if *match_case {
                ctx.url.as_str()
            } else {
                url_lower
            };
            abp_wildcard_match(pattern, target, true)
        }
        PatternMatcher::Wildcard {
            pattern,
            match_case,
        } => {
            let target = if *match_case {
                ctx.url.as_str()
            } else {
                url_lower
            };
            abp_wildcard_match(pattern, target, false)
        }
        PatternMatcher::Regex(re) => re.is_match(&ctx.url),
    }
}

fn domain_constraints_match(constraints: &DomainConstraints, host: &str) -> bool {
    if constraints
        .exclude
        .iter()
        .any(|d| domain_matches(host, d))
    {
        return false;
    }
    if constraints.include.is_empty() {
        return true;
    }
    constraints
        .include
        .iter()
        .any(|d| domain_matches(host, d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::starter::BUILTIN_STARTER_RULES;

    #[test]
    fn easyprivacy_and_adguard_network_rules_work() {
        let rules = r#"
! EasyPrivacy / AdGuard test suite
||doubleclick.net^
||tracker.example.com/pixel.js$script,third-party
||cdn.metrics.io^$domain=news.com|~admin.news.com
@@||safe.doubleclick.net^
||force-block.net^$important
@@||force-block.net^
||canceled.ad^
||canceled.ad^$badfilter
0.0.0.0 telemetry.hosts.test
||shop.example/go$removeparam=ref_code
"#;
        let mut builder = FilterEngineBuilder::new();
        builder.add_filter_list("TestList", rules);
        let engine = builder.build();

        // Pure domain block
        let r1 = engine.check_network(&RequestContext::new(
            "https://ads.doubleclick.net/banner.js",
            "ads.doubleclick.net",
            Some("news.com"),
            ResourceType::Script,
        ));
        assert!(r1.is_blocked());

        // Exception rule overrides normal block
        let r2 = engine.check_network(&RequestContext::new(
            "https://safe.doubleclick.net/ok.js",
            "safe.doubleclick.net",
            Some("news.com"),
            ResourceType::Script,
        ));
        assert!(!r2.is_blocked());

        // $important overrides exception
        let r3 = engine.check_network(&RequestContext::new(
            "https://force-block.net/a.js",
            "force-block.net",
            Some("news.com"),
            ResourceType::Script,
        ));
        assert!(r3.is_blocked());

        // $badfilter cancels rule
        let r4 = engine.check_network(&RequestContext::new(
            "https://canceled.ad/a.js",
            "canceled.ad",
            Some("news.com"),
            ResourceType::Script,
        ));
        assert!(!r4.is_blocked());

        // Third-party + script constraint
        let r5_3p = engine.check_network(&RequestContext::new(
            "https://tracker.example.com/pixel.js",
            "tracker.example.com",
            Some("other.org"),
            ResourceType::Script,
        ));
        assert!(r5_3p.is_blocked());

        let r5_1p = engine.check_network(&RequestContext::new(
            "https://tracker.example.com/pixel.js",
            "tracker.example.com",
            Some("example.com"),
            ResourceType::Script,
        ));
        assert!(!r5_1p.is_blocked());

        // $domain=news.com|~admin.news.com
        let r6_hit = engine.check_network(&RequestContext::new(
            "https://cdn.metrics.io/m.js",
            "cdn.metrics.io",
            Some("www.news.com"),
            ResourceType::Script,
        ));
        assert!(r6_hit.is_blocked());

        let r6_excluded = engine.check_network(&RequestContext::new(
            "https://cdn.metrics.io/m.js",
            "cdn.metrics.io",
            Some("admin.news.com"),
            ResourceType::Script,
        ));
        assert!(!r6_excluded.is_blocked());

        // Hosts rule check_domain (DNS / SNI)
        assert!(engine.check_domain("sub.telemetry.hosts.test").is_some());

        // $removeparam
        let ctx_rp = RequestContext::new(
            "https://shop.example/go?item=5&ref_code=xyz",
            "shop.example",
            Some("shop.example"),
            ResourceType::Document,
        );
        let (cleaned, removed) = engine.clean_url(&ctx_rp, false).expect("should clean");
        assert_eq!(cleaned, "https://shop.example/go?item=5");
        assert_eq!(removed, vec!["ref_code"]);
    }

    #[test]
    fn cosmetic_hiding_exceptions_and_scriptlets_work() {
        let rules = r#"
##.global-ad
example.com##.site-promo
example.com#@#.global-ad
example.com#$#body { overflow: auto !important; }
example.com#%#//scriptlet('set-constant', 'adsEnabled', 'false')
clean.org##+js(abort-on-property-read, adBlockDetected)
@@||whitelisted.org^$elemhide
"#;
        let mut b = FilterEngineBuilder::new();
        b.add_filter_list("CosmeticTest", rules);
        let engine = b.build();

        let ex = engine.cosmetic_for_host("www.example.com", "https://www.example.com/");
        assert!(!ex.hide_selectors.contains(&".global-ad".to_string()));
        assert!(ex.hide_selectors.contains(&".site-promo".to_string()));
        assert_eq!(ex.css_injections.len(), 1);
        assert_eq!(ex.scriptlets.len(), 1);
        assert_eq!(ex.scriptlets[0].name, "set-constant");

        let clean = engine.cosmetic_for_host("clean.org", "https://clean.org/");
        assert!(clean.hide_selectors.contains(&".global-ad".to_string()));
        assert_eq!(clean.scriptlets[0].name, "abort-on-property-read");

        let wl = engine.cosmetic_for_host("whitelisted.org", "https://whitelisted.org/");
        assert!(wl.elemhide_disabled);
        assert!(wl.is_empty());
    }

    #[test]
    fn starter_ruleset_loads_and_blocks_major_trackers() {
        let mut b = FilterEngineBuilder::new();
        let count = b.add_filter_list("Starter", BUILTIN_STARTER_RULES);
        assert!(count > 100);
        let engine = b.build();

        let report = engine.test_url(
            "https://www.google-analytics.com/analytics.js",
            Some("example.org"),
            ResourceType::Script,
            true,
        );
        assert!(report.decision.is_blocked());

        let clean_report = engine.test_url(
            "https://example.org/news?id=10&fbclid=abc123&utm_medium=social",
            Some("example.org"),
            ResourceType::Document,
            true,
        );
        assert!(!clean_report.decision.is_blocked());
        assert_eq!(
            clean_report.cleaned_url.as_deref(),
            Some("https://example.org/news?id=10")
        );
    }
}
