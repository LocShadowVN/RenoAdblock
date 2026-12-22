use crate::domain::{domain_matches, host_ancestors, normalize_host};
use crate::parser::{
    abp_wildcard_match, parse_filter_line, CosmeticKind, CosmeticRule, DomainConstraints,
    NetworkRule, ParsedRule, PartyConstraint, PatternMatcher,
};
use crate::removeparam::strip_url_params;
use crate::types::{
    CosmeticResult, HtmlFilterAction, HtmlFilterSpec, MatchedRule, NetworkDecision, ReplaceAction,
    RequestContext, ResourceType, ResponseDirectives, ScriptletCall,
};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Default)]
pub struct EngineStats {
    pub total_rules: usize,
    pub pure_domain_blocks: usize,
    pub network_rules: usize,
    pub exception_rules: usize,
    pub removeparam_rules: usize,
    pub response_modifier_rules: usize,
    pub cosmetic_rules: usize,
    pub per_list_counts: HashMap<String, usize>,
}

#[derive(Debug, Clone)]
pub struct TestReport {
    pub decision: NetworkDecision,
    pub cleaned_url: Option<String>,
    pub stripped_params: Vec<String>,
    pub cosmetic: CosmeticResult,
    pub response_directives: ResponseDirectives,
}

#[derive(Default)]
pub struct FilterEngineBuilder {
    list_names: Vec<String>,
    list_name_ids: HashMap<String, u16>,
    pure_domains: HashMap<String, u16>,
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
        let list_id = if let Some(&id) = self.list_name_ids.get(list_name) {
            id
        } else {
            let id = u16::try_from(self.list_names.len()).unwrap_or(u16::MAX);
            if usize::from(id) == self.list_names.len() {
                self.list_names.push(list_name.to_string());
                self.list_name_ids.insert(list_name.to_string(), id);
            }
            id
        };
        let mut added = 0usize;
        for line in content.lines() {
            if let Some(parsed) = parse_filter_line(line, list_name) {
                added += 1;
                match parsed {
                    ParsedRule::PureDomainBlock { domain, .. } => {
                        self.pure_domains.entry(domain).or_insert(list_id);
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
        let mut csp_rules = Vec::new();
        let mut replace_rules = Vec::new();
        let mut responseheader_rules = Vec::new();

        for mut rule in self.network_rules {
            if rule.is_badfilter {
                continue;
            }
            if !rule.is_exception && badfilter_keys.contains(&rule.canonical_key) {
                continue;
            }
            rule.canonical_key.clear();
            rule.canonical_key.shrink_to_fit();
            if rule.csp.is_some() {
                if rule.is_exception {
                    exception_rules.push(rule);
                } else {
                    csp_rules.push(rule);
                }
            } else if rule.replace.is_some() {
                if rule.is_exception {
                    exception_rules.push(rule);
                } else {
                    replace_rules.push(rule);
                }
            } else if rule.responseheader.is_some() {
                if rule.is_exception {
                    exception_rules.push(rule);
                } else {
                    responseheader_rules.push(rule);
                }
            } else if rule.removeparam.is_some() && !rule.is_exception {
                removeparam_rules.push(rule);
            } else if rule.is_exception {
                exception_rules.push(rule);
            } else {
                blocking_rules.push(rule);
            }
        }

        let blocking_index = RuleIndex::build(&blocking_rules);
        let exception_index = RuleIndex::build(&exception_rules);
        let csp_index = RuleIndex::build(&csp_rules);
        let replace_index = RuleIndex::build(&replace_rules);
        let responseheader_index = RuleIndex::build(&responseheader_rules);

        let mut generic_hide: Vec<String> = Vec::new();
        let mut generic_hide_set: HashSet<String> = HashSet::new();
        let mut generic_css: Vec<String> = Vec::new();
        let mut generic_procedural: Vec<String> = Vec::new();
        let mut generic_scriptlets: Vec<ScriptletCall> = Vec::new();
        let mut generic_html_rules: Vec<HtmlFilterAction> = Vec::new();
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
                    CosmeticKind::Procedural(proc_sel) => generic_procedural.push(proc_sel.clone()),
                    CosmeticKind::Scriptlet(sc) => generic_scriptlets.push(sc.clone()),
                    CosmeticKind::HtmlFilter(spec) => generic_html_rules.push(HtmlFilterAction {
                        spec: spec.clone(),
                        raw: rule.raw.clone(),
                        filter_list: rule.filter_list.clone(),
                    }),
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

        let response_modifier_rules =
            csp_rules.len() + replace_rules.len() + responseheader_rules.len();
        let cosmetic_total = generic_hide.len()
            + generic_css.len()
            + generic_procedural.len()
            + generic_scriptlets.len()
            + generic_html_rules.len()
            + cosmetic_active.len();
        let total_rules = pure_domains.len()
            + blocking_rules.len()
            + exception_rules.len()
            + removeparam_rules.len()
            + response_modifier_rules
            + cosmetic_total;

        let stats = EngineStats {
            total_rules,
            pure_domain_blocks: pure_domains.len(),
            network_rules: blocking_rules.len(),
            exception_rules: exception_rules.len(),
            removeparam_rules: removeparam_rules.len(),
            response_modifier_rules,
            cosmetic_rules: cosmetic_total,
            per_list_counts: self.per_list_counts,
        };

        FilterEngine {
            list_names: self.list_names,
            pure_domains,
            blocking_rules,
            blocking_index,
            exception_rules,
            exception_index,
            removeparam_rules,
            csp_rules,
            csp_index,
            replace_rules,
            replace_index,
            responseheader_rules,
            responseheader_index,
            allowlist_domains: self.allowlist_domains,
            generic_hide,
            generic_css,
            generic_procedural,
            generic_scriptlets,
            generic_html_rules,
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
                && let Some(list) = self.by_token.get(token)
            {
                out.extend_from_slice(list);
            }
        }
        out.extend_from_slice(&self.fallback);
        out
    }
}

pub struct FilterEngine {
    list_names: Vec<String>,
    pure_domains: HashMap<String, u16>,
    blocking_rules: Vec<NetworkRule>,
    blocking_index: RuleIndex,
    exception_rules: Vec<NetworkRule>,
    exception_index: RuleIndex,
    removeparam_rules: Vec<NetworkRule>,
    csp_rules: Vec<NetworkRule>,
    csp_index: RuleIndex,
    replace_rules: Vec<NetworkRule>,
    replace_index: RuleIndex,
    responseheader_rules: Vec<NetworkRule>,
    responseheader_index: RuleIndex,
    allowlist_domains: HashSet<String>,
    generic_hide: Vec<String>,
    generic_css: Vec<String>,
    generic_procedural: Vec<String>,
    generic_scriptlets: Vec<ScriptletCall>,
    generic_html_rules: Vec<HtmlFilterAction>,
    cosmetic_active: Vec<CosmeticRule>,
    domain_cosmetic: HashMap<String, Vec<usize>>,
    conditional_cosmetic: Vec<usize>,
    cosmetic_exceptions: Vec<CosmeticRule>,
    stats: EngineStats,
}

impl std::fmt::Debug for FilterEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FilterEngine")
            .field("total_rules", &self.stats.total_rules)
            .field("cosmetic_rules", &self.stats.cosmetic_rules)
            .finish()
    }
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
            && self.host_in_allowlist(src)
        {
            return true;
        }
        false
    }

    /// Returns `true` if `raw_host` has any domain-anchored `$redirect` surrogate rule or
    /// network exception rule that should be evaluated inside HTTPS MITM rather than fast-blocked at CONNECT.
    pub fn has_mitm_override_for_host(&self, raw_host: &str) -> bool {
        let host = normalize_host(raw_host);
        if host.is_empty() {
            return false;
        }
        for anc in host_ancestors(&host) {
            if let Some(indices) = self.blocking_index.by_domain.get(anc)
                && indices.iter().any(|&i| self.blocking_rules[i].redirect.is_some())
            {
                return true;
            }
            if let Some(indices) = self.exception_index.by_domain.get(anc)
                && indices.iter().any(|&i| {
                    let r = &self.exception_rules[i];
                    !r.elemhide_exception && !r.generichide_exception
                })
            {
                return true;
            }
        }
        false
    }

    /// Returns `true` if Stealth Mode should be bypassed for this request (allowlist, `$document`, or `$stealth` exception).
    pub fn is_stealth_disabled(&self, ctx: &RequestContext) -> bool {
        if self.is_allowlisted(&ctx.host, ctx.source_host.as_deref()) {
            return true;
        }
        let url_lower = ctx.url.to_ascii_lowercase();
        for idx in self.exception_index.collect_candidates(&ctx.host, &url_lower) {
            let rule = &self.exception_rules[idx];
            if (rule.document_exception || rule.stealth_exception)
                && rule_matches(rule, ctx, &url_lower)
            {
                return true;
            }
        }
        if let Some(src) = &ctx.source_host {
            let doc_ctx =
                RequestContext::new(format!("https://{src}/"), src, None, ResourceType::Document);
            let doc_lower = doc_ctx.url.to_ascii_lowercase();
            for idx in self.exception_index.collect_candidates(src, &doc_lower) {
                let rule = &self.exception_rules[idx];
                if (rule.document_exception || rule.stealth_exception)
                    && rule_matches(rule, &doc_ctx, &doc_lower)
                {
                    return true;
                }
            }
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
    /// Does NOT pre-block hosts that have `$redirect` surrogate rules so MITM can serve safe stubs.
    pub fn check_domain(&self, raw_host: &str) -> Option<MatchedRule> {
        let host = normalize_host(raw_host);
        if host.is_empty() || self.host_in_allowlist(&host) {
            return None;
        }

        // If any `$redirect` surrogate rule targets this host, let HTTPS MITM handle it cleanly
        for anc in host_ancestors(&host) {
            if let Some(indices) = self.blocking_index.by_domain.get(anc)
                && indices
                    .iter()
                    .any(|&idx| self.blocking_rules[idx].redirect.is_some())
            {
                return None;
            }
        }

        let synthetic_url = format!("https://{host}/");
        let ctx = RequestContext::new(synthetic_url, &host, None, ResourceType::Document);

        let exc = self.find_matching_exception(&ctx, false);
        if exc.is_some() {
            if let Some(imp) = self.find_important_block(&ctx) {
                return Some(imp);
            }
            return None;
        }

        for anc in host_ancestors(&host) {
            if let Some(&list_id) = self.pure_domains.get(anc) {
                return Some(MatchedRule {
                    raw: format!("||{anc}^"),
                    filter_list: self
                        .list_names
                        .get(usize::from(list_id))
                        .cloned()
                        .unwrap_or_default(),
                    important: false,
                    empty: false,
                    redirect: None,
                });
            }
        }

        for anc in host_ancestors(&host) {
            if let Some(indices) = self.blocking_index.by_domain.get(anc) {
                for &idx in indices {
                    let rule = &self.blocking_rules[idx];
                    if rule.redirect.is_none()
                        && matches!(
                            rule.matcher,
                            PatternMatcher::DomainAnchor {
                                suffix_wildcard: None,
                                ..
                            }
                        )
                        && rule.party == PartyConstraint::Any
                        && rule.domains.is_empty()
                        && rule.denyallow.is_empty()
                        && rule.methods.is_empty()
                        && (rule.include_types == 0
                            || (rule.include_types & ResourceType::Document.bit()) != 0)
                        && (rule.exclude_types & ResourceType::Document.bit()) == 0
                    {
                        return Some(MatchedRule {
                            raw: rule.raw.clone(),
                            filter_list: rule.filter_list.clone(),
                            important: rule.important,
                            empty: rule.empty,
                            redirect: None,
                        });
                    }
                }
            }
        }

        None
    }

    /// Evaluates an HTTP/HTTPS network request against blocking, `$redirect`, and exception rules.
    pub fn check_network(&self, ctx: &RequestContext) -> NetworkDecision {
        if self.is_allowlisted(&ctx.host, ctx.source_host.as_deref()) {
            return NetworkDecision::Allowed {
                exception: Some(MatchedRule {
                    raw: format!(
                        "@@||{}^$document",
                        ctx.source_host.as_deref().unwrap_or(&ctx.host)
                    ),
                    filter_list: "Allowlist".to_string(),
                    important: false,
                    empty: false,
                    redirect: None,
                }),
            };
        }

        if let Some(src) = &ctx.source_host {
            let doc_ctx =
                RequestContext::new(format!("https://{src}/"), src, None, ResourceType::Document);
            if let Some(doc_exc) = self.find_matching_exception(&doc_ctx, true) {
                return NetworkDecision::Allowed {
                    exception: Some(doc_exc),
                };
            }
        }

        // 1. `$important` blocking / redirect rules override normal exceptions
        if let Some(imp) = self.find_important_block(ctx) {
            return decision_from_rule(imp);
        }

        // 2. Normal blocking / redirect rules (prefer specific `$redirect` over generic domain block!)
        let Some(blocked_rule) = self.find_normal_block(ctx) else {
            return NetworkDecision::Allowed { exception: None };
        };

        // 3. Exception rules (`@@...`)
        if let Some(exc) = self.find_matching_exception(ctx, false) {
            return NetworkDecision::Allowed {
                exception: Some(exc),
            };
        }

        decision_from_rule(blocked_rule)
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
                    redirect: rule.redirect.clone(),
                });
            }
        }
        None
    }

    fn find_normal_block(&self, ctx: &RequestContext) -> Option<MatchedRule> {
        let url_lower = ctx.url.to_ascii_lowercase();
        let candidates = self.blocking_index.collect_candidates(&ctx.host, &url_lower);

        // Prefer `$redirect` surrogate rules first so anti-adblock scripts get clean mock surrogates
        // even when the parent domain is also listed in `pure_domains`.
        let mut normal_match: Option<MatchedRule> = None;
        for &idx in &candidates {
            let rule = &self.blocking_rules[idx];
            if !rule.important && rule_matches(rule, ctx, &url_lower) {
                let matched = MatchedRule {
                    raw: rule.raw.clone(),
                    filter_list: rule.filter_list.clone(),
                    important: false,
                    empty: rule.empty,
                    redirect: rule.redirect.clone(),
                };
                if matched.redirect.is_some() {
                    return Some(matched);
                }
                if normal_match.is_none() {
                    normal_match = Some(matched);
                }
            }
        }

        for anc in host_ancestors(&ctx.host) {
            if let Some(&list_id) = self.pure_domains.get(anc) {
                return Some(MatchedRule {
                    raw: format!("||{anc}^"),
                    filter_list: self
                        .list_names
                        .get(usize::from(list_id))
                        .cloned()
                        .unwrap_or_default(),
                    important: false,
                    empty: false,
                    redirect: None,
                });
            }
        }

        normal_match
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
                && (rule.elemhide_exception
                    || rule.generichide_exception
                    || rule.stealth_exception
                    || rule.csp.is_some()
                    || rule.replace.is_some()
                    || rule.responseheader.is_some())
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
                    redirect: None,
                });
            }
        }
        None
    }

    /// Computes `$csp`, `$responseheader`, and `$replace` response modifications for an allowed request.
    pub fn response_directives(&self, ctx: &RequestContext) -> ResponseDirectives {
        if self.is_allowlisted(&ctx.host, ctx.source_host.as_deref()) {
            return ResponseDirectives::default();
        }
        let url_lower = ctx.url.to_ascii_lowercase();
        let exc_candidates = self.exception_index.collect_candidates(&ctx.host, &url_lower);

        let mut csp_disabled_all = false;
        let mut csp_disabled_policies: HashSet<&str> = HashSet::new();
        let mut replace_disabled_all = false;
        let mut responseheader_disabled: HashSet<&str> = HashSet::new();

        for idx in exc_candidates {
            let rule = &self.exception_rules[idx];
            if !rule_matches(rule, ctx, &url_lower) {
                continue;
            }
            if rule.document_exception {
                return ResponseDirectives::default();
            }
            if let Some(c) = &rule.csp {
                if c.is_empty() {
                    csp_disabled_all = true;
                } else {
                    csp_disabled_policies.insert(c.as_str());
                }
            }
            if rule.replace.is_some() {
                replace_disabled_all = true;
            }
            if let Some(rh) = &rule.responseheader {
                responseheader_disabled.insert(rh.as_str());
            }
        }

        let mut out = ResponseDirectives::default();

        if !csp_disabled_all {
            let mut seen_csp = HashSet::new();
            for idx in self.csp_index.collect_candidates(&ctx.host, &url_lower) {
                let rule = &self.csp_rules[idx];
                if let Some(pol) = &rule.csp
                    && !csp_disabled_policies.contains(pol.as_str())
                    && rule_matches(rule, ctx, &url_lower)
                    && seen_csp.insert(pol.clone())
                {
                    out.csp_policies
                        .push((pol.clone(), rule.filter_list.clone()));
                }
            }
        }

        let mut seen_hdr = HashSet::new();
        for idx in self
            .responseheader_index
            .collect_candidates(&ctx.host, &url_lower)
        {
            let rule = &self.responseheader_rules[idx];
            if let Some(hdr) = &rule.responseheader
                && !responseheader_disabled.contains(hdr.as_str())
                && rule_matches(rule, ctx, &url_lower)
                && seen_hdr.insert(hdr.clone())
            {
                out.strip_headers.push(hdr.clone());
            }
        }

        if !replace_disabled_all {
            for idx in self.replace_index.collect_candidates(&ctx.host, &url_lower) {
                let rule = &self.replace_rules[idx];
                if let Some(spec) = &rule.replace
                    && rule_matches(rule, ctx, &url_lower)
                {
                    out.replace_actions.push(ReplaceAction {
                        regex: spec.regex.clone(),
                        replacement: spec.replacement.clone(),
                        raw: rule.raw.clone(),
                        filter_list: rule.filter_list.clone(),
                    });
                }
            }
        }

        out
    }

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
                && let Some(spec) = &rule.removeparam
            {
                specs.push(spec);
            }
        }
        if specs.is_empty() && !stealth_strip_builtin {
            return None;
        }
        strip_url_params(&ctx.url, &specs, stealth_strip_builtin)
    }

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

        let mut excluded_selectors: HashSet<&str> = HashSet::new();
        let mut excluded_css: HashSet<&str> = HashSet::new();
        let mut excluded_procedural: HashSet<&str> = HashSet::new();
        let mut excluded_scriptlets: HashSet<&str> = HashSet::new();
        let mut excluded_html: HashSet<&HtmlFilterSpec> = HashSet::new();
        for exc in &self.cosmetic_exceptions {
            if domain_constraints_match(&exc.domains, &host) {
                match &exc.kind {
                    CosmeticKind::HideSelector(s) => {
                        excluded_selectors.insert(s.as_str());
                    }
                    CosmeticKind::CssInjection(c) => {
                        excluded_css.insert(c.as_str());
                    }
                    CosmeticKind::Procedural(p) => {
                        excluded_procedural.insert(p.as_str());
                    }
                    CosmeticKind::Scriptlet(sc) => {
                        excluded_scriptlets.insert(sc.name.as_str());
                    }
                    CosmeticKind::HtmlFilter(spec) => {
                        excluded_html.insert(spec);
                    }
                }
            }
        }

        let mut hide_selectors = Vec::new();
        let mut seen_sel: HashSet<String> = HashSet::new();
        let mut css_injections = Vec::new();
        let mut procedural_selectors = Vec::new();
        let mut scriptlets = Vec::new();
        let mut html_rules = Vec::new();

        if !generichide_disabled {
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
            for proc_sel in self.generic_procedural.iter().take(80) {
                if !excluded_procedural.contains(proc_sel.as_str()) {
                    procedural_selectors.push(proc_sel.clone());
                }
            }
            for sc in &self.generic_scriptlets {
                if !excluded_scriptlets.contains(sc.name.as_str()) {
                    scriptlets.push(sc.clone());
                }
            }
            for hr in &self.generic_html_rules {
                if !excluded_html.contains(&hr.spec) {
                    html_rules.push(hr.clone());
                }
            }
        }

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
                CosmeticKind::Procedural(p) => {
                    if !excluded_procedural.contains(p.as_str()) {
                        procedural_selectors.push(p.clone());
                    }
                }
                CosmeticKind::Scriptlet(sc) => {
                    if !excluded_scriptlets.contains(sc.name.as_str()) {
                        scriptlets.push(sc.clone());
                    }
                }
                CosmeticKind::HtmlFilter(spec) => {
                    if !excluded_html.contains(spec) {
                        html_rules.push(HtmlFilterAction {
                            spec: spec.clone(),
                            raw: rule.raw.clone(),
                            filter_list: rule.filter_list.clone(),
                        });
                    }
                }
            }
        }

        CosmeticResult {
            hide_selectors,
            css_injections,
            procedural_selectors,
            scriptlets,
            html_rules,
            elemhide_disabled: false,
            generichide_disabled,
        }
    }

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
        let response_directives = self.response_directives(&ctx);

        TestReport {
            decision,
            cleaned_url,
            stripped_params,
            cosmetic,
            response_directives,
        }
    }
}

fn decision_from_rule(rule: MatchedRule) -> NetworkDecision {
    if let Some(res) = rule.redirect.clone() {
        NetworkDecision::Redirected {
            rule,
            resource_name: res,
        }
    } else {
        NetworkDecision::Blocked { rule }
    }
}

fn rule_matches(rule: &NetworkRule, ctx: &RequestContext, url_lower: &str) -> bool {
    let rbit = ctx.resource_type.bit();
    if rule.include_types != 0 && (rule.include_types & rbit) == 0 {
        return false;
    }
    if (rule.exclude_types & rbit) != 0 {
        return false;
    }

    if !rule.methods.is_empty() && !rule.methods.matches(&ctx.method) {
        return false;
    }

    match rule.party {
        PartyConstraint::Any => {}
        PartyConstraint::ThirdPartyOnly if !ctx.is_third_party => return false,
        PartyConstraint::FirstPartyOnly if ctx.is_third_party => return false,
        _ => {}
    }

    if !rule.denyallow.is_empty()
        && rule
            .denyallow
            .iter()
            .any(|d| domain_matches(&ctx.host, d))
    {
        return false;
    }

    if !rule.domains.is_empty() {
        let eval_host = ctx.source_host.as_deref().unwrap_or(&ctx.host);
        if !domain_constraints_match(&rule.domains, eval_host) {
            return false;
        }
    }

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
    use crate::surrogates::lookup_surrogate;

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
*$third-party,domain=strict.example,denyallow=cdn.trusted.org
||api.ping.test^$method=post
"#;
        let mut builder = FilterEngineBuilder::new();
        builder.add_filter_list("TestList", rules);
        let engine = builder.build();

        assert!(engine
            .check_network(&RequestContext::new(
                "https://ads.doubleclick.net/banner.js",
                "ads.doubleclick.net",
                Some("news.com"),
                ResourceType::Script,
            ))
            .is_blocked());

        assert!(!engine
            .check_network(&RequestContext::new(
                "https://safe.doubleclick.net/ok.js",
                "safe.doubleclick.net",
                Some("news.com"),
                ResourceType::Script,
            ))
            .is_blocked());

        assert!(engine
            .check_network(&RequestContext::new(
                "https://force-block.net/a.js",
                "force-block.net",
                Some("news.com"),
                ResourceType::Script,
            ))
            .is_blocked());

        assert!(!engine
            .check_network(&RequestContext::new(
                "https://canceled.ad/a.js",
                "canceled.ad",
                Some("news.com"),
                ResourceType::Script,
            ))
            .is_blocked());

        // $denyallow allows cdn.trusted.org while blocking others
        assert!(!engine
            .check_network(&RequestContext::new(
                "https://cdn.trusted.org/app.js",
                "cdn.trusted.org",
                Some("strict.example"),
                ResourceType::Script,
            ))
            .is_blocked());
        assert!(engine
            .check_network(&RequestContext::new(
                "https://evil.tracker.net/x.js",
                "evil.tracker.net",
                Some("strict.example"),
                ResourceType::Script,
            ))
            .is_blocked());

        // $method=post
        assert!(engine
            .check_network(&RequestContext::with_method(
                "https://api.ping.test/collect",
                "api.ping.test",
                Some("news.com"),
                ResourceType::XmlHttpRequest,
                "POST",
            ))
            .is_blocked());
        assert!(!engine
            .check_network(&RequestContext::with_method(
                "https://api.ping.test/collect",
                "api.ping.test",
                Some("news.com"),
                ResourceType::XmlHttpRequest,
                "GET",
            ))
            .is_blocked());

        assert!(engine.check_domain("sub.telemetry.hosts.test").is_some());
    }

    #[test]
    fn adguard_redirect_csp_replace_responseheader_and_procedural_work() {
        let rules = r#"
||pagead2.googlesyndication.com/pagead/js/adsbygoogle.js$script,redirect=googlesyndication-adsbygoogle
||popunder.example^$csp=script-src 'self'
||news.example^$replace=/<div class="inline-ad">.*?<\/div>//i
||news.example^$responseheader=x-ad-tracker
news.example##article:has-text(Sponsored):upward(1)
"#;
        let mut b = FilterEngineBuilder::new();
        b.add_filter_list("AdGuardAdvanced", rules);
        let engine = b.build();

        // $redirect surrogate
        let dec = engine.check_network(&RequestContext::new(
            "https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js",
            "pagead2.googlesyndication.com",
            Some("news.example"),
            ResourceType::Script,
        ));
        match dec {
            NetworkDecision::Redirected { resource_name, .. } => {
                let sur = lookup_surrogate(&resource_name);
                assert_eq!(sur.canonical_name, "googlesyndication-adsbygoogle");
                assert!(std::str::from_utf8(sur.body).unwrap().contains("adsbygoogle"));
            }
            other => panic!("expected Redirected, got {other:?}"),
        }

        // $csp
        let csp_dir = engine.response_directives(&RequestContext::new(
            "https://popunder.example/",
            "popunder.example",
            None,
            ResourceType::Document,
        ));
        assert_eq!(csp_dir.csp_policies.len(), 1);
        assert_eq!(csp_dir.csp_policies[0].0, "script-src 'self'");

        // $replace + $responseheader
        let news_dir = engine.response_directives(&RequestContext::new(
            "https://news.example/story",
            "news.example",
            None,
            ResourceType::Document,
        ));
        assert_eq!(news_dir.strip_headers, vec!["x-ad-tracker".to_string()]);
        assert_eq!(news_dir.replace_actions.len(), 1);
        let replaced = news_dir.replace_actions[0]
            .regex
            .replace_all(
                "<p>Hi</p><div class=\"inline-ad\">Buy now</div>",
                news_dir.replace_actions[0].replacement.as_str(),
            );
        assert_eq!(replaced, "<p>Hi</p>");

        // Procedural ExtendedCSS
        let cos = engine.cosmetic_for_host("news.example", "https://news.example/story");
        assert_eq!(
            cos.procedural_selectors,
            vec!["article:has-text(Sponsored):upward(1)".to_string()]
        );
    }

    #[test]
    fn starter_ruleset_loads_surrogates_and_youtube_scriptlets() {
        let mut b = FilterEngineBuilder::new();
        let count = b.add_filter_list("Starter", BUILTIN_STARTER_RULES);
        assert!(count > 120);
        let engine = b.build();

        let rep = engine.test_url(
            "https://www.google-analytics.com/analytics.js",
            Some("example.org"),
            ResourceType::Script,
            true,
        );
        assert!(matches!(rep.decision, NetworkDecision::Redirected { .. }));

        let yt = engine.cosmetic_for_host("www.youtube.com", "https://www.youtube.com/watch?v=1");
        assert!(yt.scriptlets.iter().any(|s| s.name == "json-prune"));
    }

    #[test]
    fn plain_slash_paths_are_not_compiled_as_slow_regexes() {
        let rules = "/ads/banner/\n/tracking/pixel/\n/ads[0-9]+\\.js/\n";
        let mut b = FilterEngineBuilder::new();
        b.add_filter_list("EasyPrivacySample", rules);
        let engine = b.build();

        assert!(engine
            .check_network(&RequestContext::new(
                "https://site.example/ads/banner/top.png",
                "site.example",
                Some("site.example"),
                ResourceType::Image,
            ))
            .is_blocked());
        assert!(engine
            .check_network(&RequestContext::new(
                "https://site.example/ads42.js",
                "site.example",
                Some("site.example"),
                ResourceType::Script,
            ))
            .is_blocked());
        assert_eq!(engine.blocking_index.fallback.len(), 1);
    }

    #[test]
    fn html_filtering_mitm_override_stealth_exception_and_new_scriptlets_work() {
        let rules = r#"
||analytics.example^
||analytics.example/tracker.js$script,redirect=google-analytics_analytics.js
@@||trusted.example^$stealth
news.example$$script[tag-content="antiAdblock"][max-length="500"]
news.example$@$script[tag-content="allowedScript"]
news.example#%#//scriptlet('remove-node-text', 'script', 'adblockWall')
news.example#%#//scriptlet('spoof-css', '.ad-bait', 'display', 'block')
news.example#%#//scriptlet('xml-prune', 'Ad', '', '/vast.xml')
news.example#%#//scriptlet('m3u-prune', 'ad_segment', '.m3u8')
"#;
        let mut b = FilterEngineBuilder::new();
        b.add_filter_list("v1.1", rules);
        let engine = b.build();

        assert!(engine.has_mitm_override_for_host("analytics.example"));
        assert!(!engine.has_mitm_override_for_host("pure-unknown.example"));

        let stealth_ctx = RequestContext::new(
            "https://trusted.example/page",
            "trusted.example",
            None,
            ResourceType::Document,
        );
        assert!(engine.is_stealth_disabled(&stealth_ctx));

        let cos = engine.cosmetic_for_host("news.example", "https://news.example/");
        assert_eq!(cos.html_rules.len(), 1);
        assert_eq!(cos.html_rules[0].spec.tag, "script");
        assert_eq!(
            cos.html_rules[0].spec.tag_content.as_deref(),
            Some("antiAdblock")
        );
        assert_eq!(cos.scriptlets.len(), 4);
        for sc in &cos.scriptlets {
            assert!(
                crate::render_scriptlet(sc).is_some(),
                "scriptlet {} should render",
                sc.name
            );
        }

        assert_eq!(lookup_surrogate("gpt").canonical_name, "googletagservices-gpt");
        assert_eq!(lookup_surrogate("fb-fbevents").canonical_name, "fb-fbevents");
        assert_eq!(lookup_surrogate("noopvast-2.0").canonical_name, "noopvast-2.0");
    }
}
