use crate::parser::RemoveParamSpec;
use url::Url;

/// Built-in AdGuard/EasyPrivacy tracking query parameters stripped by Stealth Mode.
const BUILTIN_TRACKING_PARAMS: &[&str] = &[
    "fbclid",
    "gclid",
    "gbraid",
    "wbraid",
    "dclid",
    "msclkid",
    "yclid",
    "twclid",
    "ttclid",
    "li_fat_id",
    "rb_clickid",
    "igshid",
    "igsh",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "vero_id",
    "vero_conv",
    "oly_anon_id",
    "oly_enc_id",
    "s_cid",
    "scid",
    "epik",
    "srsltid",
    "gad_source",
    "_gl",
    "ref_src",
    "ref_url",
    "spm",
    "wickedid",
    "yclid",
    "ymclid",
    "pk_campaign",
    "pk_kwd",
    "pk_source",
    "pk_medium",
    "pk_content",
    "hsa_acc",
    "hsa_cam",
    "hsa_grp",
    "hsa_ad",
    "hsa_src",
    "hsa_net",
    "hsa_ver",
    "hsa_la",
    "hsa_ol",
    "hsa_kw",
    "hsa_mt",
    "hsa_tgt",
    "_openstat",
    "zanpid",
    "s_kwcid",
    "ef_id",
    "guccounter",
    "guce_referrer",
    "guce_referrer_sig",
];

const BUILTIN_TRACKING_PREFIXES: &[&str] = &["utm_", "mtm_", "hsa_", "icid", "yclid_"];

pub fn is_builtin_tracking_param(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    if BUILTIN_TRACKING_PARAMS.contains(&lower.as_str()) {
        return true;
    }
    BUILTIN_TRACKING_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Applies `$removeparam` rule specs and optional Stealth Mode built-in parameter stripping.
/// Returns `Some((cleaned_url, stripped_param_names))` if any parameter was removed.
pub fn strip_url_params(
    raw_url: &str,
    rule_specs: &[&RemoveParamSpec],
    stealth_strip_builtin: bool,
) -> Option<(String, Vec<String>)> {
    if !raw_url.contains('?') {
        return None;
    }
    let mut parsed = Url::parse(raw_url).ok()?;
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if pairs.is_empty() {
        return None;
    }

    let mut kept = Vec::with_capacity(pairs.len());
    let mut stripped = Vec::new();

    for (k, v) in pairs {
        let mut remove = stealth_strip_builtin && is_builtin_tracking_param(&k);

        if !remove {
            for spec in rule_specs {
                let matched = match spec {
                    RemoveParamSpec::All => true,
                    RemoveParamSpec::Exact(name) => k.eq_ignore_ascii_case(name),
                    RemoveParamSpec::NegatedExact(keep_name) => !k.eq_ignore_ascii_case(keep_name),
                    RemoveParamSpec::Regex(re) => {
                        let kv = format!("{k}={v}");
                        re.is_match(&k) || re.is_match(&kv)
                    }
                };
                if matched {
                    remove = true;
                    break;
                }
            }
        }

        if remove {
            stripped.push(k);
        } else {
            kept.push((k, v));
        }
    }

    if stripped.is_empty() {
        return None;
    }

    if kept.is_empty() {
        parsed.set_query(None);
    } else {
        let mut serializer = parsed.query_pairs_mut();
        serializer.clear();
        for (k, v) in kept {
            serializer.append_pair(&k, &v);
        }
    }

    Some((parsed.to_string(), stripped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use regex::Regex;

    #[test]
    fn strips_utm_fbclid_and_preserves_legit_params() {
        let url = "https://example.com/article?id=42&utm_source=newsletter&fbclid=IwAR123&page=2#comments";
        let (clean, removed) = strip_url_params(url, &[], true).expect("should clean");
        assert_eq!(clean, "https://example.com/article?id=42&page=2#comments");
        assert_eq!(removed, vec!["utm_source", "fbclid"]);
    }

    #[test]
    fn applies_custom_regex_removeparam_rule() {
        let re = Regex::new("^track_").unwrap();
        let spec = RemoveParamSpec::Regex(re);
        let url = "https://shop.example/item?sku=99&track_id=abc";
        let (clean, removed) = strip_url_params(url, &[&spec], false).expect("should clean");
        assert_eq!(clean, "https://shop.example/item?sku=99");
        assert_eq!(removed, vec!["track_id"]);
    }
}
