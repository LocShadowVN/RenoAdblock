use crate::types::{CosmeticResult, ScriptletCall};

/// Renders a single safe AdGuard/uBO scriptlet to JS code.
pub fn render_scriptlet(call: &ScriptletCall) -> Option<String> {
    match call.name.as_str() {
        "nowebrtc" | "prevent-webrtc" => Some(WEBRTC_GUARD_JS.to_string()),
        "no-floc" | "disable-topics" => Some(NO_FLOC_JS.to_string()),
        "abort-on-property-read" | "aopr" => {
            let prop = call.args.first()?;
            if !is_safe_js_ident_chain(prop) {
                return None;
            }
            Some(format!(
                "(function(){{try{{var p={prop:?}.split('.');var o=window;for(var i=0;i<p.length-1;i++){{o=o[p[i]];if(!o)return;}}Object.defineProperty(o,p[p.length-1],{{get:function(){{throw new ReferenceError('RenoAdblock abort');}},set:function(){{}}}});}}catch(e){{}}}})();"
            ))
        }
        "set-constant" | "set" => {
            let prop = call.args.first()?;
            let val = call.args.get(1).map(|s| s.as_str()).unwrap_or("undefined");
            if !is_safe_js_ident_chain(prop) {
                return None;
            }
            let js_val = match val {
                "true" => "true",
                "false" => "false",
                "null" => "null",
                "undefined" => "undefined",
                "0" => "0",
                "1" => "1",
                "''" | "\"\"" | "emptyStr" => "''",
                "noopFunc" => "function(){}",
                "trueFunc" => "function(){return true;}",
                "falseFunc" => "function(){return false;}",
                _ => return None,
            };
            Some(format!(
                "(function(){{try{{var p={prop:?}.split('.');var o=window;for(var i=0;i<p.length-1;i++){{if(!o[p[i]])o[p[i]]={{}};o=o[p[i]];}}Object.defineProperty(o,p[p.length-1],{{value:{js_val},writable:false,configurable:true}});}}catch(e){{}}}})();"
            ))
        }
        "remove-attr" | "ra" => {
            let attr = call.args.first()?;
            if !attr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            let selector = call.args.get(1).map(|s| s.as_str()).unwrap_or("*");
            let safe_sel = selector.replace('\\', "\\\\").replace('\'', "\\'");
            Some(format!(
                "(function(){{var run=function(){{document.querySelectorAll('{safe_sel}').forEach(function(el){{el.removeAttribute('{attr}');}});}};if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',run);else run();}})();"
            ))
        }
        _ => None,
    }
}

fn is_safe_js_ident_chain(chain: &str) -> bool {
    !chain.is_empty()
        && chain.len() <= 128
        && chain.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        })
}

pub const WEBRTC_GUARD_JS: &str = r#"(function(){try{var noop=function(){throw new Error('WebRTC blocked by RenoAdblock');};['RTCPeerConnection','webkitRTCPeerConnection','mozRTCPeerConnection'].forEach(function(k){if(k in window){Object.defineProperty(window,k,{value:noop,writable:false,configurable:true});}});}catch(e){}})();"#;

pub const NO_FLOC_JS: &str = r#"(function(){try{if(document&&'interestCohort'in document){document.interestCohort=function(){return Promise.reject(new Error('Blocked by RenoAdblock'));};}if(document&&'browsingTopics'in document){document.browsingTopics=function(){return Promise.resolve([]);};}}catch(e){}})();"#;

/// Builds `<style>` + `<script>` payload to inject before `</head>` (or start of `<body>`) in HTML documents.
pub fn build_html_injection_payload(
    cosmetic: &CosmeticResult,
    block_webrtc: bool,
    block_topics: bool,
) -> Option<String> {
    let mut out = String::new();

    // 1. CSS Element Hiding + Extended CSS injections
    let mut css = String::new();
    if !cosmetic.hide_selectors.is_empty() {
        // Chunk selectors in groups of 64 so a single invalid selector cannot invalidate the entire sheet
        for chunk in cosmetic.hide_selectors.chunks(64) {
            let clean: Vec<&str> = chunk
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.contains("</style"))
                .collect();
            if !clean.is_empty() {
                css.push_str(&clean.join(","));
                css.push_str("{display:none!important;visibility:hidden!important;}\n");
            }
        }
    }
    for rule in &cosmetic.css_injections {
        if !rule.contains("</style") {
            css.push_str(rule);
            css.push('\n');
        }
    }

    if !css.is_empty() {
        out.push_str("<style data-renoadblock=\"cosmetic\">");
        out.push_str(&css);
        out.push_str("</style>");
    }

    // 2. Privacy & anti-adblock scriptlets
    let mut js = String::new();
    if block_webrtc {
        js.push_str(WEBRTC_GUARD_JS);
        js.push('\n');
    }
    if block_topics {
        js.push_str(NO_FLOC_JS);
        js.push('\n');
    }
    for call in &cosmetic.scriptlets {
        if let Some(rendered) = render_scriptlet(call)
            && !rendered.contains("</script") {
                js.push_str(&rendered);
                js.push('\n');
            }
    }

    if !js.is_empty() {
        out.push_str("<script data-renoadblock=\"scriptlets\">");
        out.push_str(&js);
        out.push_str("</script>");
    }

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}
