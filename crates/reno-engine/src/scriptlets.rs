//! Production AdGuard / uBlock Origin scriptlet library (30+ scriptlets)
//! plus lightweight Procedural ExtendedCSS MutationObserver runtime.

use crate::types::{CosmeticResult, ScriptletCall};

/// Renders an AdGuard / uBlock Origin scriptlet call into self-contained safe JavaScript.
pub fn render_scriptlet(call: &ScriptletCall) -> Option<String> {
    let name = call.name.as_str();
    let arg = |i: usize| call.args.get(i).map(|s| s.as_str()).unwrap_or("");

    match name {
        "nowebrtc" | "prevent-webrtc" => Some(WEBRTC_GUARD_JS.to_string()),
        "no-floc" | "disable-topics" => Some(NO_FLOC_JS.to_string()),
        "nobab" | "prevent-bab" | "bab-defuser" => Some(PREVENT_BAB_SCRIPTLET.to_string()),
        "nofab" | "prevent-fab-3.2.0" => Some(PREVENT_BAB_SCRIPTLET.to_string()),
        "popads-dummy" | "prevent-popads-net" => Some(POPADS_SCRIPTLET.to_string()),
        "disable-newtab-links" => Some(DISABLE_NEWTAB_JS.to_string()),
        "dir-string" => Some(DIR_STRING_JS.to_string()),

        "abort-on-property-read" | "aopr" => {
            let prop = arg(0);
            if !is_safe_js_ident_chain(prop) {
                return None;
            }
            Some(format!(
                "(function(){{try{{var p={prop:?}.split('.');var o=window;for(var i=0;i<p.length-1;i++){{o=o[p[i]];if(!o)return;}}Object.defineProperty(o,p[p.length-1],{{get:function(){{throw new ReferenceError('RenoAdblock abort');}},set:function(){{}}}});}}catch(e){{}}}})();"
            ))
        }

        "abort-on-property-write" | "aopw" => {
            let prop = arg(0);
            if !is_safe_js_ident_chain(prop) {
                return None;
            }
            Some(format!(
                "(function(){{try{{var p={prop:?}.split('.');var o=window;for(var i=0;i<p.length-1;i++){{o=o[p[i]];if(!o)return;}}var cur=o[p[p.length-1]];Object.defineProperty(o,p[p.length-1],{{get:function(){{return cur;}},set:function(){{throw new ReferenceError('RenoAdblock abort write');}}}});}}catch(e){{}}}})();"
            ))
        }

        "abort-current-inline-script" | "abort-current-script" | "acis" => {
            let prop = arg(0);
            let search = arg(1);
            if !is_safe_js_ident_chain(prop) {
                return None;
            }
            Some(format!(
                "(function(){{try{{var prop={prop:?},needle={search:?};var p=prop.split('.'),o=window;for(var i=0;i<p.length-1;i++){{o=o[p[i]];if(!o)return;}}var k=p[p.length-1],val=o[k];Object.defineProperty(o,k,{{get:function(){{var cs=document.currentScript;if(cs&&(!needle||(cs.textContent||'').indexOf(needle)!==-1))throw new ReferenceError('RenoAdblock acis');return val;}},set:function(v){{val=v;}}}});}}catch(e){{}}}})();"
            ))
        }

        "set-constant" | "trusted-set-constant" | "set" => {
            let prop = arg(0);
            let val = if call.args.len() > 1 {
                arg(1)
            } else {
                "undefined"
            };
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
                "-1" => "-1",
                "''" | "\"\"" | "emptyStr" => "''",
                "emptyObj" => "{}",
                "emptyArr" => "[]",
                "noopFunc" => "function(){}",
                "trueFunc" => "function(){return true;}",
                "falseFunc" => "function(){return false;}",
                "noopPromiseResolve" => "function(){return Promise.resolve();}",
                "noopPromiseReject" => "function(){return Promise.reject();}",
                _ => return None,
            };
            // Traps both existing properties and late assignments to parent objects (e.g. ytInitialPlayerResponse.adPlacements)
            Some(format!(
                "(function(){{try{{var parts={prop:?}.split('.');var trap=function(obj,idx){{var k=parts[idx];if(idx===parts.length-1){{try{{Object.defineProperty(obj,k,{{get:function(){{return {js_val};}},set:function(){{}},configurable:true}});}}catch(e){{}}return;}}var cur=obj[k];if(cur&&typeof cur==='object'){{trap(cur,idx+1);}}try{{Object.defineProperty(obj,k,{{get:function(){{return cur;}},set:function(v){{cur=v;if(v&&typeof v==='object')trap(v,idx+1);}},configurable:true}});}}catch(e){{}}}};trap(window,0);}}catch(e){{}}}})();"
            ))
        }

        "remove-attr" | "ra" => {
            let attrs = arg(0);
            if attrs.is_empty() {
                return None;
            }
            let selector = if call.args.len() > 1 && !arg(1).is_empty() {
                arg(1)
            } else {
                "*"
            };
            Some(format!(
                "(function(){{var attrs={attrs:?}.split('|'),sel={selector:?};var run=function(){{try{{document.querySelectorAll(sel).forEach(function(el){{attrs.forEach(function(a){{el.removeAttribute(a.trim());}});}});}}catch(e){{}}}};run();document.addEventListener('DOMContentLoaded',run);new MutationObserver(run).observe(document.documentElement,{{childList:true,subtree:true,attributes:true}});}})();"
            ))
        }

        "remove-class" | "rc" => {
            let classes = arg(0);
            if classes.is_empty() {
                return None;
            }
            let selector = if call.args.len() > 1 && !arg(1).is_empty() {
                arg(1)
            } else {
                "*"
            };
            Some(format!(
                "(function(){{var cls={classes:?}.split('|'),sel={selector:?};var run=function(){{try{{document.querySelectorAll(sel).forEach(function(el){{cls.forEach(function(c){{el.classList.remove(c.trim());}});}});}}catch(e){{}}}};run();document.addEventListener('DOMContentLoaded',run);new MutationObserver(run).observe(document.documentElement,{{childList:true,subtree:true}});}})();"
            ))
        }

        "json-prune" => {
            let props = arg(0);
            if props.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var paths={props:?}.split(/\\s+/).filter(Boolean);var del=function(o,parts,i){{if(!o||typeof o!=='object')return;var k=parts[i];if(k==='[]'||k==='*'){{var vals=Array.isArray(o)?o:Object.values(o);for(var j=0;j<vals.length;j++){{if(i===parts.length-1)delete o[j];else del(vals[j],parts,i+1);}}return;}}if(i===parts.length-1){{delete o[k];}}else{{del(o[k],parts,i+1);}}}};var prune=function(obj){{if(!obj||typeof obj!=='object')return obj;paths.forEach(function(p){{del(obj,p.split('.'),0);}});return obj;}};var orig=JSON.parse;JSON.parse=function(){{var r=orig.apply(this,arguments);try{{return prune(r);}}catch(e){{return r;}}}};}})();"
            ))
        }

        "json-prune-fetch-response" => {
            let props = arg(0);
            let url_match = arg(2);
            if props.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var paths={props:?}.split(/\\s+/).filter(Boolean),urlF={url_match:?};var del=function(o,parts,i){{if(!o||typeof o!=='object')return;var k=parts[i];if(k==='[]'||k==='*'){{var vals=Array.isArray(o)?o:Object.values(o);for(var j=0;j<vals.length;j++){{if(i===parts.length-1)delete o[j];else del(vals[j],parts,i+1);}}return;}}if(i===parts.length-1){{delete o[k];}}else{{del(o[k],parts,i+1);}}}};var prune=function(o){{if(!o||typeof o!=='object')return o;paths.forEach(function(p){{del(o,p.split('.'),0);}});return o;}};var of=window.fetch;if(!of)return;window.fetch=function(inp,init){{var u=typeof inp==='string'?inp:(inp&&inp.url||'');return of.apply(this,arguments).then(function(res){{if(urlF&&u.indexOf(urlF)===-1)return res;var origJson=res.json.bind(res);res.json=function(){{return origJson().then(prune);}};var origText=res.text.bind(res);res.text=function(){{return origText().then(function(t){{try{{return JSON.stringify(prune(JSON.parse(t)));}}catch(e){{return t;}}}});}};return res;}});}};}})();"
            ))
        }

        "json-prune-xhr-response" => {
            let props = arg(0);
            let url_match = arg(2);
            if props.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var paths={props:?}.split(/\\s+/).filter(Boolean),urlF={url_match:?};var del=function(o,parts,i){{if(!o||typeof o!=='object')return;var k=parts[i];if(k==='[]'||k==='*'){{var vals=Array.isArray(o)?o:Object.values(o);for(var j=0;j<vals.length;j++){{if(i===parts.length-1)delete o[j];else del(vals[j],parts,i+1);}}return;}}if(i===parts.length-1){{delete o[k];}}else{{del(o[k],parts,i+1);}}}};var prune=function(o){{if(!o||typeof o!=='object')return o;paths.forEach(function(p){{del(o,p.split('.'),0);}});return o;}};var open=XMLHttpRequest.prototype.open;XMLHttpRequest.prototype.open=function(m,u){{this._renoUrl=String(u||'');return open.apply(this,arguments);}};var desc=Object.getOwnPropertyDescriptor(XMLHttpRequest.prototype,'responseText');if(desc&&desc.get){{Object.defineProperty(XMLHttpRequest.prototype,'responseText',{{get:function(){{var txt=desc.get.call(this);if(!urlF||String(this._renoUrl||'').indexOf(urlF)!==-1){{try{{return JSON.stringify(prune(JSON.parse(txt)));}}catch(e){{}}}}return txt;}}}});}}}})();"
            ))
        }

        "prevent-settimeout" | "no-settimeout-if" | "nostif" => {
            let needle = arg(0);
            let delay = arg(1);
            Some(format!(
                "(function(){{var n={needle:?},d={delay:?};var orig=window.setTimeout;window.setTimeout=function(fn,ms){{var s=String(fn||'');if((!n||s.indexOf(n)!==-1)&&(!d||String(ms)===d))return 0;return orig.apply(this,arguments);}};}})();"
            ))
        }

        "prevent-setinterval" | "no-setinterval-if" | "nosiif" => {
            let needle = arg(0);
            let delay = arg(1);
            Some(format!(
                "(function(){{var n={needle:?},d={delay:?};var orig=window.setInterval;window.setInterval=function(fn,ms){{var s=String(fn||'');if((!n||s.indexOf(n)!==-1)&&(!d||String(ms)===d))return 0;return orig.apply(this,arguments);}};}})();"
            ))
        }

        "adjust-settimeout" | "nano-settimeout-booster" => {
            let needle = arg(0);
            let boost = arg(2);
            let factor: f64 = boost.parse().unwrap_or(0.05);
            Some(format!(
                "(function(){{var n={needle:?},f={factor};var orig=window.setTimeout;window.setTimeout=function(fn,ms){{if(!n||String(fn||'').indexOf(n)!==-1){{ms=Math.max(1,Math.floor((ms||0)*f));}}return orig.call(this,fn,ms);}};}})();"
            ))
        }

        "adjust-setinterval" | "nano-setinterval-booster" => {
            let needle = arg(0);
            let boost = arg(2);
            let factor: f64 = boost.parse().unwrap_or(0.05);
            Some(format!(
                "(function(){{var n={needle:?},f={factor};var orig=window.setInterval;window.setInterval=function(fn,ms){{if(!n||String(fn||'').indexOf(n)!==-1){{ms=Math.max(1,Math.floor((ms||0)*f));}}return orig.call(this,fn,ms);}};}})();"
            ))
        }

        "prevent-addeventlistener" | "addEventListener-defuser" | "aeld" => {
            let ev_type = arg(0);
            let pattern = arg(1);
            Some(format!(
                "(function(){{var t={ev_type:?},p={pattern:?};var orig=EventTarget.prototype.addEventListener;EventTarget.prototype.addEventListener=function(type,fn){{if((!t||String(type).indexOf(t)!==-1)&&(!p||String(fn||'').indexOf(p)!==-1))return;return orig.apply(this,arguments);}};}})();"
            ))
        }

        "prevent-fetch" | "no-fetch-if" => {
            let needle = arg(0);
            Some(format!(
                "(function(){{var n={needle:?};var orig=window.fetch;if(!orig)return;window.fetch=function(inp){{var u=typeof inp==='string'?inp:(inp&&inp.url||'');if(!n||u.indexOf(n)!==-1)return Promise.resolve(new Response('',{{status:200}}));return orig.apply(this,arguments);}};}})();"
            ))
        }

        "prevent-xhr" | "no-xhr-if" => {
            let needle = arg(0);
            Some(format!(
                "(function(){{var n={needle:?};var open=XMLHttpRequest.prototype.open,send=XMLHttpRequest.prototype.send;XMLHttpRequest.prototype.open=function(m,u){{this._renoBlk=!n||String(u||'').indexOf(n)!==-1;return open.apply(this,arguments);}};XMLHttpRequest.prototype.send=function(){{if(this._renoBlk)return;return send.apply(this,arguments);}};}})();"
            ))
        }

        "prevent-window-open" | "nowoif" | "window.open-defuser" => {
            let needle = arg(0);
            Some(format!(
                "(function(){{var n={needle:?};var orig=window.open;window.open=function(u){{if(!n||String(u||'').indexOf(n)!==-1)return null;return orig.apply(this,arguments);}};}})();"
            ))
        }

        "noeval" | "prevent-eval-if" | "noeval-if" => {
            let needle = arg(0);
            Some(format!(
                "(function(){{var n={needle:?};var orig=window.eval;window.eval=function(s){{if(!n||String(s||'').indexOf(n)!==-1)return;return orig.call(window,s);}};}})();"
            ))
        }

        "set-local-storage-item" => {
            let k = arg(0);
            let v = arg(1);
            if k.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{try{{localStorage.setItem({k:?},{v:?});}}catch(e){{}}}})();"
            ))
        }

        "set-session-storage-item" => {
            let k = arg(0);
            let v = arg(1);
            if k.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{try{{sessionStorage.setItem({k:?},{v:?});}}catch(e){{}}}})();"
            ))
        }

        "set-cookie" | "set-cookie-reload" => {
            let k = arg(0);
            let v = arg(1);
            if k.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{try{{document.cookie={k:?}+'='+{v:?}+'; path=/';}}catch(e){{}}}})();"
            ))
        }

        "cookie-remover" | "remove-cookie" => {
            let needle = arg(0);
            Some(format!(
                "(function(){{try{{var n={needle:?};document.cookie.split(';').forEach(function(c){{var k=c.split('=')[0].trim();if(k&&(!n||k.indexOf(n)!==-1)){{document.cookie=k+'=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';}}}});}}catch(e){{}}}})();"
            ))
        }

        "hide-in-shadow-dom" => {
            let sel = arg(0);
            if sel.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var sel={sel:?};var orig=Element.prototype.attachShadow;Element.prototype.attachShadow=function(){{var root=orig.apply(this,arguments);var st=document.createElement('style');st.textContent=sel+'{{display:none!important;}}';root.appendChild(st);return root;}};}})();"
            ))
        }

        "remove-node-text" | "rmnt" => {
            let node_name = arg(0);
            let needle = arg(1);
            if node_name.is_empty() || needle.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var tag={node_name:?}.toLowerCase(),n={needle:?};var run=function(){{try{{document.querySelectorAll(tag).forEach(function(el){{if((el.textContent||'').indexOf(n)!==-1)el.remove();}});}}catch(e){{}}}};run();new MutationObserver(run).observe(document.documentElement||document,{{childList:true,subtree:true}});}})();"
            ))
        }

        "spoof-css" => {
            let sel = arg(0);
            let prop = arg(1);
            let val = arg(2);
            if sel.is_empty() || prop.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var sel={sel:?},prop={prop:?},val={val:?};var orig=window.getComputedStyle;if(!orig)return;window.getComputedStyle=function(el,pseudo){{var cs=orig.call(window,el,pseudo);try{{if(el&&el.matches&&el.matches(sel)){{return new Proxy(cs,{{get:function(t,k){{if(k===prop)return val;if(k==='getPropertyValue')return function(p){{return p===prop?val:t.getPropertyValue(p);}};var v=t[k];return typeof v==='function'?v.bind(t):v;}}}});}}}}catch(e){{}}return cs;}};}})();"
            ))
        }

        "set-attr" | "trusted-set-attr" => {
            let sel = arg(0);
            let attr = arg(1);
            let val = arg(2);
            if sel.is_empty() || attr.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var sel={sel:?},a={attr:?},v={val:?};var run=function(){{try{{document.querySelectorAll(sel).forEach(function(el){{el.setAttribute(a,v);}});}}catch(e){{}}}};run();document.addEventListener('DOMContentLoaded',run);new MutationObserver(run).observe(document.documentElement||document,{{childList:true,subtree:true}});}})();"
            ))
        }

        "prevent-element-src-loading" => {
            let tag = arg(0);
            let needle = arg(1);
            if tag.is_empty() || needle.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var tag={tag:?}.toUpperCase(),n={needle:?};var proto=tag==='SCRIPT'?HTMLScriptElement.prototype:(tag==='IFRAME'?HTMLIFrameElement.prototype:HTMLImageElement.prototype);var desc=Object.getOwnPropertyDescriptor(proto,'src');if(desc&&desc.set){{Object.defineProperty(proto,'src',{{get:desc.get,set:function(v){{if(String(v||'').indexOf(n)!==-1)return;return desc.set.call(this,v);}},configurable:true}});}}}})();"
            ))
        }

        "prevent-refresh" | "refresh-defuser" => Some(
            "(function(){try{document.querySelectorAll('meta[http-equiv=\"refresh\" i]').forEach(function(m){m.remove();});window.stop&&document.querySelector('meta[http-equiv=\"refresh\" i]')&&window.stop();}catch(e){}})();".to_string(),
        ),

        "strip-fetch-query-parameter" => {
            let param = arg(0);
            let url_match = arg(1);
            if param.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var p={param:?},uF={url_match:?};var of=window.fetch;if(!of)return;window.fetch=function(inp,init){{try{{var raw=typeof inp==='string'?inp:(inp&&inp.url||'');if(raw&&(!uF||raw.indexOf(uF)!==-1)){{var u=new URL(raw,location.href);if(u.searchParams.has(p)){{u.searchParams.delete(p);if(typeof inp==='string')inp=u.toString();else inp=new Request(u.toString(),inp);}}}}}}catch(e){{}}return of.call(this,inp,init);}};}})();"
            ))
        }

        "replace-fetch-response" | "trusted-replace-fetch-response" => {
            let needle = arg(0);
            let repl = arg(1);
            let url_match = arg(2);
            if needle.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var n={needle:?},r={repl:?},uF={url_match:?};var of=window.fetch;if(!of)return;window.fetch=function(inp,init){{var u=typeof inp==='string'?inp:(inp&&inp.url||'');return of.apply(this,arguments).then(function(res){{if(uF&&u.indexOf(uF)===-1)return res;var ot=res.text.bind(res);res.text=function(){{return ot().then(function(t){{return t.split(n).join(r);}});}};return res;}});}};}})();"
            ))
        }

        "xml-prune" => {
            let selector = arg(0);
            let url_match = arg(2);
            if selector.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var sel={selector:?},uF={url_match:?};var pruneXml=function(txt){{try{{var d=new DOMParser().parseFromString(txt,'text/xml');var hit=false;d.querySelectorAll(sel).forEach(function(n){{n.remove();hit=true;}});return hit?new XMLSerializer().serializeToString(d):txt;}}catch(e){{return txt;}}}};var of=window.fetch;if(of){{window.fetch=function(inp,init){{var u=typeof inp==='string'?inp:(inp&&inp.url||'');return of.apply(this,arguments).then(function(res){{if(uF&&u.indexOf(uF)===-1)return res;var ot=res.text.bind(res);res.text=function(){{return ot().then(pruneXml);}};return res;}});}};}}}})();"
            ))
        }

        "m3u-prune" => {
            let needle = arg(0);
            let url_match = arg(1);
            if needle.is_empty() {
                return None;
            }
            Some(format!(
                "(function(){{var n={needle:?},uF={url_match:?};var clean=function(txt){{if(txt.indexOf('#EXTM3U')===-1)return txt;var lines=txt.split(/\\r?\\n/),out=[];for(var i=0;i<lines.length;i++){{if(lines[i].indexOf(n)!==-1){{if(out.length&&out[out.length-1].indexOf('#EXTINF')===0)out.pop();continue;}}out.push(lines[i]);}}return out.join('\\n');}};var of=window.fetch;if(of){{window.fetch=function(inp,init){{var u=typeof inp==='string'?inp:(inp&&inp.url||'');return of.apply(this,arguments).then(function(res){{if(uF&&u.indexOf(uF)===-1)return res;var ot=res.text.bind(res);res.text=function(){{return ot().then(clean);}};return res;}});}};}}}})();"
            ))
        }

        "close-window" | "window-close-if" => {
            let needle = arg(0);
            Some(format!(
                "(function(){{try{{var n={needle:?};if(!n||location.href.indexOf(n)!==-1)window.close();}}catch(e){{}}}})();"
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

const PREVENT_BAB_SCRIPTLET: &str = r#"(function(){var noop=function(){};window.blockAdBlock=window.fuckAdBlock={on:function(d,f){if(!d&&typeof f==='function')setTimeout(f,1);return this;},onDetected:function(){return this;},onNotDetected:function(f){if(typeof f==='function')setTimeout(f,1);return this;},check:noop,emitEvent:noop,clearEvent:noop,setOption:noop};})();"#;

const POPADS_SCRIPTLET: &str = r#"(function(){try{Object.defineProperty(window,'PopAds',{value:{},writable:false});Object.defineProperty(window,'popns',{value:'popns',writable:false});}catch(e){}})();"#;

const DISABLE_NEWTAB_JS: &str = r#"(function(){document.addEventListener('click',function(e){var a=e.target&&e.target.closest&&e.target.closest('a[target="_blank"]');if(a)a.removeAttribute('target');},true);})();"#;

const DIR_STRING_JS: &str = r#"(function(){try{var s=String.prototype.match;window.adblock=false;}catch(e){}})();"#;

/// Lightweight Procedural ExtendedCSS engine supporting `:has-text(...)`, `:contains(...)`,
/// `:-abp-contains(...)`, `:upward(...)`, `:matches-css(...)`, `:xpath(...)`, `:remove()`,
/// and `:-abp-has(...)` with live MutationObserver support for dynamic SPAs.
fn render_procedural_extended_css(rules: &[String]) -> Option<String> {
    if rules.is_empty() {
        return None;
    }
    let capped: Vec<&String> = rules.iter().take(120).collect();
    let json_rules = serde_json::to_string(&capped).ok()?;
    Some(format!(
        r#"(function(){{
  var RULES={json_rules};
  function evalRule(raw){{
    var removeNode=false;
    var r=raw.trim();
    if(r.endsWith(':remove()')){{removeNode=true;r=r.slice(0,-9).trim();}}
    var upward=null;
    var upM=r.match(/:upward\(([^)]+)\)$/);
    if(upM){{upward=upM[1].trim();r=r.slice(0,upM.index).trim();}}
    var nodes=[];
    var xpM=r.match(/^:xpath\((.+)\)$/);
    if(xpM){{
      try{{
        var it=document.evaluate(xpM[1],document,null,XPathResult.ORDERED_NODE_SNAPSHOT_TYPE,null);
        for(var i=0;i<it.snapshotLength;i++)nodes.push(it.snapshotItem(i));
      }}catch(e){{}}
    }} else {{
      var textM=r.match(/^(.*?)(?::has-text|:-abp-contains|:contains)\((.+)\)$/);
      var cssM=!textM&&r.match(/^(.*?):matches-css\(([^:]+):([^)]+)\)$/);
      var hasM=!textM&&!cssM&&r.match(/^(.*?):-abp-has\((.+)\)$/);
      if(textM){{
        var base=textM[1].trim()||'*', needle=textM[2].trim().replace(/^['"]|['"]$/g,'');
        var re=null;
        if(needle.startsWith('/')&&needle.lastIndexOf('/')>0){{
          var end=needle.lastIndexOf('/');
          try{{re=new RegExp(needle.slice(1,end),needle.slice(end+1));}}catch(e){{}}
        }}
        try{{
          document.querySelectorAll(base).forEach(function(el){{
            var txt=el.textContent||'';
            if(re?re.test(txt):txt.indexOf(needle)!==-1)nodes.push(el);
          }});
        }}catch(e){{}}
      }} else if(cssM){{
        var base2=cssM[1].trim()||'*', prop=cssM[2].trim(), val=cssM[3].trim();
        try{{
          document.querySelectorAll(base2).forEach(function(el){{
            var cs=getComputedStyle(el).getPropertyValue(prop);
            if(cs&&cs.indexOf(val)!==-1)nodes.push(el);
          }});
        }}catch(e){{}}
      }} else if(hasM){{
        var base3=hasM[1].trim()||'*', inner=hasM[2].trim();
        try{{
          document.querySelectorAll(base3).forEach(function(el){{
            if(el.querySelector(inner))nodes.push(el);
          }});
        }}catch(e){{}}
      }} else {{
        try{{document.querySelectorAll(r).forEach(function(el){{nodes.push(el);}});}}catch(e){{}}
      }}
    }}
    nodes.forEach(function(el){{
      var target=el;
      if(upward){{
        var n=parseInt(upward,10);
        if(!isNaN(n)){{for(var k=0;k<n&&target&&target.parentElement;k++)target=target.parentElement;}}
        else if(target.closest){{target=target.closest(upward);}}
      }}
      if(!target||!target.style)return;
      if(removeNode){{target.remove();}}
      else{{target.style.setProperty('display','none','important');}}
    }});
  }}
  var timer=null;
  function runAll(){{RULES.forEach(evalRule);}}
  function schedule(){{if(timer)return;timer=setTimeout(function(){{timer=null;runAll();}},120);}}
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',runAll);else runAll();
  new MutationObserver(schedule).observe(document.documentElement||document,{{childList:true,subtree:true}});
}})();"#
    ))
}

/// Separated `<script>` (injected at the very start of `<head>`) and `<style>`
/// (injected before `</head>`), with optional CSP `nonce` attributes for strict CSP compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlInjectionParts {
    pub head_start_script: Option<String>,
    pub head_end_style: Option<String>,
}

/// Builds separated CSP-aware `<script>` (earliest execution) and `<style>` (highest cascade) payloads.
pub fn build_html_injection_parts(
    cosmetic: &CosmeticResult,
    block_webrtc: bool,
    block_topics: bool,
    enable_extended_css: bool,
    script_nonce: Option<&str>,
    style_nonce: Option<&str>,
) -> Option<HtmlInjectionParts> {
    // 1. Standard CSS Element Hiding + Extended CSS style injections
    let mut css = String::new();
    if !cosmetic.hide_selectors.is_empty() {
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

    let head_end_style = if !css.is_empty() {
        let mut s = String::with_capacity(css.len() + 96);
        match style_nonce.filter(|n| is_safe_nonce(n)) {
            Some(n) => s.push_str(&format!("<style data-renoadblock=\"cosmetic\" nonce=\"{n}\">")),
            None => s.push_str("<style data-renoadblock=\"cosmetic\">"),
        }
        s.push_str(&css);
        s.push_str("</style>");
        Some(s)
    } else {
        None
    };

    // 2. Privacy, anti-adblock scriptlets, and Procedural ExtendedCSS runtime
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
            && !rendered.contains("</script")
        {
            js.push_str(&rendered);
            js.push('\n');
        }
    }
    if enable_extended_css
        && !cosmetic.procedural_selectors.is_empty()
        && let Some(ext_js) = render_procedural_extended_css(&cosmetic.procedural_selectors)
        && !ext_js.contains("</script")
    {
        js.push_str(&ext_js);
        js.push('\n');
    }

    let head_start_script = if !js.is_empty() {
        let mut s = String::with_capacity(js.len() + 96);
        match script_nonce.filter(|n| is_safe_nonce(n)) {
            Some(n) => s.push_str(&format!(
                "<script data-renoadblock=\"scriptlets\" nonce=\"{n}\">"
            )),
            None => s.push_str("<script data-renoadblock=\"scriptlets\">"),
        }
        s.push_str(&js);
        s.push_str("</script>");
        Some(s)
    } else {
        None
    };

    if head_start_script.is_none() && head_end_style.is_none() {
        None
    } else {
        Some(HtmlInjectionParts {
            head_start_script,
            head_end_style,
        })
    }
}

fn is_safe_nonce(nonce: &str) -> bool {
    !nonce.is_empty()
        && nonce.len() <= 128
        && nonce
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

/// Builds combined `<style>` + `<script>` payload (convenience wrapper).
pub fn build_html_injection_payload(
    cosmetic: &CosmeticResult,
    block_webrtc: bool,
    block_topics: bool,
    enable_extended_css: bool,
) -> Option<String> {
    let parts = build_html_injection_parts(
        cosmetic,
        block_webrtc,
        block_topics,
        enable_extended_css,
        None,
        None,
    )?;
    let mut out = String::new();
    if let Some(style) = parts.head_end_style {
        out.push_str(&style);
    }
    if let Some(script) = parts.head_start_script {
        out.push_str(&script);
    }
    Some(out)
}
