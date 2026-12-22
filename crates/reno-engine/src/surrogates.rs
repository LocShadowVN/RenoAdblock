//! AdGuard / uBlock Origin `$redirect` & `$redirect-rule` surrogate resources.
//! Serves safe drop-in mock scripts, pixels, and stubs so websites do not break or trigger anti-adblock.

#[derive(Debug, Clone, Copy)]
pub struct SurrogateResource {
    pub canonical_name: &'static str,
    pub content_type: &'static str,
    pub body: &'static [u8],
}

const TRANSPARENT_1X1_GIF: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0xFF, 0xFF,
    0xFF, 0x00, 0x00, 0x00, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2C, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3B,
];

const TRANSPARENT_2X2_PNG: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
    0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x06, 0x00, 0x00, 0x00, 0x72,
    0xB6, 0x0D, 0x24, 0x00, 0x00, 0x00, 0x0B, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x60,
    0x00, 0x02, 0x00, 0x00, 0x05, 0x00, 0x01, 0xE2, 0x26, 0x05, 0x9B, 0x00, 0x00, 0x00, 0x00,
    0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
];

const NOOP_JS: &[u8] = b"(function(){/* RenoAdblock noopjs */})();\n";
const NOOP_CSS: &[u8] = b"/* RenoAdblock noopcss */\n";
const NOOP_HTML: &[u8] = b"<!DOCTYPE html><html><head><meta charset=\"utf-8\"></head><body></body></html>";
const NOOP_JSON: &[u8] = b"{}";

const ADSBYGOOGLE_JS: &[u8] = br#"(function(){
  if (!window.adsbygoogle) { window.adsbygoogle = []; }
  window.adsbygoogle.loaded = true;
  window.adsbygoogle.push = function(o) {
    try { if (o && typeof o.callback === 'function') { o.callback(); } } catch(e){}
    return 1;
  };
  try {
    document.querySelectorAll('ins.adsbygoogle').forEach(function(el){
      el.setAttribute('data-adsbygoogle-status','done');
      el.style.display='none';
    });
  } catch(e){}
})();"#;

const GA_ANALYTICS_JS: &[u8] = br#"(function(){
  var noop = function(){};
  var name = window.GoogleAnalyticsObject || 'ga';
  var ga = window[name] || function(){
    var args = Array.prototype.slice.call(arguments);
    var last = args[args.length - 1];
    if (last && typeof last === 'object' && typeof last.hitCallback === 'function') {
      try { setTimeout(last.hitCallback, 1); } catch(e){}
    }
  };
  ga.l = Date.now();
  ga.q = ga.q || [];
  ga.create = function(){ return { get: noop, set: noop, send: noop }; };
  ga.getByName = ga.create;
  ga.getAll = function(){ return []; };
  ga.remove = noop;
  ga.loaded = true;
  window[name] = ga;
})();"#;

const GA_LEGACY_JS: &[u8] = br#"(function(){
  var noop = function(){};
  window._gaq = window._gaq || [];
  window._gaq.push = function(cmd){
    if (typeof cmd === 'function') { try { cmd(); } catch(e){} }
    return 1;
  };
  window._gat = { _getTracker: function(){ return { _trackPageview: noop, _trackEvent: noop, _setAccount: noop }; } };
})();"#;

const GTM_JS: &[u8] = br#"(function(){
  var dl = window.dataLayer = window.dataLayer || [];
  var origPush = dl.push.bind(dl);
  dl.push = function(item){
    try {
      if (item && typeof item.eventCallback === 'function') {
        setTimeout(item.eventCallback, 1);
      }
    } catch(e){}
    return origPush(item);
  };
  window.google_tag_manager = window.google_tag_manager || {};
})();"#;

const SCORECARD_JS: &[u8] = br#"(function(){
  window.COMSCORE = { purge: function(){}, beacon: function(){} };
  window._comscore = window._comscore || [];
})();"#;

const APSTAG_JS: &[u8] = br#"(function(){
  var noop = function(){};
  window.apstag = {
    init: noop,
    fetchBids: function(cfg, cb){ if (typeof cb === 'function') { setTimeout(function(){ cb([]); }, 1); } },
    setDisplayBids: noop,
    targetingKeys: function(){ return []; }
  };
})();"#;

const GOOGLE_IMA3_JS: &[u8] = br#"(function(){
  var noop = function(){};
  var AdsManager = function(){};
  AdsManager.prototype = {
    addEventListener: function(t, fn){ if (t === 'allAdsCompleted' || t === 'contentResumeRequested') { setTimeout(function(){ try { fn({}); } catch(e){} }, 1); } },
    removeEventListener: noop, init: noop, start: noop, destroy: noop, stop: noop, pause: noop, resume: noop,
    resize: noop, setVolume: noop, getVolume: function(){ return 0; }, getRemainingTime: function(){ return 0; }
  };
  var AdsLoader = function(){ this._cb = {}; };
  AdsLoader.prototype = {
    addEventListener: function(t, fn){ this._cb[t] = fn; },
    removeEventListener: noop,
    contentComplete: noop,
    requestAds: function(){
      var fn = this._cb['adsManagerLoaded'];
      if (typeof fn === 'function') {
        setTimeout(function(){ try { fn({ getAdsManager: function(){ return new AdsManager(); } }); } catch(e){} }, 1);
      }
    },
    destroy: noop
  };
  window.google = window.google || {};
  window.google.ima = {
    AdDisplayContainer: function(){ this.initialize = noop; this.destroy = noop; },
    AdsLoader: AdsLoader,
    AdsRequest: function(){},
    AdsRenderingSettings: function(){},
    AdsManagerLoadedEvent: { Type: { ADS_MANAGER_LOADED: 'adsManagerLoaded' } },
    AdEvent: { Type: { ALL_ADS_COMPLETED: 'allAdsCompleted', COMPLETE: 'complete', CONTENT_RESUME_REQUESTED: 'contentResumeRequested', LOADED: 'loaded', STARTED: 'started' } },
    AdErrorEvent: { Type: { AD_ERROR: 'adError' } },
    ViewMode: { NORMAL: 'normal', FULLSCREEN: 'fullscreen' },
    settings: { setVpaidMode: noop, setLocale: noop, setDisableCustomPlaybackForIOS10Plus: noop, setNumRedirects: noop }
  };
})();"#;

const INSTREAM_AD_STATUS_JS: &[u8] = b"window.google_ad_status = 1;\n";

const PREVENT_BAB_JS: &[u8] = br#"(function(){
  var noop = function(){};
  window.blockAdBlock = window.fuckAdBlock = {
    on: function(detected, fn){ if (!detected && typeof fn === 'function') { setTimeout(fn, 1); } return this; },
    onDetected: function(){ return this; },
    onNotDetected: function(fn){ if (typeof fn === 'function') { setTimeout(fn, 1); } return this; },
    check: noop, emitEvent: noop, clearEvent: noop, setOption: noop
  };
})();"#;

const POPADS_DUMMY_JS: &[u8] = b"window.PopAds = {}; window.popns = 'popns';\n";

const GOOGLETAG_GPT_JS: &[u8] = br#"(function(){
  var noop = function(){ return slot; };
  var slot = { addService: noop, setTargeting: noop, clearTargeting: noop, setCollapseEmptyDiv: noop, defineSizeMapping: noop, setClickUrl: noop, getSlotElementId: function(){ return ''; }, getAdUnitPath: function(){ return ''; } };
  var pubads = { enableSingleRequest: function(){}, enableAsyncRendering: function(){}, collapseEmptyDivs: function(){}, setTargeting: function(){ return pubads; }, clearTargeting: function(){ return pubads; }, addEventListener: function(){ return pubads; }, removeEventListener: function(){}, refresh: function(){}, setCentering: function(){}, setForceSafeFrame: function(){}, disableInitialLoad: function(){}, getSlots: function(){ return []; } };
  var gt = window.googletag = window.googletag || {};
  gt.apiReady = true;
  gt.pubadsReady = true;
  gt.cmd = gt.cmd || [];
  gt.cmd.push = function(fn){ if (typeof fn === 'function') { try { fn(); } catch(e){} } return 1; };
  gt.defineSlot = function(){ return slot; };
  gt.defineOutOfPageSlot = function(){ return slot; };
  gt.destroySlots = function(){ return true; };
  gt.pubads = function(){ return pubads; };
  gt.companionAds = function(){ return { setRefreshUnfilledSlots: function(){} }; };
  gt.content = function(){ return { setContent: function(){} }; };
  gt.enableServices = function(){};
  gt.display = function(){};
  gt.sizeMapping = function(){ return { addSize: function(){ return this; }, build: function(){ return []; } }; };
})();"#;

const FB_EVENTS_JS: &[u8] = br#"(function(){
  var fbq = function(){};
  fbq.loaded = true;
  fbq.version = '2.0';
  fbq.queue = [];
  fbq.push = function(){};
  window.fbq = window._fbq = fbq;
})();"#;

const PREBID_JS: &[u8] = br#"(function(){
  var pbjs = window.pbjs = window.pbjs || {};
  pbjs.que = pbjs.que || [];
  pbjs.que.push = function(fn){ if (typeof fn === 'function') { try { fn(); } catch(e){} } return 1; };
  pbjs.requestBids = function(o){ if (o && typeof o.bidsBackHandler === 'function') { setTimeout(function(){ o.bidsBackHandler({}); }, 1); } };
  pbjs.addAdUnits = function(){};
  pbjs.setTargetingForGPTAsync = function(){};
  pbjs.getHighestCpmBids = function(){ return []; };
  pbjs.setConfig = function(){};
})();"#;

const HOTJAR_JS: &[u8] = b"window.hj = window.hj || function(){}; window.hj.q = []; window._hjSettings = window._hjSettings || {};\n";
const CLARITY_JS: &[u8] = b"window.clarity = window.clarity || function(){};\n";
const CRITEO_JS: &[u8] = b"window.Criteo = { DisplayAd: function(){}, SetLineItemRanges: function(){}, RequestBids: function(a,cb){ if(typeof cb==='function') setTimeout(cb,1); }, SetTargeting: function(){} };\n";
const TABOOLA_JS: &[u8] = b"window._taboola = window._taboola || []; window._taboola.push = function(){ return 1; }; window.TRC = window.TRC || {};\n";
const OUTBRAIN_JS: &[u8] = b"window.OBR = window.OBR || { extern: { researchWidget: function(){}, reloadWidget: function(){} } };\n";
const SENTRY_JS: &[u8] = b"window.Sentry = window.Sentry || { init: function(){}, captureException: function(){}, captureMessage: function(){}, configureScope: function(){}, withScope: function(){}, addBreadcrumb: function(){} };\n";
const NOOP_VAST_XML: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><VAST version=\"2.0\"/>";
const NOOP_VMAP_XML: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><vmap:VMAP xmlns:vmap=\"http://www.iab.net/videosuite/vmap\" version=\"1.0\"/>";

/// Looks up an AdGuard / uBlock Origin `$redirect` resource by name (normalizing aliases & version suffixes).
pub fn lookup_surrogate(raw_name: &str) -> SurrogateResource {
    // Strip optional `:priority` suffix (e.g. `noopjs:10`)
    let base = raw_name
        .split(':')
        .next()
        .unwrap_or(raw_name)
        .trim()
        .to_ascii_lowercase();

    match base.as_str() {
        "noopjs" | "noop.js" | "empty" => SurrogateResource {
            canonical_name: "noopjs",
            content_type: "application/javascript; charset=utf-8",
            body: NOOP_JS,
        },
        "noopcss" | "noop.css" => SurrogateResource {
            canonical_name: "noopcss",
            content_type: "text/css; charset=utf-8",
            body: NOOP_CSS,
        },
        "nooptext" | "noop.txt" => SurrogateResource {
            canonical_name: "nooptext",
            content_type: "text/plain; charset=utf-8",
            body: b"",
        },
        "noopjson" | "noop.json" => SurrogateResource {
            canonical_name: "noopjson",
            content_type: "application/json; charset=utf-8",
            body: NOOP_JSON,
        },
        "noopframe" | "noop.html" | "noop-0.1s.mp3" | "noop-1s.mp4" | "noopmp3-0.1s"
        | "noopmp4-1s" => SurrogateResource {
            canonical_name: "noopframe",
            content_type: "text/html; charset=utf-8",
            body: NOOP_HTML,
        },
        "1x1-transparent.gif" | "1x1.gif" | "transparent.gif" => SurrogateResource {
            canonical_name: "1x1-transparent.gif",
            content_type: "image/gif",
            body: TRANSPARENT_1X1_GIF,
        },
        "2x2-transparent.png" | "2x2.png" | "32x32-transparent.png" | "32x32.png" => {
            SurrogateResource {
                canonical_name: "2x2-transparent.png",
                content_type: "image/png",
                body: TRANSPARENT_2X2_PNG,
            }
        }
        "googlesyndication-adsbygoogle"
        | "googlesyndication_adsbygoogle.js"
        | "adsbygoogle.js" => SurrogateResource {
            canonical_name: "googlesyndication-adsbygoogle",
            content_type: "application/javascript; charset=utf-8",
            body: ADSBYGOOGLE_JS,
        },
        "google-analytics-analytics"
        | "google-analytics_analytics.js"
        | "analytics.js" => SurrogateResource {
            canonical_name: "google-analytics-analytics",
            content_type: "application/javascript; charset=utf-8",
            body: GA_ANALYTICS_JS,
        },
        "google-analytics-ga" | "google-analytics_ga.js" => SurrogateResource {
            canonical_name: "google-analytics-ga",
            content_type: "application/javascript; charset=utf-8",
            body: GA_LEGACY_JS,
        },
        "googletagmanager-gtm" | "googletagmanager_gtm.js" | "gtm.js" => SurrogateResource {
            canonical_name: "googletagmanager-gtm",
            content_type: "application/javascript; charset=utf-8",
            body: GTM_JS,
        },
        "scorecardresearch-beacon" | "scorecardresearch_beacon.js" => SurrogateResource {
            canonical_name: "scorecardresearch-beacon",
            content_type: "application/javascript; charset=utf-8",
            body: SCORECARD_JS,
        },
        "amazon-apstag" | "amazon_apstag.js" => SurrogateResource {
            canonical_name: "amazon-apstag",
            content_type: "application/javascript; charset=utf-8",
            body: APSTAG_JS,
        },
        "google-ima3" | "googlesyndication-ima3" => SurrogateResource {
            canonical_name: "google-ima3",
            content_type: "application/javascript; charset=utf-8",
            body: GOOGLE_IMA3_JS,
        },
        "doubleclick-instream-ad-status" | "doubleclick_instream_ad_status.js" => {
            SurrogateResource {
                canonical_name: "doubleclick-instream-ad-status",
                content_type: "application/javascript; charset=utf-8",
                body: INSTREAM_AD_STATUS_JS,
            }
        }
        "prevent-bab" | "bab-defuser" | "nofab" | "prevent-fab-3.2.0" => SurrogateResource {
            canonical_name: "prevent-bab",
            content_type: "application/javascript; charset=utf-8",
            body: PREVENT_BAB_JS,
        },
        "popads-dummy" | "popads.net.js" => SurrogateResource {
            canonical_name: "popads-dummy",
            content_type: "application/javascript; charset=utf-8",
            body: POPADS_DUMMY_JS,
        },
        "googletagservices-gpt" | "googletagservices_gpt.js" | "gpt.js" | "gpt" => {
            SurrogateResource {
                canonical_name: "googletagservices-gpt",
                content_type: "application/javascript; charset=utf-8",
                body: GOOGLETAG_GPT_JS,
            }
        }
        "fb-fbevents" | "facebook-fbevents" | "fbevents.js" => SurrogateResource {
            canonical_name: "fb-fbevents",
            content_type: "application/javascript; charset=utf-8",
            body: FB_EVENTS_JS,
        },
        "prebid" | "prebid.js" | "pbjs" => SurrogateResource {
            canonical_name: "prebid",
            content_type: "application/javascript; charset=utf-8",
            body: PREBID_JS,
        },
        "hotjar" | "hotjar.js" => SurrogateResource {
            canonical_name: "hotjar",
            content_type: "application/javascript; charset=utf-8",
            body: HOTJAR_JS,
        },
        "clarity" | "clarity.js" => SurrogateResource {
            canonical_name: "clarity",
            content_type: "application/javascript; charset=utf-8",
            body: CLARITY_JS,
        },
        "criteo" | "criteo.js" => SurrogateResource {
            canonical_name: "criteo",
            content_type: "application/javascript; charset=utf-8",
            body: CRITEO_JS,
        },
        "taboola" | "taboola.js" => SurrogateResource {
            canonical_name: "taboola",
            content_type: "application/javascript; charset=utf-8",
            body: TABOOLA_JS,
        },
        "outbrain" | "outbrain.js" => SurrogateResource {
            canonical_name: "outbrain",
            content_type: "application/javascript; charset=utf-8",
            body: OUTBRAIN_JS,
        },
        "sentry" | "sentry.js" => SurrogateResource {
            canonical_name: "sentry",
            content_type: "application/javascript; charset=utf-8",
            body: SENTRY_JS,
        },
        "noopvast-2.0" | "noopvast-3.0" | "noopvast-4.0" | "noop-vast2.xml" | "noop-vast3.xml" => {
            SurrogateResource {
                canonical_name: "noopvast-2.0",
                content_type: "application/xml; charset=utf-8",
                body: NOOP_VAST_XML,
            }
        }
        "noopvmap-1.0" | "noop-vmap1.xml" => SurrogateResource {
            canonical_name: "noopvmap-1.0",
            content_type: "application/xml; charset=utf-8",
            body: NOOP_VMAP_XML,
        },
        _ => SurrogateResource {
            canonical_name: "noopjs",
            content_type: "application/javascript; charset=utf-8",
            body: NOOP_JS,
        },
    }
}
