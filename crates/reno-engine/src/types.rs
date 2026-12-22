use crate::domain::{is_third_party, normalize_host};
use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum ResourceType {
    Document = 1 << 0,
    Subdocument = 1 << 1,
    Script = 1 << 2,
    Stylesheet = 1 << 3,
    Image = 1 << 4,
    Font = 1 << 5,
    Media = 1 << 6,
    XmlHttpRequest = 1 << 7,
    WebSocket = 1 << 8,
    Ping = 1 << 9,
    Object = 1 << 10,
    Other = 1 << 11,
}

impl ResourceType {
    pub const ALL_MASK: u16 = 0x0FFF;

    #[inline]
    pub const fn bit(self) -> u16 {
        self as u16
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Subdocument => "subdocument",
            Self::Script => "script",
            Self::Stylesheet => "stylesheet",
            Self::Image => "image",
            Self::Font => "font",
            Self::Media => "media",
            Self::XmlHttpRequest => "xhr",
            Self::WebSocket => "websocket",
            Self::Ping => "ping",
            Self::Object => "object",
            Self::Other => "other",
        }
    }

    pub fn from_option_name(name: &str) -> Option<Self> {
        match name {
            "document" | "doc" => Some(Self::Document),
            "subdocument" | "frame" => Some(Self::Subdocument),
            "script" => Some(Self::Script),
            "stylesheet" | "css" => Some(Self::Stylesheet),
            "image" | "img" => Some(Self::Image),
            "font" => Some(Self::Font),
            "media" => Some(Self::Media),
            "xmlhttprequest" | "xhr" | "fetch" => Some(Self::XmlHttpRequest),
            "websocket" => Some(Self::WebSocket),
            "ping" | "beacon" => Some(Self::Ping),
            "object" | "object-subrequest" => Some(Self::Object),
            "other" => Some(Self::Other),
            _ => None,
        }
    }

    pub fn infer(
        url: &str,
        sec_fetch_dest: Option<&str>,
        accept: Option<&str>,
        is_websocket: bool,
    ) -> Self {
        if is_websocket {
            return Self::WebSocket;
        }
        if let Some(dest) = sec_fetch_dest {
            match dest.to_ascii_lowercase().as_str() {
                "document" | "navigate" => return Self::Document,
                "iframe" | "frame" | "fencedframe" => return Self::Subdocument,
                "script" | "worker" | "sharedworker" | "serviceworker" => return Self::Script,
                "style" => return Self::Stylesheet,
                "image" => return Self::Image,
                "font" => return Self::Font,
                "audio" | "video" | "track" => return Self::Media,
                "object" | "embed" => return Self::Object,
                "report" => return Self::Ping,
                "empty" => return Self::XmlHttpRequest,
                _ => {}
            }
        }

        let path = url.split('?').next().unwrap_or(url).to_ascii_lowercase();
        if path.ends_with(".js") || path.ends_with(".mjs") {
            return Self::Script;
        }
        if path.ends_with(".css") {
            return Self::Stylesheet;
        }
        if path.ends_with(".png")
            || path.ends_with(".jpg")
            || path.ends_with(".jpeg")
            || path.ends_with(".gif")
            || path.ends_with(".webp")
            || path.ends_with(".svg")
            || path.ends_with(".ico")
            || path.ends_with(".avif")
        {
            return Self::Image;
        }
        if path.ends_with(".woff")
            || path.ends_with(".woff2")
            || path.ends_with(".ttf")
            || path.ends_with(".otf")
        {
            return Self::Font;
        }
        if path.ends_with(".mp4")
            || path.ends_with(".webm")
            || path.ends_with(".m3u8")
            || path.ends_with(".mp3")
        {
            return Self::Media;
        }

        if let Some(acc) = accept {
            let lower = acc.to_ascii_lowercase();
            if lower.contains("text/html") || lower.contains("application/xhtml") {
                return Self::Document;
            }
            if lower.contains("text/css") {
                return Self::Stylesheet;
            }
            if lower.contains("image/") {
                return Self::Image;
            }
            if lower.contains("application/json") {
                return Self::XmlHttpRequest;
            }
        }

        Self::Other
    }

    pub fn estimated_saved_bytes(self) -> u64 {
        match self {
            Self::Script => 38_000,
            Self::Image => 45_000,
            Self::Media => 180_000,
            Self::Subdocument => 32_000,
            Self::Stylesheet => 18_000,
            Self::Font => 40_000,
            Self::Document => 52_000,
            Self::XmlHttpRequest => 8_000,
            Self::Ping => 1_500,
            Self::WebSocket => 12_000,
            Self::Object => 30_000,
            Self::Other => 6_000,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RequestContext {
    pub url: String,
    pub host: String,
    pub source_host: Option<String>,
    pub resource_type: ResourceType,
    pub is_third_party: bool,
    pub method: String,
}

impl RequestContext {
    pub fn new(
        url: impl Into<String>,
        host: impl AsRef<str>,
        source_host: Option<&str>,
        resource_type: ResourceType,
    ) -> Self {
        Self::with_method(url, host, source_host, resource_type, "GET")
    }

    pub fn with_method(
        url: impl Into<String>,
        host: impl AsRef<str>,
        source_host: Option<&str>,
        resource_type: ResourceType,
        method: &str,
    ) -> Self {
        let host_norm = normalize_host(host.as_ref());
        let src_norm = source_host.map(normalize_host).filter(|s| !s.is_empty());
        let third_party = is_third_party(&host_norm, src_norm.as_deref());
        Self {
            url: url.into(),
            host: host_norm,
            source_host: src_norm,
            resource_type,
            is_third_party: third_party,
            method: method.to_ascii_lowercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    pub raw: String,
    pub filter_list: String,
    pub important: bool,
    pub empty: bool,
    pub redirect: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkDecision {
    Allowed {
        exception: Option<MatchedRule>,
    },
    Blocked {
        rule: MatchedRule,
    },
    Redirected {
        rule: MatchedRule,
        resource_name: String,
    },
}

impl NetworkDecision {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. } | Self::Redirected { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ScriptletCall {
    pub name: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HtmlFilterSpec {
    pub tag: String,
    pub attr_filters: Vec<(String, Option<String>)>,
    pub tag_content: Option<String>,
    pub max_length: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlFilterAction {
    pub spec: HtmlFilterSpec,
    pub raw: String,
    pub filter_list: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CosmeticResult {
    pub hide_selectors: Vec<String>,
    pub css_injections: Vec<String>,
    pub procedural_selectors: Vec<String>,
    pub scriptlets: Vec<ScriptletCall>,
    pub html_rules: Vec<HtmlFilterAction>,
    pub elemhide_disabled: bool,
    pub generichide_disabled: bool,
}

impl CosmeticResult {
    pub fn is_empty(&self) -> bool {
        self.hide_selectors.is_empty()
            && self.css_injections.is_empty()
            && self.procedural_selectors.is_empty()
            && self.scriptlets.is_empty()
            && self.html_rules.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct ReplaceAction {
    pub regex: Regex,
    pub replacement: String,
    pub raw: String,
    pub filter_list: String,
}

#[derive(Debug, Clone, Default)]
pub struct ResponseDirectives {
    pub csp_policies: Vec<(String, String)>, // (policy, filter_list)
    pub strip_headers: Vec<String>,
    pub replace_actions: Vec<ReplaceAction>,
}

impl ResponseDirectives {
    pub fn is_empty(&self) -> bool {
        self.csp_policies.is_empty()
            && self.strip_headers.is_empty()
            && self.replace_actions.is_empty()
    }
}
