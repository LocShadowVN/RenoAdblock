pub mod domain;
pub mod engine;
pub mod parser;
pub mod removeparam;
pub mod scriptlets;
pub mod starter;
pub mod surrogates;
pub mod types;
pub mod updater;

pub use domain::{domain_matches, extract_registrable_domain, is_third_party, normalize_host};
pub use engine::{EngineStats, FilterEngine, FilterEngineBuilder, TestReport};
pub use scriptlets::{
    build_html_injection_parts, build_html_injection_payload, render_scriptlet, HtmlInjectionParts,
};
pub use starter::BUILTIN_STARTER_RULES;
pub use surrogates::{lookup_surrogate, SurrogateResource};
pub use types::{
    CosmeticResult, HtmlFilterAction, HtmlFilterSpec, MatchedRule, NetworkDecision, ReplaceAction,
    RequestContext, ResourceType, ResponseDirectives, ScriptletCall,
};
pub use updater::{FilterUpdateResult, FilterUpdater};
