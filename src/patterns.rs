//! All regexes used by the scoring engine, compiled once per run.
//! Attacker-dependent patterns bake in the (escaped) canary host.

use regex::Regex;

pub struct Patterns {
    // Attacker-dependent (header dump / body).
    pub redirect: Regex,
    pub absolute_url: Regex,
    pub cors: Regex,
    // Static content signals.
    pub auth_surface: Regex,
    pub sensitive_ctx: Regex,
    pub routing: Regex,
    /// Narrower routing set used for the web-cache-deception check (no `unauthorized`).
    pub cache_deception_body: Regex,
    pub cache_signal: Regex,
    pub cache_control: Regex,
    // Extraction helpers.
    pub title: Regex,
    pub tag: Regex,
    pub content_length: Regex,
}

impl Patterns {
    pub fn new(attacker: &str) -> Self {
        let a = regex::escape(attacker);
        Patterns {
            redirect: Regex::new(&format!(
                r"(?im)^location:\s*(?:https?:)?//{a}|^refresh:.*{a}"
            ))
            .expect("redirect regex"),
            absolute_url: Regex::new(&format!(
                r"(?i)(?:canonical|og:url|twitter:url|base href|form action|href=|src=).*{a}"
            ))
            .expect("absolute_url regex"),
            cors: Regex::new(&format!(
                r"(?im)^access-control-allow-origin:\s*https?://{a}\s*$"
            ))
            .expect("cors regex"),
            auth_surface: Regex::new(
                r"(?i)password reset|forgot password|reset password|verify email|verification|magic link|signin|login",
            )
            .expect("auth regex"),
            sensitive_ctx: Regex::new(r"(?i)set-cookie:|csrf|token|session").expect("sensitive regex"),
            routing: Regex::new(r"(?i)internal|staging|dev|admin|forbidden|unauthorized")
                .expect("routing regex"),
            cache_deception_body: Regex::new(r"(?i)internal|staging|dev|admin|forbidden")
                .expect("cache deception body regex"),
            cache_signal: Regex::new(r"(?i)Age:|X-Cache:|CF-Cache-Status:|Cache-Status:")
                .expect("cache signal regex"),
            cache_control: Regex::new(r"(?im)^(?:cache-control:|pragma:|expires:)")
                .expect("cache control regex"),
            title: Regex::new(r"(?is)<title[^>]*>(.*?)</title>").expect("title regex"),
            tag: Regex::new(r"<[^>]*>").expect("tag regex"),
            content_length: Regex::new(r"(?im)^content-length:\s*(\d+)").expect("cl regex"),
        }
    }
}
