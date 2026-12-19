//! Small pure helpers: name sanitizing, JSON escaping, canary generation,
//! and title / content-length extraction.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::time::{SystemTime, UNIX_EPOCH};

/// Turn an arbitrary target string into a filesystem-safe artifact name.
/// Long names are shortened and suffixed with a short stable hash.
pub fn safe_name(name: &str) -> String {
    let mut name = name.to_string();
    if name.len() > 100 {
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        let short = format!("{:08x}", (hasher.finish() & 0xffff_ffff));
        name = format!("{}_{}", &name[..60], short);
    }
    // Strip http(s):// then replace anything outside [A-Za-z0-9._-] with '_'.
    let stripped = name
        .strip_prefix("https://")
        .or_else(|| name.strip_prefix("http://"))
        .unwrap_or(&name);
    stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Escape a string for embedding inside a JSON string literal.
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

/// Generate a unique-ish canary host of the form `canary-<ts>-<rand>.alt.host`.
pub fn generate_random_canary() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ts = now.as_secs();
    // Derive a 1000..=9999 value from sub-second entropy; no rand crate needed.
    let rand = 1000 + (now.subsec_nanos() % 9000);
    format!("canary-{ts}-{rand}.alt.host")
}

/// Extract and clean the first `<title>…</title>` from an HTML body (max 200 chars).
pub fn extract_title(body: &str, title_re: &regex::Regex, tag_re: &regex::Regex) -> String {
    let joined = body.replace('\n', " ");
    if let Some(cap) = title_re.captures(&joined) {
        let raw = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let cleaned = tag_re.replace_all(raw, "");
        cleaned.chars().take(200).collect()
    } else {
        String::new()
    }
}

/// Last `Content-Length` value present in a raw header dump.
pub fn extract_content_length(raw_headers: &str, cl_re: &regex::Regex) -> String {
    cl_re
        .captures_iter(raw_headers)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_name_strips_scheme_and_sanitizes() {
        assert_eq!(safe_name("https://a.b/c?d=e"), "a.b_c_d_e");
        assert_eq!(safe_name("http://x__y"), "x__y");
    }

    #[test]
    fn safe_name_shortens_long_input() {
        let long = format!("https://{}", "a".repeat(200));
        let out = safe_name(&long);
        assert!(out.len() <= 69, "got len {}", out.len());
    }

    #[test]
    fn json_escape_handles_specials() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn content_length_takes_last() {
        let re = regex::Regex::new(r"(?im)^content-length:\s*(\d+)").unwrap();
        let raw = "content-length: 10\r\ncontent-length: 42\r\n";
        assert_eq!(extract_content_length(raw, &re), "42");
    }

    #[test]
    fn title_extracted_and_cleaned() {
        let title = regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap();
        let tag = regex::Regex::new(r"<[^>]*>").unwrap();
        assert_eq!(
            extract_title("<title>Hi <b>there</b></title>", &title, &tag),
            "Hi there"
        );
    }
}
