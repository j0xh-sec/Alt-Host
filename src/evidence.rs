//! Per-finding evidence files: request/response context an analyst can read.

use std::path::Path;

use regex::Regex;

use crate::http::FetchResult;

const CACHE_SIGNAL_PREFIXES: &[&str] = &[
    "age:",
    "x-cache:",
    "cf-cache-status:",
    "cache-status:",
    "via:",
    "server:",
    "cdn-cache-control:",
    "surrogate-control:",
    "vary:",
];

/// Collect notable cache-related header lines, joined with ';'.
fn cache_signals(raw_headers: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for line in raw_headers.lines() {
        let lower = line.to_ascii_lowercase();
        if CACHE_SIGNAL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
            parts.push(line.trim_end());
        }
    }
    parts.join(";")
}

/// First 60 body lines that match the canary or a notable marker, with line numbers.
fn body_preview(body: &str, attacker: &str) -> String {
    let pattern = format!(
        r"(?i){}|password reset|forgot password|reset password|verify email|verification|magic link|signin|login|canonical|og:url|base href|action=|href=|src=|internal|staging|dev|admin",
        regex::escape(attacker)
    );
    let re = match Regex::new(&pattern) {
        Ok(r) => r,
        Err(_) => return String::new(),
    };
    let mut out: Vec<String> = Vec::new();
    for (idx, line) in body.lines().enumerate() {
        if re.is_match(line) {
            out.push(format!("{}:{}", idx + 1, line));
            if out.len() >= 60 {
                break;
            }
        }
    }
    out.join("\n")
}

/// Write a single evidence file describing one (target, mode) finding.
#[allow(clippy::too_many_arguments)]
pub async fn write_evidence(
    path: &Path,
    target_url: &str,
    mode: &str,
    severity: &str,
    score: i32,
    findings: &str,
    baseline: &FetchResult,
    test: &FetchResult,
    attacker: &str,
) {
    let mut doc = String::new();
    doc.push_str(&format!("URL: {target_url}\n"));
    doc.push_str(&format!("MODE: {mode}\n"));
    doc.push_str(&format!("SEVERITY: {severity}\n"));
    doc.push_str(&format!("SCORE: {score}\n"));
    doc.push_str(&format!("FINDINGS: {findings}\n\n"));

    doc.push_str("=== BASELINE CACHE SIGNALS ===\n");
    doc.push_str(&cache_signals(&baseline.raw_headers));
    doc.push_str("\n\n");

    doc.push_str("=== MUTATED CACHE SIGNALS ===\n");
    doc.push_str(&cache_signals(&test.raw_headers));
    doc.push_str("\n\n");

    doc.push_str("=== BASELINE HEADERS ===\n");
    doc.push_str(&baseline.raw_headers);
    doc.push('\n');

    doc.push_str("=== MUTATED HEADERS ===\n");
    doc.push_str(&test.raw_headers);
    doc.push('\n');

    doc.push_str("=== MUTATED BODY MATCH PREVIEW ===\n");
    doc.push_str(&body_preview(&test.body, attacker));
    doc.push('\n');

    let _ = tokio::fs::write(path, doc).await;
}
