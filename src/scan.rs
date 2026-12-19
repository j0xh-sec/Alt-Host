//! Signal scoring and per-target scanning.

use std::path::Path;

use reqwest::Client;

use crate::cli::Config;
use crate::evidence;
use crate::http::{self, FetchResult};
use crate::patterns::Patterns;
use crate::util;

/// Final per-target outcome written to the result files.
#[derive(Clone)]
pub struct ScanResult {
    pub url: String,
    pub code: String,
    pub severity: String,
    pub score: i32,
    pub mode: String,
    pub findings: String,
}

fn format_code(status: u16) -> String {
    if status == 0 {
        "000".to_string()
    } else {
        status.to_string()
    }
}

fn severity_for(score: i32) -> &'static str {
    if score >= 12 {
        "high-signal"
    } else if score >= 6 {
        "medium-signal"
    } else if score > 0 {
        "low-signal"
    } else {
        "clean"
    }
}

fn has_prefix(findings: &[String], prefixes: &[&str]) -> bool {
    findings
        .iter()
        .any(|f| prefixes.iter().any(|p| f.starts_with(p)))
}

/// Compare a baseline response against a mutated one and produce
/// `(severity, score, findings_joined)`.
pub fn collect_findings(
    baseline: &FetchResult,
    test: &FetchResult,
    pats: &Patterns,
    attacker_lc: &str,
    mode: &str,
) -> (String, i32, String) {
    let mut findings: Vec<String> = Vec::new();
    let mut score = 0i32;

    let base_hdr_lc = baseline.raw_headers.to_lowercase();
    let test_hdr_lc = test.raw_headers.to_lowercase();
    let base_body_lc = baseline.body.to_lowercase();
    let test_body_lc = test.body.to_lowercase();

    // Reflection of the canary.
    if test_hdr_lc.contains(attacker_lc) && !base_hdr_lc.contains(attacker_lc) {
        findings.push(format!("header_reflection:{mode}"));
        score += 3;
    }
    if test_body_lc.contains(attacker_lc) && !base_body_lc.contains(attacker_lc) {
        findings.push(format!("body_reflection:{mode}"));
        score += 2;
    }

    // Redirect / Refresh poisoning.
    if pats.redirect.is_match(&test.raw_headers) && !pats.redirect.is_match(&baseline.raw_headers) {
        findings.push(format!("redirect_poisoning:{mode}"));
        score += 5;
    }

    // Absolute-URL poisoning in body.
    if pats.absolute_url.is_match(&test.body) && !pats.absolute_url.is_match(&baseline.body) {
        findings.push(format!("absolute_url_poisoning:{mode}"));
        score += 4;
    }

    // CORS origin reflection.
    if pats.cors.is_match(&test.raw_headers) && !pats.cors.is_match(&baseline.raw_headers) {
        findings.push(format!("cors_origin_reflection:{mode}"));
        score += 4;
    }

    // Auth surface present in the response body.
    if pats.auth_surface.is_match(&test.body) {
        findings.push(format!("auth_surface:{mode}"));
        score += 1;
    }

    // Sensitive context in headers (cookies/tokens/sessions).
    if pats.sensitive_ctx.is_match(&test.raw_headers) {
        findings.push(format!("sensitive_context:{mode}"));
        score += 1;
    }

    // Status / title / length diffs.
    let base_code = format_code(baseline.status);
    let test_code = format_code(test.status);
    if base_code != test_code {
        findings.push(format!("status_diff:{base_code}->{test_code}:{mode}"));
        score += 3;
    }

    let base_title = util::extract_title(&baseline.body, &pats.title, &pats.tag);
    let test_title = util::extract_title(&test.body, &pats.title, &pats.tag);
    if !base_title.is_empty() && !test_title.is_empty() && base_title != test_title {
        findings.push(format!("title_diff:{mode}"));
        score += 2;
    }

    let base_len = util::extract_content_length(&baseline.raw_headers, &pats.content_length);
    let test_len = util::extract_content_length(&test.raw_headers, &pats.content_length);
    if !base_len.is_empty() && !test_len.is_empty() && base_len != test_len {
        findings.push(format!("content_length_diff:{mode}"));
        score += 1;
    }

    // Routing / vhost confusion leaking internal markers.
    if pats.routing.is_match(&test.body) && !pats.routing.is_match(&baseline.body) {
        findings.push(format!("routing_or_vhost_signal:{mode}"));
        score += 3;
    }

    // Cache-poisoning amplifier: cache markers + any reflection/poisoning.
    if pats.cache_signal.is_match(&test.raw_headers)
        && has_prefix(
            &findings,
            &[
                "header_reflection",
                "body_reflection",
                "redirect_poisoning",
                "absolute_url_poisoning",
            ],
        )
    {
        findings.push(format!("cache_poisoning_signal:{mode}"));
        score += 2;
    }

    // Web cache deception: cacheable response exposing internal markers.
    if pats.cache_control.is_match(&test.raw_headers)
        && pats.cache_deception_body.is_match(&test.body)
        && !pats.cache_deception_body.is_match(&baseline.body)
    {
        findings.push(format!("web_cache_deception:{mode}"));
        score += 7;
    }

    // Password-reset poisoning candidate: auth surface + a reflection vector.
    if has_prefix(&findings, &["auth_surface"])
        && has_prefix(
            &findings,
            &[
                "redirect_poisoning",
                "absolute_url_poisoning",
                "header_reflection",
            ],
        )
    {
        findings.push(format!("reset_poisoning_candidate:{mode}"));
        score += 5;
    }

    let severity = severity_for(score).to_string();
    let joined = if findings.is_empty() {
        String::new()
    } else {
        findings.join(",")
    };
    (severity, score, joined)
}

/// Scan a single target across all requested header modes.
#[allow(clippy::too_many_arguments)]
pub async fn scan_target(
    client: &Client,
    cfg: &Config,
    pats: &Patterns,
    modes: &[String],
    attacker_lc: &str,
    raw_dir: &Path,
    evidence_dir: &Path,
    target_url: &str,
) -> ScanResult {
    let baseline = http::fetch(client, cfg, target_url, "baseline")
        .await
        .unwrap_or(FetchResult {
            status: 0,
            raw_headers: String::new(),
            body: String::new(),
        });
    let baseline_code = format_code(baseline.status);

    let mut best = ScanResult {
        url: target_url.to_string(),
        code: baseline_code.clone(),
        severity: "clean".to_string(),
        score: 0,
        mode: "-".to_string(),
        findings: "-".to_string(),
    };

    for mode in modes {
        let test = match http::fetch(client, cfg, target_url, mode).await {
            Some(t) => t,
            None => continue, // unknown mode
        };

        let (severity, score, findings) =
            collect_findings(&baseline, &test, pats, attacker_lc, mode);

        if score > best.score {
            best.score = score;
            best.severity = severity.clone();
            best.findings = if findings.is_empty() {
                "-".to_string()
            } else {
                findings.clone()
            };
            best.mode = mode.clone();
        }

        if severity != "clean" || cfg.keep_clean {
            let safe = util::safe_name(&format!("{target_url}__{mode}"));
            let _ = tokio::fs::write(
                raw_dir.join(format!("{safe}.headers.txt")),
                &test.raw_headers,
            )
            .await;
            let _ = tokio::fs::write(raw_dir.join(format!("{safe}.body.txt")), &test.body).await;
            evidence::write_evidence(
                &evidence_dir.join(format!("{safe}.evidence.txt")),
                target_url,
                mode,
                &severity,
                score,
                &findings,
                &baseline,
                &test,
                &cfg.attacker_host,
            )
            .await;
        }
    }

    if cfg.keep_clean {
        let bsafe = util::safe_name(&format!("{target_url}__baseline"));
        let _ = tokio::fs::write(
            raw_dir.join(format!("{bsafe}.headers.txt")),
            &baseline.raw_headers,
        )
        .await;
        let _ = tokio::fs::write(raw_dir.join(format!("{bsafe}.body.txt")), &baseline.body).await;
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patterns::Patterns;

    fn fr(status: u16, raw: &str, body: &str) -> FetchResult {
        FetchResult {
            status,
            raw_headers: raw.to_string(),
            body: body.to_string(),
        }
    }

    #[test]
    fn severity_thresholds() {
        assert_eq!(severity_for(0), "clean");
        assert_eq!(severity_for(5), "low-signal");
        assert_eq!(severity_for(6), "medium-signal");
        assert_eq!(severity_for(12), "high-signal");
    }

    #[test]
    fn format_code_pads_zero() {
        assert_eq!(format_code(0), "000");
        assert_eq!(format_code(200), "200");
    }

    #[test]
    fn identical_responses_are_clean() {
        let p = Patterns::new("canary.evil.test");
        let base = fr(
            200,
            "HTTP/1.1 200\r\ncontent-length: 10\r\n",
            "<html>ok</html>",
        );
        let test = fr(
            200,
            "HTTP/1.1 200\r\ncontent-length: 10\r\n",
            "<html>ok</html>",
        );
        let (sev, score, _) = collect_findings(&base, &test, &p, "canary.evil.test", "host");
        assert_eq!(score, 0);
        assert_eq!(sev, "clean");
    }

    #[test]
    fn reflected_canonical_is_high_signal() {
        let p = Patterns::new("canary.evil.test");
        let base = fr(
            200,
            "HTTP/1.1 200\r\ncontent-length: 40\r\n",
            r#"<link rel="canonical" href="https://real.test/">"#,
        );
        let test = fr(
            200,
            "HTTP/1.1 200\r\ncontent-length: 40\r\n",
            r#"<link rel="canonical" href="https://canary.evil.test/"> forgot password login"#,
        );
        let (sev, score, findings) =
            collect_findings(&base, &test, &p, "canary.evil.test", "x-forwarded-host");
        assert!(score >= 12, "score was {score}: {findings}");
        assert_eq!(sev, "high-signal");
        assert!(findings.contains("body_reflection"));
        assert!(findings.contains("absolute_url_poisoning"));
        assert!(findings.contains("reset_poisoning_candidate"));
    }

    #[test]
    fn redirect_location_poisoning_detected() {
        let p = Patterns::new("canary.evil.test");
        let base = fr(
            302,
            "HTTP/1.1 302\r\nlocation: https://real.test/dash\r\n",
            "",
        );
        let test = fr(
            302,
            "HTTP/1.1 302\r\nlocation: https://canary.evil.test/dash\r\n",
            "",
        );
        let (_, score, findings) = collect_findings(&base, &test, &p, "canary.evil.test", "host");
        assert!(findings.contains("redirect_poisoning"), "{findings}");
        assert!(score >= 5);
    }
}
