//! Result serialization (txt/csv/jsonl) and the optional HTML report.

use std::path::Path;

use crate::scan::ScanResult;
use crate::util;

pub const CSV_HEADER: &str =
    "\"url\",\"http_code\",\"severity\",\"score\",\"best_mode\",\"findings\"";

pub fn txt_line(r: &ScanResult) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}",
        r.url, r.code, r.severity, r.score, r.mode, r.findings
    )
}

pub fn csv_line(r: &ScanResult) -> String {
    format!(
        "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"",
        r.url, r.code, r.severity, r.score, r.mode, r.findings
    )
}

pub fn jsonl_line(r: &ScanResult) -> String {
    format!(
        "{{\"url\":\"{}\",\"http_code\":\"{}\",\"severity\":\"{}\",\"score\":\"{}\",\"best_mode\":\"{}\",\"findings\":\"{}\"}}",
        util::json_escape(&r.url),
        util::json_escape(&r.code),
        util::json_escape(&r.severity),
        r.score,
        util::json_escape(&r.mode),
        util::json_escape(&r.findings),
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Minimal CSV line splitter for our own quoted output (`"a","b",...`).
fn parse_csv_line(line: &str) -> Vec<String> {
    let trimmed = line.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    inner.split("\",\"").map(|s| s.to_string()).collect()
}

/// Build `report.html` from `results.csv`. Returns the report path.
pub fn generate_html_report(outdir: &Path, attacker: &str) -> std::io::Result<std::path::PathBuf> {
    let csv_path = outdir.join("results.csv");
    let report_path = outdir.join("report.html");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut html = String::new();
    html.push_str(&format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Host Header Injection Report</title>
<style>
  body {{ font-family: system-ui, Arial; margin: 40px; background: #0f1117; color: #e6e6e6; }}
  h1 {{ color: #ff6b6b; }}
  table {{ border-collapse: collapse; width: 100%; background: #171a21; box-shadow: 0 2px 14px rgba(0,0,0,0.4); }}
  th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #272b35; }}
  th {{ background: #1f232c; cursor: pointer; position: sticky; top: 0; }}
  .high-signal {{ background: #3a1414 !important; }}
  .medium-signal {{ background: #3a2a14 !important; }}
  .low-signal {{ background: #14233a !important; }}
  tr:hover {{ filter: brightness(1.15); }}
  a {{ color: #4dabf7; }}
  code {{ color: #ffd43b; }}
</style>
</head>
<body>
<h1>Host Header Injection Report</h1>
<p><strong>Generated (unix):</strong> {now}</p>
<p><strong>ALT HOST (Canary):</strong> <code>{attacker}</code></p>
<table id="findings">
<thead><tr><th>URL</th><th>Code</th><th>Severity</th><th>Score</th><th>Mode</th><th>Findings</th><th>Evidence</th></tr></thead>
<tbody>
"#,
        attacker = html_escape(attacker)
    ));

    if let Ok(contents) = std::fs::read_to_string(&csv_path) {
        for line in contents.lines().skip(1) {
            if line.trim().is_empty() {
                continue;
            }
            let fields = parse_csv_line(line);
            if fields.len() < 6 {
                continue;
            }
            let (url, code, sev, score, mode, findings) = (
                &fields[0], &fields[1], &fields[2], &fields[3], &fields[4], &fields[5],
            );
            let safe = util::safe_name(&format!("{url}__{mode}"));
            html.push_str(&format!(
                "<tr class='{sev}'><td>{url}</td><td>{code}</td><td>{sev}</td><td>{score}</td><td>{mode}</td><td>{findings}</td><td><a href='evidence/{safe}.evidence.txt' target='_blank'>evidence</a></td></tr>\n",
                sev = html_escape(sev),
                url = html_escape(url),
                code = html_escape(code),
                score = html_escape(score),
                mode = html_escape(mode),
                findings = html_escape(findings),
            ));
        }
    }

    html.push_str(
        r#"</tbody>
</table>
<script>
  document.querySelectorAll('th').forEach(header => {
    header.addEventListener('click', () => {
      const table = header.closest('table');
      const tbody = table.querySelector('tbody');
      const rows = Array.from(tbody.querySelectorAll('tr'));
      const idx = Array.from(header.parentNode.children).indexOf(header);
      const asc = header.classList.toggle('asc');
      rows.sort((a, b) => {
        const A = a.children[idx].textContent;
        const B = b.children[idx].textContent;
        return (A.localeCompare(B, undefined, {numeric: true})) * (asc ? 1 : -1);
      });
      rows.forEach(row => tbody.appendChild(row));
    });
  });
</script>
</body>
</html>
"#,
    );

    std::fs::write(&report_path, html)?;
    Ok(report_path)
}
