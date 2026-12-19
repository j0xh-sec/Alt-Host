//! Recon stages that shell out to external tools, mirroring the original
//! script: subdomain enumeration, live-host probing, URL normalization and
//! path spraying. All file-based so stages compose cleanly.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Stdio;

use tokio::process::Command;

use crate::ui::{self, CYAN, GREEN, RED};

/// Is `cmd` an executable found on PATH?
pub fn have(cmd: &str) -> bool {
    let path = match std::env::var_os("PATH") {
        Some(p) => p,
        None => return false,
    };
    std::env::split_paths(&path).any(|dir| {
        let candidate = dir.join(cmd);
        candidate.is_file()
    })
}

/// Run a command, returning its stdout lines (empty on any failure).
async fn run_lines(program: &str, args: &[&str]) -> Vec<String> {
    let output = Command::new(program)
        .args(args)
        .stderr(Stdio::null())
        .output()
        .await;
    match output {
        Ok(out) => String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}

/// Enumerate subdomains via subfinder / assetfinder / amass (whichever exist),
/// writing the unique sorted set to `outfile`. Err when nothing is found.
pub async fn enumerate_subdomains(domain: &str, outfile: &Path) -> Result<usize, String> {
    ui::print(CYAN, &format!("[*] Enumerating subdomains for {domain}"));
    let mut found: BTreeSet<String> = BTreeSet::new();

    if have("subfinder") {
        for l in run_lines("subfinder", &["-silent", "-d", domain]).await {
            found.insert(l);
        }
    }
    if have("assetfinder") {
        for l in run_lines("assetfinder", &["--subs-only", domain]).await {
            found.insert(l);
        }
    }
    if have("amass") {
        for l in run_lines("amass", &["enum", "-passive", "-d", domain]).await {
            found.insert(l);
        }
    }

    if found.is_empty() {
        ui::print(
            RED,
            "[-] No subdomains found. Install subfinder / assetfinder / amass.",
        );
        return Err("no subdomains".into());
    }

    let body = found.iter().cloned().collect::<Vec<_>>().join("\n");
    tokio::fs::write(outfile, format!("{body}\n"))
        .await
        .map_err(|e| format!("write subdomains: {e}"))?;
    ui::print(
        GREEN,
        &format!("[+] Found {} unique subdomains", found.len()),
    );
    Ok(found.len())
}

/// Probe live hosts with httpx (preferred) or httprobe, writing URLs to `live_file`.
pub async fn probe_live_hosts(
    subs_file: &Path,
    live_file: &Path,
    threads: &str,
) -> Result<usize, String> {
    ui::print(CYAN, "[*] Probing live hosts");
    let subs = subs_file.to_string_lossy().to_string();

    let mut live: BTreeSet<String> = BTreeSet::new();

    if have("httpx") {
        let lines = run_lines(
            "httpx",
            &[
                "-silent",
                "-l",
                &subs,
                "-threads",
                threads,
                "-no-color",
                "-follow-host-redirects",
                "-status-code",
                "-title",
                "-tech-detect",
            ],
        )
        .await;
        for l in lines {
            if let Some(first) = l.split_whitespace().next() {
                live.insert(first.to_string());
            }
        }
    } else if have("httprobe") {
        // httprobe reads targets from stdin.
        let input = tokio::fs::read_to_string(subs_file)
            .await
            .map_err(|e| format!("read subs: {e}"))?;
        if let Ok(mut child) = Command::new("httprobe")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            use tokio::io::AsyncWriteExt;
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(input.as_bytes()).await;
            }
            if let Ok(out) = child.wait_with_output().await {
                for l in String::from_utf8_lossy(&out.stdout).lines() {
                    let l = l.trim();
                    if !l.is_empty() {
                        live.insert(l.to_string());
                    }
                }
            }
        }
    } else {
        ui::print(RED, "[-] Need httpx or httprobe.");
        return Err("no prober".into());
    }

    let body = live.iter().cloned().collect::<Vec<_>>().join("\n");
    tokio::fs::write(live_file, format!("{body}\n"))
        .await
        .map_err(|e| format!("write live: {e}"))?;
    ui::print(GREEN, &format!("[+] Live hosts: {}", live.len()));
    Ok(live.len())
}

/// Normalize a mixed domain/URL list: bare hosts expand to https+http.
pub async fn normalize_input_urls(infile: &Path, outfile: &Path) -> Result<(), String> {
    let contents = tokio::fs::read_to_string(infile)
        .await
        .map_err(|e| format!("read list: {e}"))?;
    let mut set: BTreeSet<String> = BTreeSet::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("http://") || line.starts_with("https://") {
            set.insert(line.to_string());
        } else {
            set.insert(format!("https://{line}"));
            set.insert(format!("http://{line}"));
        }
    }
    let body = set.iter().cloned().collect::<Vec<_>>().join("\n");
    tokio::fs::write(outfile, format!("{body}\n"))
        .await
        .map_err(|e| format!("write normalized: {e}"))
}

/// Cross live hosts with the path list to produce the final target set.
pub async fn prepare_targets(
    live_file: &Path,
    paths_csv: &str,
    targets_file: &Path,
) -> Result<usize, String> {
    let contents = tokio::fs::read_to_string(live_file)
        .await
        .map_err(|e| format!("read live: {e}"))?;
    let paths: Vec<String> = paths_csv.split(',').map(|p| p.trim().to_string()).collect();

    let mut set: BTreeSet<String> = BTreeSet::new();
    for base in contents.lines() {
        let base = base.trim();
        if base.is_empty() {
            continue;
        }
        let base = base.trim_end_matches('/');
        for p in &paths {
            let p = if p.starts_with('/') {
                p.clone()
            } else {
                format!("/{p}")
            };
            set.insert(format!("{base}{p}"));
        }
    }
    let body = set.iter().cloned().collect::<Vec<_>>().join("\n");
    tokio::fs::write(targets_file, format!("{body}\n"))
        .await
        .map_err(|e| format!("write targets: {e}"))?;
    Ok(set.len())
}

/// Read a newline file into a vec (empty lines dropped).
pub async fn read_lines(path: &Path) -> Vec<String> {
    match tokio::fs::read_to_string(path).await {
        Ok(c) => c
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        Err(_) => Vec::new(),
    }
}
