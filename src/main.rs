//! ALT HOST — Advanced Host Header Injection & cache-poisoning signal scanner.
//! Rust rewrite of the original `althost.sh`.

mod cli;
mod evidence;
mod http;
mod patterns;
mod recon;
mod report;
mod scan;
mod ui;
mod util;

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::Semaphore;

use cli::{Config, Parsed};
use ui::{BLUE, CYAN, GREEN, RED, YELLOW};

#[tokio::main]
async fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().collect();
    let bin = argv
        .first()
        .cloned()
        .unwrap_or_else(|| "althost".to_string());

    match cli::parse(&argv[1..]) {
        Parsed::Help => {
            ui::show_help(&bin);
            ExitCode::SUCCESS
        }
        Parsed::Version => {
            println!("althost {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Parsed::Error(msg) => {
            ui::print(RED, &format!("[-] {msg}"));
            ui::show_help(&bin);
            ExitCode::FAILURE
        }
        Parsed::Run(cfg) => match run(*cfg).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                ui::print(RED, &format!("[-] {e}"));
                ExitCode::FAILURE
            }
        },
    }
}

async fn run(mut cfg: Config) -> Result<(), String> {
    if cfg.outdir == "/" {
        return Err("Refusing to use output directory: /".into());
    }

    let outdir = PathBuf::from(&cfg.outdir);
    let raw_dir = outdir.join("raw");
    let evidence_dir = outdir.join("evidence");

    tokio::fs::create_dir_all(&outdir)
        .await
        .map_err(|e| format!("mkdir {}: {e}", outdir.display()))?;
    if !cfg.resume {
        let _ = tokio::fs::remove_dir_all(&raw_dir).await;
        let _ = tokio::fs::remove_dir_all(&evidence_dir).await;
    }
    tokio::fs::create_dir_all(&raw_dir).await.ok();
    tokio::fs::create_dir_all(&evidence_dir).await.ok();

    ui::banner();

    if cfg.attacker_host.is_empty() {
        cfg.attacker_host = util::generate_random_canary();
    }

    ui::print(
        CYAN,
        &format!("[*] ALT HOST (Canary) : {}", cfg.attacker_host),
    );
    ui::print(
        CYAN,
        &format!(
            "[*] Proxy             : {}",
            if cfg.proxy.is_empty() {
                "none"
            } else {
                &cfg.proxy
            }
        ),
    );
    ui::print(CYAN, &format!("[*] Paths             : {}", cfg.paths_csv));
    ui::print(
        CYAN,
        &format!("[*] Header modes      : {}", cfg.header_modes),
    );

    let subs_file = outdir.join("subdomains.txt");
    let live_file = outdir.join("live_urls.txt");
    let targets_file = outdir.join("targets.txt");
    let results_txt = outdir.join("results.txt");
    let results_csv = outdir.join("results.csv");
    let results_jsonl = outdir.join("results.jsonl");
    let potentials_txt = outdir.join("potential_findings.txt");

    // Resolve the live-target set depending on input mode.
    if !cfg.single_url.is_empty() {
        tokio::fs::write(&live_file, format!("{}\n", cfg.single_url))
            .await
            .map_err(|e| format!("write live: {e}"))?;
        ui::print(GREEN, &format!("[+] Single URL mode: {}", cfg.single_url));
    } else if !cfg.domain.is_empty() {
        recon::enumerate_subdomains(&cfg.domain, &subs_file).await?;
        recon::probe_live_hosts(&subs_file, &live_file, &cfg.threads).await?;
    } else if !cfg.list.is_empty() {
        recon::normalize_input_urls(Path::new(&cfg.list), &live_file).await?;
    } else {
        return Err("No input provided".into());
    }

    let target_count = recon::prepare_targets(&live_file, &cfg.paths_csv, &targets_file).await?;
    ui::print(CYAN, &format!("[*] Targets           : {target_count}"));

    // Initialize result files.
    init_result_files(
        &cfg,
        &results_txt,
        &results_csv,
        &results_jsonl,
        &potentials_txt,
    )
    .await?;

    // Build the resume skip-set from any existing results.
    let already: HashSet<String> = if cfg.resume {
        recon::read_lines(&results_txt)
            .await
            .into_iter()
            .filter_map(|l| l.split('|').next().map(|s| s.to_string()))
            .collect()
    } else {
        HashSet::new()
    };

    let targets = recon::read_lines(&targets_file).await;

    // Shared, read-only scanning state.
    let client = http::build_client(&cfg)?;
    let attacker_lc = Arc::new(cfg.attacker_host.to_lowercase());
    let pats = Arc::new(patterns::Patterns::new(&cfg.attacker_host));
    let modes: Arc<Vec<String>> = Arc::new(
        cfg.header_modes
            .split(',')
            .map(|m| m.trim().to_string())
            .filter(|m| !m.is_empty())
            .collect(),
    );
    let cfg = Arc::new(cfg);
    let raw_dir = Arc::new(raw_dir);
    let evidence_dir = Arc::new(evidence_dir);

    let sem = Arc::new(Semaphore::new(cfg.parallel));
    let mut handles = Vec::new();

    for target in targets {
        if cfg.resume && already.contains(&target) {
            continue;
        }
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| e.to_string())?;
        let client = client.clone();
        let cfg = cfg.clone();
        let pats = pats.clone();
        let modes = modes.clone();
        let attacker_lc = attacker_lc.clone();
        let raw_dir = raw_dir.clone();
        let evidence_dir = evidence_dir.clone();

        handles.push(tokio::spawn(async move {
            let _permit = permit; // released on task completion
            scan::scan_target(
                &client,
                &cfg,
                &pats,
                &modes,
                &attacker_lc,
                &raw_dir,
                &evidence_dir,
                &target,
            )
            .await
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }

    // Deterministic order, like the original's sorted result pass.
    results.sort_by(|a, b| a.url.cmp(&b.url));

    // Persist + print.
    let total = results.len();
    write_and_print_results(
        &results,
        &results_txt,
        &results_csv,
        &results_jsonl,
        &potentials_txt,
        total,
    )?;

    // Summary counts across the whole results file.
    let (high, medium, low) = count_severities(&results_txt);
    ui::print(RED, &format!("[!] High-signal   : {high}"));
    ui::print(YELLOW, &format!("[!] Medium-signal : {medium}"));
    ui::print(GREEN, &format!("[+] Low-signal    : {low}"));

    if cfg.html_report {
        match report::generate_html_report(&outdir, &cfg.attacker_host) {
            Ok(path) => ui::print(
                GREEN,
                &format!("[+] HTML Report saved locally: {}", path.display()),
            ),
            Err(e) => ui::print(RED, &format!("[-] HTML report failed: {e}")),
        }
    }

    ui::print(BLUE, "[*] Done");
    ui::print(
        GREEN,
        &format!("[+] Results TXT   : {}", results_txt.display()),
    );
    ui::print(
        GREEN,
        &format!("[+] Results CSV   : {}", results_csv.display()),
    );
    ui::print(
        GREEN,
        &format!("[+] Results JSONL : {}", results_jsonl.display()),
    );
    ui::print(
        GREEN,
        &format!("[+] Potentials    : {}", potentials_txt.display()),
    );
    ui::print(
        GREEN,
        &format!("[+] Evidence dir  : {}", evidence_dir.display()),
    );
    ui::print(GREEN, &format!("[+] Raw dir       : {}", raw_dir.display()));
    ui::print(
        GREEN,
        &format!("[+] All output saved locally in: {}", outdir.display()),
    );
    Ok(())
}

async fn init_result_files(
    cfg: &Config,
    results_txt: &Path,
    results_csv: &Path,
    results_jsonl: &Path,
    potentials_txt: &Path,
) -> Result<(), String> {
    let map_err = |e: std::io::Error| e.to_string();
    if !cfg.resume {
        tokio::fs::write(results_txt, "").await.map_err(map_err)?;
        tokio::fs::write(potentials_txt, "")
            .await
            .map_err(map_err)?;
        tokio::fs::write(results_csv, format!("{}\n", report::CSV_HEADER))
            .await
            .map_err(map_err)?;
        tokio::fs::write(results_jsonl, "").await.map_err(map_err)?;
    } else {
        for f in [results_txt, potentials_txt, results_jsonl] {
            if tokio::fs::metadata(f).await.is_err() {
                tokio::fs::write(f, "").await.map_err(map_err)?;
            }
        }
        if tokio::fs::metadata(results_csv).await.is_err() {
            tokio::fs::write(results_csv, format!("{}\n", report::CSV_HEADER))
                .await
                .map_err(map_err)?;
        }
    }
    Ok(())
}

fn write_and_print_results(
    results: &[scan::ScanResult],
    results_txt: &Path,
    results_csv: &Path,
    results_jsonl: &Path,
    potentials_txt: &Path,
    total: usize,
) -> Result<(), String> {
    use std::fs::OpenOptions;
    let open = |p: &Path| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .map_err(|e| e.to_string())
    };
    let mut txt = open(results_txt)?;
    let mut csv = open(results_csv)?;
    let mut jsonl = open(results_jsonl)?;
    let mut pot = open(potentials_txt)?;

    for (i, r) in results.iter().enumerate() {
        let line = report::txt_line(r);
        writeln!(txt, "{line}").map_err(|e| e.to_string())?;
        writeln!(csv, "{}", report::csv_line(r)).map_err(|e| e.to_string())?;
        writeln!(jsonl, "{}", report::jsonl_line(r)).map_err(|e| e.to_string())?;
        if r.severity != "clean" {
            writeln!(pot, "{line}").map_err(|e| e.to_string())?;
        }

        let n = i + 1;
        if r.severity == "clean" {
            ui::print(
                GREEN,
                &format!("[+] [{n}/{total}] {} [{}] clean", r.url, r.code),
            );
        } else {
            ui::print(
                RED,
                &format!(
                    "[!] [{n}/{total}] {} [{}] {} score={} via={} -> {}",
                    r.url, r.code, r.severity, r.score, r.mode, r.findings
                ),
            );
        }
    }
    Ok(())
}

fn count_severities(results_txt: &Path) -> (usize, usize, usize) {
    let contents = std::fs::read_to_string(results_txt).unwrap_or_default();
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    for line in contents.lines() {
        if line.contains("high-signal") {
            high += 1;
        } else if line.contains("medium-signal") {
            medium += 1;
        } else if line.contains("low-signal") {
            low += 1;
        }
    }
    (high, medium, low)
}
