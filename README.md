# alt-host

[![Rust 1.80+](https://img.shields.io/badge/rust-1.80%2B-orange?logo=rust)](Cargo.toml)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue)](LICENSE)
[![Header modes: 10](https://img.shields.io/badge/header%20modes-10-informational)](#header-mutation-modes)

A Host Header Injection and cache-poisoning signal scanner, written in Rust. For
each target it sends a baseline request, replays it with the `Host` line (and
nine related forwarding headers) set to a canary you control, diffs the two
responses, scores the difference and saves the evidence.

## Installation

### Requirements

* Rust 1.80 or newer
* Optional, for domain mode (`-d`): `subfinder` / `assetfinder` / `amass` for
  enumeration and `httpx` / `httprobe` for liveness. Single-URL and list modes
  need nothing but the binary.

### Install script

```sh
./install.sh                 # build + install to ~/.local/bin
./install.sh --system        # install to /usr/local (uses sudo)
./install.sh --with-recon    # also go-install subfinder / httpx / assetfinder
./install.sh --uninstall     # remove it
```

### Build from source

```sh
cargo build --release --locked
# binary: target/release/althost
```

## Usage

```sh
althost -u https://target.tld      # single URL
althost -d example.com             # enumerate, probe, then scan
althost -l urls.txt                # a file of domains or URLs
```

### Options

| Flag | Default | Description |
| --- | --- | --- |
| `-d` | — | Root domain to enumerate and scan |
| `-l` | — | File of domains or URLs |
| `-u` | — | Single URL (skips enumeration and probing) |
| `-o` | `hh_scan_output` | Output directory |
| `-p` | common auth/admin/API paths | Comma-separated paths to spray |
| `-H` | all 10 modes | Comma-separated header modes to test |
| `-a` | random canary | Attacker host / canary value |
| `-x` | — | Proxy URL, e.g. `http://127.0.0.1:8080` |
| `-m` | `GET` | HTTP method, `GET` or `HEAD` |
| `-P` | `15` | Parallel scan workers |
| `-T` | `10` | Per-request timeout, seconds |
| `-t` | `100` | Threads for `httpx` probing |
| `-s` | `200000` | Max body bytes kept per response |
| `-A` | off | Also write `report.html` |
| `-k` | off | Keep clean and baseline artifacts too |
| `-r` | off | Resume, skip targets already in the results file |
| `-nr` | follow | Do not follow redirects |
| `-V` / `-h` | — | Version / help |

### Header mutation modes

`host`, `x-forwarded-host`, `forwarded`, `x-host`, `x-forwarded-server`,
`x-http-host-override`, `x-forwarded-proto`, `x-original-host`, `x-rewrite-url`,
and `combined` (all at once).

## Detection signals

Each target is scored against its own baseline. The signals and their weights:

| Signal | Points | Meaning |
| --- | ---: | --- |
| `web_cache_deception` | 7 | Cacheable response leaking internal markers |
| `redirect_poisoning` | 5 | `Location` / `Refresh` points at the canary |
| `reset_poisoning_candidate` | 5 | Auth page and a reflection vector together |
| `absolute_url_poisoning` | 4 | Canary in `canonical`, `og:url`, `href`, `src`, form actions |
| `cors_origin_reflection` | 4 | `Access-Control-Allow-Origin` echoes the canary |
| `header_reflection` | 3 | Canary reflected in a response header |
| `status_diff` / `routing_or_vhost_signal` | 3 | Status flips, or internal/staging/admin text appears |
| `body_reflection` | 2 | Canary reflected in the body |
| `title_diff` / `cache_poisoning_signal` | 2 | Title changes, or reflection lands behind a cache |
| `auth_surface` / `sensitive_context` / `content_length_diff` | 1 | Supporting context |

Totals roll up to `high-signal` (>= 12), `medium-signal` (>= 6),
`low-signal` (> 0) or `clean`. The best-scoring mode per target is reported.

## Output

```
hh_scan_output/
  results.txt              pipe-delimited, one line per target
  results.csv              same, spreadsheet-friendly
  results.jsonl            same, one JSON object per line
  potential_findings.txt   non-clean targets only
  report.html              sortable report (with -A)
  evidence/                per-(target, mode) request/response context
  raw/                     raw headers and body for anything non-clean
```

A finding line reads:

```
https://host/login|200|high-signal|13|host|body_reflection:host,absolute_url_poisoning:host,...
```

## Running tests

```sh
cargo test        # unit tests for scoring and helpers
cargo clippy      # lints
```

The scoring engine, name sanitizing, JSON escaping and redirect/reflection
detection are covered by unit tests; the end-to-end scan path is verified
against a local reflecting server.

## Notes

* A high score is a lead, not a proven bug. Confirm the impact by hand before
  reporting it.
* TLS verification is disabled on purpose, like `curl -k`, so broken-cert
  staging hosts still get scanned.
* Only scan what you are authorized to scan.

## License

BSD-3-Clause. See [LICENSE](LICENSE).
