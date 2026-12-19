//! HTTP client and fetching. Redirects are followed manually so that every
//! hop's headers (including any poisoned `Location`) land in the raw dump,
//! mirroring `curl -L -D`.

use std::time::Duration;

use reqwest::header::{HeaderName, HeaderValue, HOST};
use reqwest::{Client, Method, Url};

use crate::cli::Config;

const MAX_REDIRECTS: usize = 10;
const USER_AGENT: &str = "Mozilla/5.0 (HostHeaderScanner by j0xh-sec)";

/// Result of a (possibly multi-hop) fetch.
pub struct FetchResult {
    pub status: u16,
    /// Concatenated raw headers across all hops: `Name: value` lines plus a
    /// synthetic `HTTP/1.1 <code>` status line per hop.
    pub raw_headers: String,
    /// Body of the final hop (truncated to the configured limit). Empty for HEAD.
    pub body: String,
}

/// Build a shared client: insecure TLS (like `curl -k`), optional proxy,
/// no automatic redirects (we follow by hand), per-request timeout.
pub fn build_client(cfg: &Config) -> Result<Client, String> {
    let mut builder = Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(cfg.timeout))
        .user_agent(USER_AGENT);

    if !cfg.proxy.is_empty() {
        let proxy = reqwest::Proxy::all(&cfg.proxy).map_err(|e| format!("bad proxy: {e}"))?;
        builder = builder.proxy(proxy);
    }

    builder.build().map_err(|e| format!("client build failed: {e}"))
}

/// Header mutations applied for a given mode. Returns (name, value) pairs.
fn mode_headers(mode: &str, attacker: &str) -> Option<Vec<(&'static str, String)>> {
    let v = attacker.to_string();
    let pair = |k: &'static str, val: String| (k, val);
    let headers = match mode {
        "baseline" => vec![],
        "host" => vec![pair("Host", v)],
        "x-forwarded-host" => vec![pair("X-Forwarded-Host", v)],
        "forwarded" => vec![pair("Forwarded", format!("host={v};proto=https"))],
        "x-host" => vec![pair("X-Host", v)],
        "x-forwarded-server" => vec![pair("X-Forwarded-Server", v)],
        "x-http-host-override" => vec![pair("X-HTTP-Host-Override", v)],
        "x-forwarded-proto" => vec![pair("X-Forwarded-Proto", "https".into())],
        "x-original-host" => vec![pair("X-Original-Host", v)],
        "x-rewrite-url" => vec![pair("X-Rewrite-URL", format!("/{v}"))],
        "combined" => vec![
            pair("Host", v.clone()),
            pair("X-Forwarded-Host", v.clone()),
            pair("Forwarded", format!("host={v};proto=https")),
            pair("X-Host", v.clone()),
            pair("X-Forwarded-Server", v.clone()),
            pair("X-HTTP-Host-Override", v.clone()),
            pair("X-Forwarded-Proto", "https".into()),
            pair("X-Original-Host", v),
        ],
        _ => return None,
    };
    Some(headers)
}

fn status_line(code: u16) -> String {
    format!("HTTP/1.1 {code}\r\n")
}

/// Fetch a URL under a given mutation mode, following redirects by hand when
/// enabled. `None` means the mode is unknown.
pub async fn fetch(
    client: &Client,
    cfg: &Config,
    url: &str,
    mode: &str,
) -> Option<FetchResult> {
    let headers = mode_headers(mode, &cfg.attacker_host)?;
    let method = if cfg.method == "HEAD" {
        Method::HEAD
    } else {
        Method::GET
    };

    let mut current = url.to_string();
    let mut raw_headers = String::new();
    let mut hops = 0usize;
    let mut last_status = 0u16;
    let mut body = String::new();

    while let Ok(parsed) = Url::parse(&current) {
        let mut req = client.request(method.clone(), parsed.clone());
        for (name, value) in &headers {
            if name.eq_ignore_ascii_case("host") {
                if let Ok(hv) = HeaderValue::from_str(value) {
                    req = req.header(HOST, hv);
                }
            } else if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                req = req.header(hn, hv);
            }
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(_) => break,
        };

        last_status = resp.status().as_u16();
        raw_headers.push_str(&status_line(last_status));
        for (name, value) in resp.headers() {
            raw_headers.push_str(name.as_str());
            raw_headers.push_str(": ");
            raw_headers.push_str(value.to_str().unwrap_or(""));
            raw_headers.push_str("\r\n");
        }

        let is_redirect = (300..400).contains(&last_status);
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        if cfg.follow_redirects && is_redirect && hops < MAX_REDIRECTS {
            if let Some(loc) = location {
                if let Ok(next) = parsed.join(&loc) {
                    current = next.to_string();
                    hops += 1;
                    continue;
                }
            }
        }

        // Terminal hop: capture body for GET.
        if method == Method::GET {
            if let Ok(bytes) = resp.bytes().await {
                let take = bytes.len().min(cfg.body_limit);
                body = String::from_utf8_lossy(&bytes[..take]).into_owned();
            }
        }
        break;
    }

    Some(FetchResult {
        status: last_status,
        raw_headers,
        body,
    })
}
