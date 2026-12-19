//! Command-line configuration and a hand-rolled parser that preserves the
//! original tool's exact flag set (including the two-letter `-nr`).

pub const DEFAULT_PATHS: &str = "/,/.well-known/security.txt,/login,/signin,/forgot-password,/reset-password,/register,/account,/admin,/api,/api/v1,/graphql,/dashboard,/internal,/wp-admin,/administrator,/user,/profile";
pub const DEFAULT_MODES: &str = "host,x-forwarded-host,forwarded,x-host,x-forwarded-server,x-http-host-override,x-forwarded-proto,x-original-host,x-rewrite-url,combined";

#[derive(Debug, Clone)]
pub struct Config {
    pub domain: String,
    pub list: String,
    pub single_url: String,
    pub outdir: String,
    pub threads: String,
    pub parallel: usize,
    pub timeout: u64,
    pub attacker_host: String,
    pub proxy: String,
    pub html_report: bool,
    pub paths_csv: String,
    pub header_modes: String,
    pub follow_redirects: bool,
    pub method: String,
    pub body_limit: usize,
    pub keep_clean: bool,
    pub resume: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            domain: String::new(),
            list: String::new(),
            single_url: String::new(),
            outdir: "hh_scan_output".into(),
            threads: "100".into(),
            parallel: 15,
            timeout: 10,
            attacker_host: String::new(),
            proxy: String::new(),
            html_report: false,
            paths_csv: DEFAULT_PATHS.into(),
            header_modes: DEFAULT_MODES.into(),
            follow_redirects: true,
            method: "GET".into(),
            body_limit: 200_000,
            keep_clean: false,
            resume: false,
        }
    }
}

/// Outcome of parsing argv.
pub enum Parsed {
    Run(Box<Config>),
    Help,
    Version,
    Error(String),
}

/// Parse CLI arguments (excluding argv[0]).
pub fn parse(args: &[String]) -> Parsed {
    let mut cfg = Config::default();
    let mut i = 0;

    // Helper to fetch the value following a flag.
    macro_rules! val {
        ($i:expr, $flag:expr) => {{
            if $i + 1 >= args.len() {
                return Parsed::Error(format!("Missing value for {}", $flag));
            }
            $i += 1;
            args[$i].clone()
        }};
    }

    while i < args.len() {
        match args[i].as_str() {
            "-d" => cfg.domain = val!(i, "-d"),
            "-l" => cfg.list = val!(i, "-l"),
            "-u" => cfg.single_url = val!(i, "-u"),
            "-o" => cfg.outdir = val!(i, "-o"),
            "-t" => cfg.threads = val!(i, "-t"),
            "-P" => {
                let v = val!(i, "-P");
                cfg.parallel = v.parse().unwrap_or(15).max(1);
            }
            "-T" => {
                let v = val!(i, "-T");
                cfg.timeout = v.parse().unwrap_or(10).max(1);
            }
            "-a" => cfg.attacker_host = val!(i, "-a"),
            "-x" => cfg.proxy = val!(i, "-x"),
            "-A" => cfg.html_report = true,
            "-p" => cfg.paths_csv = val!(i, "-p"),
            "-H" => cfg.header_modes = val!(i, "-H"),
            "-m" => {
                let v = val!(i, "-m").to_uppercase();
                if v != "GET" && v != "HEAD" {
                    return Parsed::Error(format!("Invalid method (use GET or HEAD): {v}"));
                }
                cfg.method = v;
            }
            "-s" => {
                let v = val!(i, "-s");
                cfg.body_limit = v.parse().unwrap_or(200_000);
            }
            "-k" => cfg.keep_clean = true,
            "-r" => cfg.resume = true,
            "-nr" => cfg.follow_redirects = false,
            "-V" | "--version" => return Parsed::Version,
            "-h" | "--help" => return Parsed::Help,
            other => return Parsed::Error(format!("Unknown option: {other}")),
        }
        i += 1;
    }

    if cfg.domain.is_empty() && cfg.list.is_empty() && cfg.single_url.is_empty() {
        return Parsed::Help;
    }
    Parsed::Run(Box::new(cfg))
}
