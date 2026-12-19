//! Terminal colors, status printing, banner and help text.

pub const RED: &str = "\x1b[0;31m";
pub const GREEN: &str = "\x1b[0;32m";
pub const YELLOW: &str = "\x1b[1;33m";
pub const CYAN: &str = "\x1b[0;36m";
pub const BLUE: &str = "\x1b[0;34m";
pub const MAGENTA: &str = "\x1b[0;35m";
pub const ORANGE: &str = "\x1b[38;5;208m";
pub const PURPLE: &str = "\x1b[38;5;93m";
pub const NC: &str = "\x1b[0m";

/// Print `msg` in `color`, resetting afterwards.
pub fn print(color: &str, msg: &str) {
    println!("{color}{msg}{NC}");
}

/// The ALT HOST banner, matching the original tool's look.
pub fn banner() {
    const ART: &str = r"  _______  _    _________            _______  _______ _________
 (  ___  )( \   \__   __/  |\     /|(  ___  )(  ____ \\__   __/
 | (   ) || (      ) (     | )   ( || (   ) || (    \/   ) (
 | (___) || |      | |     | (___) || |   | || (_____    | |
 |  ___  || |      | |     |  ___  || |   | |(_____  )   | |
 | (   ) || |      | |     | (   ) || |   | |      ) |   | |
 | )   ( || (____/\| |     | )   ( || (___) |/\____) |   | |
 |/     \|(_______/)_(     |/     \|(_______)\_______)   )_(";

    println!("{RED}{ART}{NC}");
    println!();
    println!("{ORANGE}             Advanced Host Header Injection Scanner{NC}");
    println!("{PURPLE}                   Author : j0xh-sec{NC}");
}

/// Print usage/help and return the desired exit code to the caller.
pub fn show_help(bin: &str) {
    banner();
    println!();
    print(MAGENTA, "Description:");
    println!(
        "  Scans for Host Header Injection and related poisoning signals by comparing a\n  \
         baseline request against multiple header mutation modes, scoring the strongest\n  \
         signal per target.\n"
    );
    print(CYAN, "Usage:");
    println!("  {bin} -u https://target.tld [options]");
    println!("  {bin} -d example.com      [options]");
    println!("  {bin} -l urls.txt         [options]");
    println!();
    print(CYAN, "Options:");
    let opt = |flag: &str, desc: &str| println!("{GREEN}{flag:<6}{desc}{NC}");
    opt("-d", "Root domain to enumerate and scan");
    opt("-l", "File containing domains or URLs");
    opt("-u", "Single URL to scan (bypasses enumeration/probing)");
    opt("-o", "Output directory (default: hh_scan_output)");
    opt("-t", "Threads for live probing via httpx (default: 100)");
    opt("-P", "Parallel workers for target scanning (default: 15)");
    opt("-T", "Request timeout in seconds (default: 10)");
    opt("-a", "Attacker host/canary value (random if empty)");
    opt("-x", "Proxy URL (e.g. http://127.0.0.1:8080)");
    opt("-A", "Generate HTML report (report.html)");
    opt("-p", "Comma-separated paths to test");
    opt("-H", "Comma-separated header modes to test");
    println!(
        "        default: host,x-forwarded-host,forwarded,x-host,x-forwarded-server,\
         x-http-host-override,x-forwarded-proto,x-original-host,x-rewrite-url,combined"
    );
    opt("-m", "HTTP method: GET or HEAD (default: GET)");
    opt("-nr", "Do not follow redirects");
    opt("-s", "Max response body bytes to keep (default: 200000)");
    opt("-k", "Keep clean/raw artifacts too");
    opt("-r", "Resume: skip targets already present in results file");
    opt("-V", "Print version and exit");
    opt("-h", "Show help");
    println!();
    print(YELLOW, "Example:");
    println!("  {bin} -u https://target.tld -x http://127.0.0.1:8080 -A");
    println!("  {bin} -d example.com -P 20 -a canary.yourcollab.test");
    println!("  {bin} -l urls.txt -p '/,/login,/forgot-password'");
}
