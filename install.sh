#!/usr/bin/env bash
# ALT HOST installer — builds the Rust binary and drops it on your PATH.
set -Eeuo pipefail

G='\033[0;32m'; C='\033[0;36m'; Y='\033[1;33m'; R='\033[0;31m'; N='\033[0m'
say()  { printf "%b[*]%b %s\n" "$C" "$N" "$1"; }
ok()   { printf "%b[+]%b %s\n" "$G" "$N" "$1"; }
warn() { printf "%b[!]%b %s\n" "$Y" "$N" "$1"; }
die()  { printf "%b[-]%b %s\n" "$R" "$N" "$1" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

PREFIX="${PREFIX:-$HOME/.local}"
WITH_RECON=0
DO_UNINSTALL=0
ASSUME_YES=0

usage() {
  cat <<EOF
ALT HOST installer

Usage: ./install.sh [options]

Options:
  --prefix DIR    Install prefix (binary -> DIR/bin). Default: \$HOME/.local
  --system        Install to /usr/local (uses sudo)
  --with-recon    Also install recon helpers (subfinder, httpx, assetfinder) via 'go install'
  --uninstall     Remove the installed 'althost' binary
  -y, --yes       Don't prompt; assume yes
  -h, --help      Show this help

Examples:
  ./install.sh                      # build + install to ~/.local/bin
  ./install.sh --system             # install system-wide
  ./install.sh --with-recon         # also grab subfinder/httpx/assetfinder
  ./install.sh --prefix /opt/alt    # custom prefix
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --prefix)   PREFIX="$2"; shift 2 ;;
    --system)   PREFIX="/usr/local"; shift ;;
    --with-recon) WITH_RECON=1; shift ;;
    --uninstall) DO_UNINSTALL=1; shift ;;
    -y|--yes)   ASSUME_YES=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *) die "Unknown option: $1 (try --help)" ;;
  esac
done

BINDIR="$PREFIX/bin"
TARGET="$BINDIR/althost"

if [[ "$DO_UNINSTALL" == "1" ]]; then
  if [[ -e "$TARGET" ]]; then
    say "Removing $TARGET"
    if [[ -w "$BINDIR" ]]; then rm -f "$TARGET"; else sudo rm -f "$TARGET"; fi
    ok "Uninstalled."
  else
    warn "Nothing to remove at $TARGET"
  fi
  exit 0
fi

# Must run from the repo root.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
[[ -f Cargo.toml ]] || die "Run this from the Alt-Host repo root (Cargo.toml not found)."

# Ensure a Rust toolchain.
if ! have cargo; then
  warn "Rust toolchain (cargo) not found."
  if [[ "$ASSUME_YES" == "1" ]] || { [[ -t 0 ]] && read -r -p "Install Rust via rustup now? [y/N] " a && [[ "$a" =~ ^[Yy]$ ]]; }; then
    have curl || die "curl is required to install rustup."
    say "Installing rustup (non-interactive)…"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
    # shellcheck source=/dev/null
    source "$HOME/.cargo/env"
  else
    die "Install Rust from https://rustup.rs then re-run."
  fi
fi

say "Building release binary (this can take a minute)…"
cargo build --release
[[ -f target/release/althost ]] || die "Build succeeded but binary is missing."

say "Installing to $TARGET"
if [[ -w "$BINDIR" ]] || mkdir -p "$BINDIR" 2>/dev/null; then
  install -m 0755 target/release/althost "$TARGET"
else
  sudo mkdir -p "$BINDIR"
  sudo install -m 0755 target/release/althost "$TARGET"
fi
ok "Installed althost $(./target/release/althost -V | awk '{print $2}')"

# PATH hint.
case ":$PATH:" in
  *":$BINDIR:"*) : ;;
  *)
    warn "$BINDIR is not on your PATH."
    shellrc="$HOME/.bashrc"; [[ -n "${ZSH_VERSION:-}" || "${SHELL:-}" == *zsh ]] && shellrc="$HOME/.zshrc"
    echo "    Add it with:"
    printf "    %becho 'export PATH=\"%s:\$PATH\"' >> %s && source %s%b\n" "$C" "$BINDIR" "$shellrc" "$shellrc" "$N"
    ;;
esac

# Optional recon helpers.
if [[ "$WITH_RECON" == "1" ]]; then
  if have go; then
    say "Installing recon helpers via 'go install'…"
    GOBIN="${GOBIN:-$(go env GOPATH)/bin}"
    go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest || warn "subfinder install failed"
    go install github.com/projectdiscovery/httpx/cmd/httpx@latest          || warn "httpx install failed"
    go install github.com/tomnomnom/assetfinder@latest                     || warn "assetfinder install failed"
    ok "Recon helpers installed to $GOBIN (ensure it's on PATH)."
  else
    warn "Go not found — skipping recon helpers. Install Go, or grab release binaries:"
    echo "    subfinder/httpx: https://github.com/projectdiscovery"
    echo "    assetfinder:     https://github.com/tomnomnom/assetfinder"
  fi
fi

echo
ok "Done. Quick start:"
printf "    %balthost -u https://target.tld -A%b\n" "$G" "$N"
printf "    %balthost -d example.com -P 20%b\n"      "$G" "$N"
printf "    %balthost -h%b   # full help\n"          "$G" "$N"
