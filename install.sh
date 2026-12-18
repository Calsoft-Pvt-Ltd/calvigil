#!/bin/sh
set -eu

repo="${CALVIGIL_REPO:-Calsoft-Pvt-Ltd/calvigil}"
version="${CALVIGIL_VERSION:-}"
bin_dir="${CALVIGIL_INSTALL_DIR:-}"
verify_checksum=1

usage() {
  cat <<'EOF'
Install Calvigil OSS from GitHub Releases.

Usage:
  install.sh [options]

Options:
  -b, --bin-dir DIR     Install directory. Defaults to /usr/local/bin when
                        writable, otherwise $HOME/.local/bin.
  -v, --version VERSION Install a specific release tag, for example v5.2.0.
                        A leading "v" is added when omitted.
      --no-verify       Skip SHA256 verification.
  -h, --help            Show this help.

Environment:
  CALVIGIL_REPO         GitHub repository, default Calsoft-Pvt-Ltd/calvigil.
  CALVIGIL_VERSION      Release tag to install.
  CALVIGIL_INSTALL_DIR  Install directory.
EOF
}

die() {
  printf 'calvigil install: %s\n' "$*" >&2
  exit 1
}

log() {
  printf 'calvigil install: %s\n' "$*"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -b|--bin-dir)
      [ "$#" -ge 2 ] || die "--bin-dir requires a value"
      bin_dir="$2"
      shift 2
      ;;
    -v|--version)
      [ "$#" -ge 2 ] || die "--version requires a value"
      version="$2"
      shift 2
      ;;
    --no-verify)
      verify_checksum=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1"
      ;;
  esac
done

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

download() {
  url="$1"
  dest="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$dest"
  elif command -v wget >/dev/null 2>&1; then
    wget -q "$url" -O "$dest"
  else
    die "curl or wget is required"
  fi
}

detect_os() {
  case "$(uname -s)" in
    Linux) printf 'linux' ;;
    Darwin) printf 'darwin' ;;
    *) die "unsupported OS: $(uname -s)" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) printf 'amd64' ;;
    arm64|aarch64) printf 'arm64' ;;
    *) die "unsupported architecture: $(uname -m)" ;;
  esac
}

resolve_latest_version() {
  tmp="$1"
  api_url="https://api.github.com/repos/${repo}/releases/latest"
  download "$api_url" "$tmp"
  sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$tmp" | head -n 1
}

default_bin_dir() {
  if [ -w /usr/local/bin ]; then
    printf '/usr/local/bin'
  else
    printf '%s/.local/bin' "$HOME"
  fi
}

if [ -z "$bin_dir" ]; then
  bin_dir="$(default_bin_dir)"
fi

os="$(detect_os)"
arch="$(detect_arch)"

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/calvigil-install.XXXXXX")"
trap 'rm -rf "$tmpdir"' EXIT INT TERM

if [ -z "$version" ]; then
  log "resolving latest release from GitHub"
  version="$(resolve_latest_version "$tmpdir/latest.json")"
  [ -n "$version" ] || die "could not resolve latest release tag"
fi

case "$version" in
  v*) ;;
  *) version="v${version}" ;;
esac

asset="calvigil-${version}-${os}-${arch}.tar.gz"
base_url="https://github.com/${repo}/releases/download/${version}"
archive="$tmpdir/$asset"
checksums="$tmpdir/checksums-sha256.txt"

log "downloading ${asset}"
download "${base_url}/${asset}" "$archive"

if [ "$verify_checksum" -eq 1 ]; then
  log "verifying SHA256 checksum"
  download "${base_url}/checksums-sha256.txt" "$checksums"
  expected="$(awk -v file="$asset" '$2 == file { print $1; exit }' "$checksums")"
  [ -n "$expected" ] || die "checksum entry not found for ${asset}"

  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$archive" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$archive" | awk '{print $1}')"
  else
    die "sha256sum or shasum is required for checksum verification"
  fi

  [ "$actual" = "$expected" ] || die "checksum mismatch for ${asset}"
else
  log "checksum verification disabled"
fi

need_cmd tar
tar -xzf "$archive" -C "$tmpdir"
[ -f "$tmpdir/calvigil" ] || die "archive did not contain calvigil binary"

if [ "$os" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$tmpdir/calvigil" >/dev/null 2>&1 || true
fi

mkdir -p "$bin_dir" || die "could not create install directory: $bin_dir"
[ -w "$bin_dir" ] || die "install directory is not writable: $bin_dir"

if command -v install >/dev/null 2>&1; then
  install -m 0755 "$tmpdir/calvigil" "$bin_dir/calvigil"
else
  cp "$tmpdir/calvigil" "$bin_dir/calvigil"
  chmod 0755 "$bin_dir/calvigil"
fi

log "installed ${version} to ${bin_dir}/calvigil"

case ":$PATH:" in
  *":$bin_dir:"*) ;;
  *) log "add ${bin_dir} to PATH before running calvigil from any directory" ;;
esac

"$bin_dir/calvigil" version
