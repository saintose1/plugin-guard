#!/bin/sh
# PluginGuard One-Line Installer for macOS and Linux (POSIX sh)
# Usage (recommended pinned release tag):
#   PLUGIN_GUARD_VERSION=v1.0.0 curl -fsSL https://raw.githubusercontent.com/saintose1/plugin-guard/v1.0.0/install.sh | sh
#
# Optional environment variables:
#   PLUGIN_GUARD_VERSION     (default: latest, or e.g. v1.0.0)
#   PLUGIN_GUARD_INSTALL_DIR (default: $HOME/.local/bin)

set -eu

REPO="saintose1/plugin-guard"
TMP_DIR=""
STAGED_BIN=""

cleanup() {
    if [ -n "$STAGED_BIN" ] && [ -e "$STAGED_BIN" ]; then
        rm -f "$STAGED_BIN"
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

trap cleanup EXIT INT TERM

die() {
    printf 'plugin-guard installer error: %s\n' "$1" >&2
    exit 1
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 -H "User-Agent: plugin-guard-installer" "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -U "plugin-guard-installer" "$url" -O "$dest"
    else
        die "neither curl nor wget is installed"
    fi
}

fetch_stdout() {
    url="$1"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --retry 3 --retry-delay 2 -H "User-Agent: plugin-guard-installer" "$url"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -U "plugin-guard-installer" "$url" -O -
    else
        die "neither curl nor wget is installed"
    fi
}

# Prefer the GitHub web redirect over the unauthenticated REST API to avoid 60 req/hr rate limits.
resolve_latest_tag() {
    latest_url="https://github.com/${REPO}/releases/latest"
    tag=""
    if command -v curl >/dev/null 2>&1; then
        eff_url="$(curl -fsSL -o /dev/null -w '%{url_effective}' -H "User-Agent: plugin-guard-installer" "$latest_url" 2>/dev/null || true)"
        case "$eff_url" in
            */releases/tag/*) tag="${eff_url##*/releases/tag/}" ;;
        esac
    fi
    if [ -z "$tag" ]; then
        api_json="$(fetch_stdout "https://api.github.com/repos/${REPO}/releases/latest")"
        tag="$(printf '%s\n' "$api_json" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
    fi
    printf '%s' "$tag"
}

compute_sha256() {
    file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$file" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$file" | awk '{print $1}' | tr '[:upper:]' '[:lower:]'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$file" | awk '{print $NF}' | tr '[:upper:]' '[:lower:]'
    else
        die "no SHA-256 tool found (expected sha256sum, shasum, or openssl)"
    fi
}

main() {
    raw_os="$(uname -s)"
    case "$raw_os" in
        Darwin) OS="darwin" ;;
        Linux)  OS="linux" ;;
        *) die "unsupported operating system: $raw_os (use install.ps1 on Windows)" ;;
    esac

    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64)   ARCH="amd64" ;;
        arm64|aarch64)  ARCH="arm64" ;;
        *) die "unsupported CPU architecture: $raw_arch" ;;
    esac

    requested_version="${PLUGIN_GUARD_VERSION:-latest}"
    install_dir="${PLUGIN_GUARD_INSTALL_DIR:-$HOME/.local/bin}"

    if [ "$requested_version" = "latest" ]; then
        printf 'Resolving latest PluginGuard release from GitHub...\n'
        TAG="$(resolve_latest_tag)"
        if [ -z "$TAG" ]; then
            die "failed to resolve latest release tag from GitHub"
        fi
    else
        case "$requested_version" in
            v*) TAG="$requested_version" ;;
            *)  TAG="v${requested_version}" ;;
        esac
    fi

    if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z._-]+)?$'; then
        die "invalid release tag: $TAG"
    fi

    ASSET="plugin-guard-${OS}-${ARCH}"
    BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"

    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/plugin-guard-install.XXXXXX")"

    printf 'Downloading SHA256SUMS.txt (%s)...\n' "$TAG"
    download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

    EXPECTED_HASH="$(awk -v name="$ASSET" '
        {
            f = $2
            sub(/^\*/, "", f)
            if (f == name) {
                print tolower($1)
                exit
            }
        }
    ' "${TMP_DIR}/SHA256SUMS.txt")"

    if [ -z "$EXPECTED_HASH" ]; then
        die "SHA256SUMS.txt does not contain an entry for ${ASSET}"
    fi

    printf 'Downloading %s (%s)...\n' "$ASSET" "$TAG"
    download_file "${BASE_URL}/${ASSET}" "${TMP_DIR}/${ASSET}"

    ACTUAL_HASH="$(compute_sha256 "${TMP_DIR}/${ASSET}")"
    if [ "$ACTUAL_HASH" != "$EXPECTED_HASH" ]; then
        die "SHA-256 verification failed for ${ASSET}. Expected ${EXPECTED_HASH}, got ${ACTUAL_HASH}. Aborting."
    fi
    printf '  Verified SHA-256: %s\n' "$ACTUAL_HASH"

    chmod 755 "${TMP_DIR}/${ASSET}"
    INSTALLED_VER="$("${TMP_DIR}/${ASSET}" --version)" || die "downloaded binary failed --version check"

    # Stage inside $install_dir on the same filesystem so mv is an atomic rename(2).
    mkdir -p "$install_dir"
    STAGED_BIN="${install_dir}/.plugin-guard.tmp.$$"
    cp -p "${TMP_DIR}/${ASSET}" "$STAGED_BIN"
    chmod 755 "$STAGED_BIN"
    mv -f "$STAGED_BIN" "${install_dir}/plugin-guard"
    STAGED_BIN=""

    printf '\nInstalled %s to %s/plugin-guard\n' "$INSTALLED_VER" "$install_dir"

    case ":${PATH}:" in
        *":${install_dir}:"*) ;;
        *)
            printf '\nNote: %s is not currently in your PATH. Add this to your shell profile:\n' "$install_dir"
            printf '  export PATH="%s:$PATH"\n' "$install_dir"
            ;;
    esac

    printf '\nNext steps:\n'
    printf '  plugin-guard demo --dashboard   # Run the 5-fixture Red-Team demo + Security Console\n'
    printf '  plugin-guard status             # Inspect all 8 IDE & AI agent ecosystems\n'
    printf '  plugin-guard bench              # Run the reproducible 50-case accuracy & latency benchmark\n\n'
}

main "$@"
