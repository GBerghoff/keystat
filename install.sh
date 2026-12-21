#!/bin/sh
# keystat Linux / macOS installer
# Usage: curl -fsSL https://raw.githubusercontent.com/GBerghoff/keystat/main/install.sh | sh
# Rootless: curl -fsSL https://raw.githubusercontent.com/GBerghoff/keystat/main/install.sh | INSTALL_DIR="$HOME/.local/bin" sh
# Optional env vars: VERSION=v0.1.0 (or KEYSTAT_VERSION) INSTALL_DIR="$HOME/.local/bin" (or KEYSTAT_INSTALL_DIR)
set -eu

REPO="${KEYSTAT_GITHUB_REPO:-GBerghoff/keystat}"
BASE_URL="${KEYSTAT_BASE_URL:-https://github.com/${REPO}}"
while [ "${BASE_URL%/}" != "$BASE_URL" ]; do
    BASE_URL="${BASE_URL%/}"
done
API_URL="${KEYSTAT_API_URL:-https://api.github.com}"
while [ "${API_URL%/}" != "$API_URL" ]; do
    API_URL="${API_URL%/}"
done
AUTH_TOKEN="${GITHUB_TOKEN:-${GH_TOKEN:-}}"

BINARY="keystat"
EXPLICIT_INSTALL_DIR="${KEYSTAT_INSTALL_DIR:-${INSTALL_DIR:-}}"
INSTALL_DIR="${EXPLICIT_INSTALL_DIR:-/usr/local/bin}"
case "$INSTALL_DIR" in
    \~/*|\~)
        if [ -z "${HOME:-}" ]; then
            echo "Cannot expand '~' in INSTALL_DIR (${INSTALL_DIR}): HOME is not set." >&2
            exit 1
        fi
        case "$INSTALL_DIR" in
            \~/*) INSTALL_DIR="${HOME%/}/${INSTALL_DIR#\~/}" ;;
            \~)   INSTALL_DIR="${HOME}" ;;
        esac
        ;;
esac
while [ "$INSTALL_DIR" != "/" ] && [ "${INSTALL_DIR%/}" != "$INSTALL_DIR" ]; do
    INSTALL_DIR="${INSTALL_DIR%/}"
done

OS="$(uname -s)"
case "$OS" in
    Linux)  GOOS="linux" ;;
    Darwin) GOOS="darwin" ;;
    *)
        echo "Unsupported OS: $OS (use install.ps1 on Windows)" >&2
        exit 1
        ;;
esac

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)   GOARCH="amd64" ;;
    arm64|aarch64)  GOARCH="arm64" ;;
    *)
        echo "Unsupported architecture: $ARCH" >&2
        exit 1
        ;;
esac

# Prefer native arm64 binary when running inside a Rosetta 2 terminal on Apple Silicon.
if [ "$GOOS" = "darwin" ] && [ "$GOARCH" = "amd64" ]; then
    if [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = "1" ]; then
        GOARCH="arm64"
    fi
fi

json_extract() {
    awk -v mode="$1" -v target="${2:-}" '
    BEGIN { depth = 0; key = ""; expect_val = 0; last_str = "" }
    {
        s = $0
        while (length(s) > 0) {
            if (match(s, /^"([^"\\]|\\.)*"/)) {
                tok = substr(s, 2, RLENGTH - 2)
                s = substr(s, RLENGTH + 1)
                if (expect_val) {
                    if (mode == "tag" && depth == 1 && key == "tag_name") {
                        print tok
                        exit
                    }
                    if (mode == "asset" && depth == 2) {
                        if (key == "name") cur_name[depth] = tok
                        else if (key == "url") cur_url[depth] = tok
                    }
                    expect_val = 0
                    key = ""
                } else {
                    last_str = tok
                }
            } else if (match(s, /^[^]"{}:,[]+/)) {
                s = substr(s, RLENGTH + 1)
            } else {
                ch = substr(s, 1, 1)
                s = substr(s, 2)
                if (ch == "{") {
                    depth++
                    cur_name[depth] = ""
                    cur_url[depth] = ""
                    expect_val = 0
                    key = ""
                    last_str = ""
                } else if (ch == "}") {
                    if (mode == "asset" && depth == 2 && cur_name[depth] == target && cur_url[depth] != "") {
                        print cur_url[depth]
                        exit
                    }
                    cur_name[depth] = ""
                    cur_url[depth] = ""
                    if (depth > 0) depth--
                    expect_val = 0
                    key = ""
                    last_str = ""
                } else if (ch == ":") {
                    key = last_str
                    expect_val = 1
                    last_str = ""
                } else {
                    expect_val = 0
                    key = ""
                    last_str = ""
                }
            }
        }
    }'
}

RAW_VERSION="${KEYSTAT_VERSION:-${VERSION:-}}"
VERSION="$RAW_VERSION"
if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
    EFFECTIVE_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "${BASE_URL}/releases/latest" 2>/dev/null || true)"
    case "$EFFECTIVE_URL" in
        */releases/tag/*)
            VERSION="${EFFECTIVE_URL##*/releases/tag/}"
            VERSION="${VERSION%%[?#]*}"
            ;;
        *)
            VERSION=""
            ;;
    esac
    if [ -z "$VERSION" ] && [ -n "$AUTH_TOKEN" ]; then
        LATEST_JSON="$(curl -fsSL \
            -H "Accept: application/vnd.github+json" \
            -H "Authorization: Bearer ${AUTH_TOKEN}" \
            "${API_URL}/repos/${REPO}/releases/latest" 2>/dev/null || true)"
        if [ -n "$LATEST_JSON" ]; then
            VERSION="$(printf '%s\n' "$LATEST_JSON" | json_extract tag)"
        fi
    fi
fi

VERSION="${VERSION#[vV]}"
if [ -z "$VERSION" ] || [ "$VERSION" = "latest" ]; then
    if [ -n "$RAW_VERSION" ] && [ "$RAW_VERSION" != "latest" ]; then
        echo "Invalid ${BINARY} version '${RAW_VERSION}' (expected e.g. v0.1.0)." >&2
    else
        echo "Failed to resolve latest ${BINARY} release tag (set VERSION=vX.Y.Z to install a specific tag)." >&2
    fi
    exit 1
fi
case "$VERSION" in
    *[!0-9A-Za-z._+-]*)
        echo "Invalid ${BINARY} version '${RAW_VERSION:-$VERSION}'." >&2
        exit 1
        ;;
esac
VER_NO_V="$VERSION"
VERSION="v${VER_NO_V}"

ARCHIVE_NAME="${BINARY}_${VER_NO_V}_${GOOS}_${GOARCH}.tar.gz"
DOWNLOAD_URL="${BASE_URL}/releases/download/${VERSION}"

WORK_DIR="$(mktemp -d 2>/dev/null || mktemp -d -t keystat.XXXXXX)"
TMP_BIN=""
USED_SUDO=0
RELEASE_JSON=""

cleanup() {
    rm -rf "$WORK_DIR"
    if [ -n "${TMP_BIN:-}" ] && [ -e "$TMP_BIN" ]; then
        if [ "$USED_SUDO" = "1" ] && command -v sudo >/dev/null 2>&1; then
            sudo rm -f "$TMP_BIN" 2>/dev/null || rm -f "$TMP_BIN" 2>/dev/null || true
        else
            rm -f "$TMP_BIN" 2>/dev/null || true
        fi
    fi
}
trap 'cleanup' EXIT
trap 'trap - EXIT; cleanup; exit 1' INT TERM HUP

echo "Downloading ${BINARY} ${VERSION} (${GOOS}/${GOARCH})..."
if [ -n "$AUTH_TOKEN" ]; then
    if ! curl -fsSL "${DOWNLOAD_URL}/${ARCHIVE_NAME}" -o "${WORK_DIR}/${ARCHIVE_NAME}" 2>/dev/null \
        || ! curl -fsSL "${DOWNLOAD_URL}/checksums.txt" -o "${WORK_DIR}/checksums.txt" 2>/dev/null; then
        RELEASE_JSON="$(curl -fsSL \
            -H "Accept: application/vnd.github+json" \
            -H "Authorization: Bearer ${AUTH_TOKEN}" \
            "${API_URL}/repos/${REPO}/releases/tags/${VERSION}")"
        ARCHIVE_ASSET_URL="$(printf '%s\n' "$RELEASE_JSON" | json_extract asset "$ARCHIVE_NAME")"
        CHECKSUMS_ASSET_URL="$(printf '%s\n' "$RELEASE_JSON" | json_extract asset "checksums.txt")"
        if [ -z "$ARCHIVE_ASSET_URL" ] || [ -z "$CHECKSUMS_ASSET_URL" ]; then
            echo "Release assets (${ARCHIVE_NAME}, checksums.txt) not found in ${REPO} ${VERSION}." >&2
            exit 1
        fi
        curl -fsSL \
            -H "Accept: application/octet-stream" \
            -H "Authorization: Bearer ${AUTH_TOKEN}" \
            "$ARCHIVE_ASSET_URL" -o "${WORK_DIR}/${ARCHIVE_NAME}"
        curl -fsSL \
            -H "Accept: application/octet-stream" \
            -H "Authorization: Bearer ${AUTH_TOKEN}" \
            "$CHECKSUMS_ASSET_URL" -o "${WORK_DIR}/checksums.txt"
    fi
else
    curl -fsSL "${DOWNLOAD_URL}/${ARCHIVE_NAME}" -o "${WORK_DIR}/${ARCHIVE_NAME}"
    curl -fsSL "${DOWNLOAD_URL}/checksums.txt" -o "${WORK_DIR}/checksums.txt"
fi

if command -v cosign >/dev/null 2>&1; then
    BUNDLE_NAME="checksums.txt.sigstore.json"
    BUNDLE_PATH="${WORK_DIR}/${BUNDLE_NAME}"
    BUNDLE_FETCHED=0
    if [ -n "$AUTH_TOKEN" ]; then
        if curl -fsSL "${DOWNLOAD_URL}/${BUNDLE_NAME}" -o "$BUNDLE_PATH" 2>/dev/null; then
            BUNDLE_FETCHED=1
        else
            if [ -z "$RELEASE_JSON" ]; then
                RELEASE_JSON="$(curl -fsSL \
                    -H "Accept: application/vnd.github+json" \
                    -H "Authorization: Bearer ${AUTH_TOKEN}" \
                    "${API_URL}/repos/${REPO}/releases/tags/${VERSION}" 2>/dev/null || true)"
            fi
            BUNDLE_ASSET_URL=""
            if [ -n "$RELEASE_JSON" ]; then
                BUNDLE_ASSET_URL="$(printf '%s\n' "$RELEASE_JSON" | json_extract asset "$BUNDLE_NAME")"
            fi
            if [ -n "$BUNDLE_ASSET_URL" ]; then
                curl -fsSL \
                    -H "Accept: application/octet-stream" \
                    -H "Authorization: Bearer ${AUTH_TOKEN}" \
                    "$BUNDLE_ASSET_URL" -o "$BUNDLE_PATH"
                BUNDLE_FETCHED=1
            fi
        fi
    else
        if curl -fsSL "${DOWNLOAD_URL}/${BUNDLE_NAME}" -o "$BUNDLE_PATH" 2>/dev/null; then
            BUNDLE_FETCHED=1
        fi
    fi

    if [ "$BUNDLE_FETCHED" = "1" ]; then
        echo "Verifying checksums.txt signature with cosign..."
        if cosign verify-blob --help 2>&1 | grep -q -- '--new-bundle-format'; then
            set -- --new-bundle-format
        else
            set --
        fi
        cosign verify-blob "$@" \
            --bundle "$BUNDLE_PATH" \
            --certificate-identity-regexp '^https://github\.com/GBerghoff/keystat/\.github/workflows/release\.yml@refs/tags/v.*$' \
            --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
            "${WORK_DIR}/checksums.txt" >/dev/null
    else
        echo "Note: ${BUNDLE_NAME} not found; skipping Cosign signature verification." >&2
    fi
fi

EXPECTED="$(awk -v f="${ARCHIVE_NAME}" '{
    sub(/\r$/, "")
    name = $2
    sub(/^\*/, "", name)
    if (name == f) {
        print tolower($1)
        exit
    }
}' "${WORK_DIR}/checksums.txt")"
if [ -z "$EXPECTED" ]; then
    echo "Checksum for ${ARCHIVE_NAME} not found in checksums.txt." >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${WORK_DIR}/${ARCHIVE_NAME}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
elif command -v shasum >/dev/null 2>&1; then
    ACTUAL="$(shasum -a 256 "${WORK_DIR}/${ARCHIVE_NAME}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
else
    echo "Neither sha256sum nor shasum found for SHA-256 verification." >&2
    exit 1
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
    echo "Checksum mismatch for ${ARCHIVE_NAME} (expected ${EXPECTED}, got ${ACTUAL})." >&2
    exit 1
fi

tar -xzf "${WORK_DIR}/${ARCHIVE_NAME}" -C "${WORK_DIR}" "${BINARY}"
if [ "$GOOS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
    xattr -d com.apple.quarantine "${WORK_DIR}/${BINARY}" 2>/dev/null || true
fi

mkdir -p "$INSTALL_DIR" 2>/dev/null || true
if [ ! -w "$INSTALL_DIR" ] && [ -z "$EXPLICIT_INSTALL_DIR" ] && [ -n "${HOME:-}" ]; then
    if ! command -v sudo >/dev/null 2>&1 || { [ ! -t 0 ] && ! ( : </dev/tty ) 2>/dev/null && ! sudo -n true 2>/dev/null; }; then
        INSTALL_DIR="${HOME%/}/.local/bin"
        mkdir -p "$INSTALL_DIR"
    fi
fi
TMP_BIN="${INSTALL_DIR}/.${BINARY}.tmp.$$"

if [ -w "$INSTALL_DIR" ]; then
    cp "${WORK_DIR}/${BINARY}" "$TMP_BIN"
    chmod 0755 "$TMP_BIN"
    mv -f "$TMP_BIN" "${INSTALL_DIR}/${BINARY}"
    if [ "$GOOS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
        xattr -d com.apple.quarantine "${INSTALL_DIR}/${BINARY}" 2>/dev/null || true
    fi
elif command -v sudo >/dev/null 2>&1 && { [ -t 0 ] || ( : </dev/tty ) 2>/dev/null || sudo -n true 2>/dev/null; }; then
    echo "Installing to ${INSTALL_DIR} (requires sudo)..."
    USED_SUDO=1
    sudo mkdir -p "$INSTALL_DIR"
    sudo cp "${WORK_DIR}/${BINARY}" "$TMP_BIN"
    sudo chmod 0755 "$TMP_BIN"
    sudo mv -f "$TMP_BIN" "${INSTALL_DIR}/${BINARY}"
    if [ "$GOOS" = "darwin" ] && command -v xattr >/dev/null 2>&1; then
        sudo xattr -d com.apple.quarantine "${INSTALL_DIR}/${BINARY}" 2>/dev/null || true
    fi
else
    echo "Cannot write to ${INSTALL_DIR} (no writable directory or interactive sudo available)." >&2
    echo "Re-run with: curl -fsSL https://raw.githubusercontent.com/${REPO}/main/install.sh | INSTALL_DIR=\"\$HOME/.local/bin\" sh" >&2
    exit 1
fi

echo "Installed ${BINARY} ${VERSION} to ${INSTALL_DIR}/${BINARY}"
case ":${PATH:-}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) echo "Note: add ${INSTALL_DIR} to your PATH if it is not already included." ;;
esac
echo "Run '${BINARY} --help' to get started."
