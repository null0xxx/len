#!/bin/sh
set -eu

REPO="null0xxx/len"
LENREK_REV="df9fd82076e799075da532c61ad7f6e59f3a74a2"
INSTALL_DIR="${LEN_INSTALL_DIR:-$HOME/.local/bin}"

say() {
    printf '%s\n' "$*"
}

fail() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

need_cmd curl
need_cmd uname
need_cmd mktemp
need_cmd awk
need_cmd chmod
need_cmd mv

if command -v sha256sum >/dev/null 2>&1; then
    HASH_TOOL="sha256sum"
elif command -v shasum >/dev/null 2>&1; then
    HASH_TOOL="shasum"
else
    fail "missing required command: sha256sum (or shasum)"
fi

OS="$(uname -s)"
ARCH="$(uname -m)"
if [ "$OS" != "Linux" ] || [ "$ARCH" != "x86_64" ]; then
    say "Prebuilt binaries currently target Linux x86_64 (detected: $OS $ARCH)." >&2
    say "Install from source with Cargo instead:" >&2
    say "  cargo install --git https://github.com/${REPO}.git --locked" >&2
    exit 1
fi

VERSION="${LEN_VERSION:-}"
if [ -z "$VERSION" ]; then
    EFFECTIVE_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")" \
        || fail "failed to resolve latest release from GitHub"
    VERSION="${EFFECTIVE_URL##*/}"
fi

if ! printf '%s' "$VERSION" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?$'; then
    fail "invalid release version resolved: '$VERSION'"
fi

ASSET="len-${VERSION}-linux-x86_64"
BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"

old_umask="$(umask)"
umask 077
TMPDIR_LEN="$(mktemp -d "${TMPDIR:-/tmp}/len-install.XXXXXX")"
umask "$old_umask"

TMP_BIN=""
cleanup() {
    if [ -n "$TMP_BIN" ] && [ -e "$TMP_BIN" ]; then
        rm -f "$TMP_BIN" 2>/dev/null || true
    fi
    rm -f "$TMPDIR_LEN/SHA256SUMS" "$TMPDIR_LEN/$ASSET" 2>/dev/null || true
    rmdir "$TMPDIR_LEN" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

say "Downloading len ${VERSION} (${ASSET})..."
curl -fsSL --proto '=https' --tlsv1.2 -o "$TMPDIR_LEN/SHA256SUMS" "${BASE_URL}/SHA256SUMS" \
    || fail "failed to download ${BASE_URL}/SHA256SUMS"
curl -fsSL --proto '=https' --tlsv1.2 -o "$TMPDIR_LEN/$ASSET" "${BASE_URL}/${ASSET}" \
    || fail "failed to download ${BASE_URL}/${ASSET}"

expected_sha="$(awk -v f="$ASSET" '$2 == f { print $1; exit }' "$TMPDIR_LEN/SHA256SUMS")"
if ! printf '%s' "$expected_sha" | grep -Eq '^[0-9a-f]{64}$'; then
    fail "SHA256SUMS did not contain a valid checksum entry for ${ASSET}"
fi

if [ "$HASH_TOOL" = "sha256sum" ]; then
    actual_sha="$(sha256sum "$TMPDIR_LEN/$ASSET" | awk '{ print $1 }')"
else
    actual_sha="$(shasum -a 256 "$TMPDIR_LEN/$ASSET" | awk '{ print $1 }')"
fi

if [ "$actual_sha" != "$expected_sha" ]; then
    fail "SHA-256 verification failed for ${ASSET} (expected ${expected_sha}, got ${actual_sha})"
fi
say "Verified SHA-256: ${actual_sha}"

mkdir -p "$INSTALL_DIR"
TMP_BIN="${INSTALL_DIR}/.len.tmp.$$"
cp "$TMPDIR_LEN/$ASSET" "$TMP_BIN"
chmod 0755 "$TMP_BIN"
mv -f "$TMP_BIN" "${INSTALL_DIR}/len"
TMP_BIN=""

INSTALLED_VER="$("${INSTALL_DIR}/len" --version)"
say "Installed ${INSTALLED_VER} at ${INSTALL_DIR}/len"

case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        say ""
        say "Add ${INSTALL_DIR} to your PATH:"
        say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
        ;;
esac

if ! command -v lenrek >/dev/null 2>&1; then
    say ""
    say "Optional (for governed W ⊥ L workspaces with lenrek):"
    say "  cargo install --git https://github.com/null0xxx/lenrek.git --rev ${LENREK_REV} --locked"
fi

say ""
say "Next steps:"
say "  len doctor    # audit sandbox, XDG dirs, and local endpoint"
say "  len init      # create ~/.config/len/config.toml & system.md"
say "  len           # launch interactive TUI"
