#!/bin/sh
set -eu

REPO="iambsp/bloodainer"
INSTALL_DIR="${BLOODAINER_INSTALL_DIR:-$HOME/.local/bin}"
REQUESTED_VERSION="${BLOODAINER_VERSION:-latest}"

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

os="$(uname -s)"
arch="$(uname -m)"
if [ "$os" != "Darwin" ] || [ "$arch" != "arm64" ]; then
    fail "bloodainer requires macOS on Apple Silicon (Darwin arm64); detected $os $arch"
fi

for cmd in curl shasum tar mktemp codesign; do
    command -v "$cmd" >/dev/null 2>&1 || fail "required command not found: $cmd"
done

if [ "$REQUESTED_VERSION" = "latest" ]; then
    tag="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" \
        | sed -n 's/.*"tag_name":[[:space:]]*"\([^"]*\)".*/\1/p' \
        | head -n 1)"
    [ -n "$tag" ] || fail "failed to resolve latest release tag from GitHub"
else
    case "$REQUESTED_VERSION" in
        v*) tag="$REQUESTED_VERSION" ;;
        *)  tag="v$REQUESTED_VERSION" ;;
    esac
fi

archive="bloodainer-${tag}-macos-arm64.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${tag}"

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/bloodainer-install.XXXXXX")"
cleanup() {
    rm -rf "$tmpdir"
}
trap cleanup EXIT INT TERM

printf 'Downloading bloodainer %s (%s)...\n' "$tag" "$archive"
curl -fsSL "${base_url}/${archive}" -o "${tmpdir}/${archive}"
curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"

printf 'Verifying SHA-256 checksum...\n'
(
    cd "$tmpdir"
    grep "  ${archive}$" SHA256SUMS.txt > SHA256SUMS.verify \
        || fail "checksum entry for ${archive} missing from SHA256SUMS.txt"
    shasum -a 256 -c SHA256SUMS.verify
)

printf 'Extracting archive...\n'
tar -xzf "${tmpdir}/${archive}" -C "$tmpdir"

[ -f "${tmpdir}/bloodainer" ] || fail "extracted archive missing bloodainer binary"
[ -f "${tmpdir}/entitlements.plist" ] || fail "extracted archive missing entitlements.plist"

mkdir -p "$INSTALL_DIR"
install -m 0755 "${tmpdir}/bloodainer" "${INSTALL_DIR}/bloodainer"

printf 'Ad-hoc signing with com.apple.security.hypervisor entitlement...\n'
codesign --sign - --entitlements "${tmpdir}/entitlements.plist" --force "${INSTALL_DIR}/bloodainer"

printf '\nInstalled bloodainer %s to %s/bloodainer\n' "$tag" "$INSTALL_DIR"
case ":$PATH:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
        printf '\nAdd %s to your PATH:\n' "$INSTALL_DIR"
        printf '  export PATH="%s:$PATH"\n' "$INSTALL_DIR"
        ;;
esac
printf '\nNext steps:\n'
printf '  bloodainer doctor\n'
printf '  bloodainer vm-smoke\n'
