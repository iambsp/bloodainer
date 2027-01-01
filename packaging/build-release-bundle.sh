#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ]; then
    echo "usage: $0 <out_dir> <version>" >&2
    exit 2
fi

OUT_DIR="$1"
VERSION="$2"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$HOME/.blood/bin:$PATH"

for cmd in blood codesign python3 shasum tar mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "error: required command not found: $cmd" >&2
        exit 1
    }
done

mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/bloodainer-pkg.XXXXXX")"
chmod 0700 "$STAGE_DIR"
cleanup() {
    rm -rf "$STAGE_DIR"
}
trap cleanup EXIT INT TERM

BUNDLE_DIR="$STAGE_DIR/bundle"
mkdir -p "$BUNDLE_DIR"

echo "Building bloodainer ($VERSION)..."
(
    cd "$REPO_ROOT"
    blood build -o "$BUNDLE_DIR/bloodainer"
)

echo "Signing bloodainer with entitlements.plist..."
codesign --sign - --entitlements "$REPO_ROOT/entitlements.plist" --force "$BUNDLE_DIR/bloodainer"
codesign --verify --strict "$BUNDLE_DIR/bloodainer"

cat > "$BUNDLE_DIR/bloodainerctl" <<'EOF'
#!/bin/sh
set -eu

# Standalone client-only launcher: refuses silent fallback to local VM/daemon startup.
export BLOODAINER_CLIENT_ONLY=1

cmd="${1:-}"
case "$cmd" in
    daemon|serve|vm-smoke|simulate|reclaim-bench|dtb)
        echo "error: bloodainerctl is client-only and refuses daemon/VM command: $cmd" >&2
        exit 2
        ;;
esac

SELF_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
exec "$SELF_DIR/bloodainer" "$@"
EOF
chmod 0755 "$BUNDLE_DIR/bloodainerctl"

cp -R "$REPO_ROOT/desktop" "$BUNDLE_DIR/desktop"
cp -R "$REPO_ROOT/ops" "$BUNDLE_DIR/ops"
find "$BUNDLE_DIR/desktop" "$BUNDLE_DIR/ops" -type d -name '__pycache__' -exec rm -rf {} +
find "$BUNDLE_DIR/desktop" "$BUNDLE_DIR/ops" -type f \( -name '*.pyc' -o -name '.DS_Store' \) -delete
cp "$REPO_ROOT/entitlements.plist" "$BUNDLE_DIR/entitlements.plist"
cp "$REPO_ROOT/LICENSE" "$BUNDLE_DIR/LICENSE"
cp "$REPO_ROOT/README.md" "$BUNDLE_DIR/README.md"

echo "Generating SBOM.spdx.json..."
python3 "$REPO_ROOT/packaging/generate-sbom.py" \
    --repo-root "$REPO_ROOT" \
    --version "$VERSION" \
    --output "$BUNDLE_DIR/SBOM.spdx.json" \
    --artifact "bloodainer=$BUNDLE_DIR/bloodainer" \
    --artifact "bloodainerctl=$BUNDLE_DIR/bloodainerctl" \
    --artifact "entitlements.plist=$BUNDLE_DIR/entitlements.plist" \
    --artifact "LICENSE=$BUNDLE_DIR/LICENSE" \
    --artifact "README.md=$BUNDLE_DIR/README.md"

echo "Generating internal SHA256SUMS.txt..."
(
    cd "$BUNDLE_DIR"
    find . -type f ! -name 'SHA256SUMS.txt' | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r rel; do
        shasum -a 256 "$rel"
    done > SHA256SUMS.txt
)

ARCHIVE_NAME="bloodainer-${VERSION}-macos-arm64.tar.gz"
echo "Creating ${OUT_DIR}/${ARCHIVE_NAME}..."
COPYFILE_DISABLE=1 tar -czf "${OUT_DIR}/${ARCHIVE_NAME}" -C "$BUNDLE_DIR" .

(
    cd "$OUT_DIR"
    shasum -a 256 "$ARCHIVE_NAME" > SHA256SUMS.txt
)

echo "Release bundle ready: ${OUT_DIR}/${ARCHIVE_NAME}"
cat "${OUT_DIR}/SHA256SUMS.txt"
