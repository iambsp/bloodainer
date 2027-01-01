#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    echo "usage: $0 <out_dir> [signed_bloodainer_bin]" >&2
    exit 2
fi

OUT_DIR="$1"
BIN_SRC="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DESKTOP_SRC="$REPO_ROOT/desktop"
ENTITLEMENTS="$REPO_ROOT/entitlements.plist"

for asset in app.py index.html style.css app.js; do
    if [ ! -f "$DESKTOP_SRC/$asset" ]; then
        echo "error: missing desktop asset: $DESKTOP_SRC/$asset" >&2
        exit 1
    fi
done

if [ -n "$BIN_SRC" ] && [ ! -f "$BIN_SRC" ]; then
    echo "error: bloodainer binary not found: $BIN_SRC" >&2
    exit 1
fi

APP_DIR="$OUT_DIR/Bloodainer.app"
CONTENTS_DIR="$APP_DIR/Contents"
MACOS_DIR="$CONTENTS_DIR/MacOS"
RES_DIR="$CONTENTS_DIR/Resources"
RES_DESKTOP="$RES_DIR/desktop"
RES_BIN="$RES_DIR/bin"

rm -rf "$APP_DIR"
mkdir -p "$MACOS_DIR" "$RES_DESKTOP"

cat > "$CONTENTS_DIR/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Bloodainer</string>
    <key>CFBundleDisplayName</key>
    <string>Bloodainer</string>
    <key>CFBundleIdentifier</key>
    <string>dev.bloodainer.desktop</string>
    <key>CFBundleVersion</key>
    <string>1.0.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleExecutable</key>
    <string>bloodainer-desktop</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

for asset in app.py index.html style.css app.js; do
    install -m 0644 "$DESKTOP_SRC/$asset" "$RES_DESKTOP/$asset"
done
chmod 0755 "$RES_DESKTOP/app.py"

if [ -n "$BIN_SRC" ]; then
    mkdir -p "$RES_BIN"
    install -m 0755 "$BIN_SRC" "$RES_BIN/bloodainer"
    if [ -f "$ENTITLEMENTS" ]; then
        codesign --force --sign - --entitlements "$ENTITLEMENTS" "$RES_BIN/bloodainer"
    else
        codesign --force --sign - "$RES_BIN/bloodainer"
    fi
fi

cat > "$MACOS_DIR/bloodainer-desktop" <<'LAUNCHER'
#!/usr/bin/env bash
set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RES_DIR="$(cd "$SELF_DIR/../Resources" && pwd)"
export PATH="$RES_DIR/bin:$PATH"

if [ "$#" -eq 0 ] && [ -z "${BLOODAINER_DESKTOP_SOCK:-}" ]; then
    echo "error: pass --socket <path> or set BLOODAINER_DESKTOP_SOCK" >&2
    exit 2
fi

exec python3 "$RES_DIR/desktop/app.py" "$@"
LAUNCHER
chmod 0755 "$MACOS_DIR/bloodainer-desktop"

codesign --force --sign - "$APP_DIR"
echo "ok: built and ad-hoc signed $APP_DIR"
