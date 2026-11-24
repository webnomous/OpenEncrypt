#!/bin/sh
# Builds build/OpenEncrypt.app (and build/OpenEncrypt.zip) from source.
#
# Run it from Terminal as:  sh scripts/build.sh
#
# macOS tags every file created by a process that descends from a downloaded app, or from a
# downloaded or app-created *script* that is executed directly (com.apple.provenance), and an
# app built that way passes the tag on to every file it writes. Running this script through
# `sh` starts only the system shell, so a build from Terminal comes out untagged.
set -eu
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
APP="build/OpenEncrypt.app"
NEUTRAL_TIME="198001010000" # 1980-01-01 00:00 UTC, the same neutral date used for encrypted files

echo "==> Compiling (release)"
# No debug info. Swift 6 records only module-relative file names (#fileID), so no local
# paths are compiled in; the check below enforces that.
swift build -c release --product OpenEncrypt -Xswiftc -gnone
BIN="$(swift build -c release --show-bin-path)/OpenEncrypt"

echo "==> Assembling $APP"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp -X "$BIN" "$APP/Contents/MacOS/OpenEncrypt"
cp -X Resources/Info.plist "$APP/Contents/Info.plist"
cp -X Resources/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
printf 'APPL????' > "$APP/Contents/PkgInfo"

echo "==> Stripping symbols"
strip "$APP/Contents/MacOS/OpenEncrypt"

echo "==> Checking the binary for anything that identifies this machine or its user"
for needle in "$(id -un)" "$HOME" "$ROOT" "$(scutil --get ComputerName 2>/dev/null || true)" "$(hostname -s)"; do
    [ "${#needle}" -ge 4 ] || continue
    if strings -a "$APP/Contents/MacOS/OpenEncrypt" | grep -qiF -- "$needle"; then
        echo "error: the binary contains \"$needle\". Refusing to package it." >&2
        exit 1
    fi
done

echo "==> Signing (ad-hoc, hardened runtime, no entitlements)"
xattr -cr "$APP" 2>/dev/null || true
codesign --force --sign - --options runtime --timestamp=none \
    --identifier org.openencrypt.OpenEncrypt \
    --entitlements Resources/OpenEncrypt.entitlements "$APP"
codesign --verify --strict "$APP"

# File dates would otherwise reveal when (and in which time zone) the app was built.
find "$APP" -exec env TZ=UTC touch -h -t "$NEUTRAL_TIME" {} +

echo "==> Packaging build/OpenEncrypt.zip (no extended attributes, owner IDs or local time stamps)"
rm -f build/OpenEncrypt.zip
(cd build && TZ=UTC zip -X -r -q -y OpenEncrypt.zip OpenEncrypt.app)

if xattr "$APP/Contents/MacOS/OpenEncrypt" 2>/dev/null | grep -q "com.apple.provenance"; then
    cat >&2 <<'WARN'

warning: macOS tagged this build (com.apple.provenance), so every file it writes would
         carry the same tag. Rebuild from Terminal.app with a clean slate:

             rm -rf .build build
             sh scripts/build.sh

         Don't run it as ./scripts/build.sh, and don't run it from a terminal inside
         another app (an editor, IDE or AI assistant).
WARN
fi
echo "Done: $APP"
