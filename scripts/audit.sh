#!/bin/sh
# Verifies OpenEncrypt's privacy and security claims on this Mac.
# Run after sh scripts/build.sh. Exits non-zero if any check fails.
set -u
cd "$(dirname "$0")/.."
APP="build/OpenEncrypt.app"
BIN="$APP/Contents/MacOS/OpenEncrypt"
FAILED=0

pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAILED=1; }

[ -x "$BIN" ] || { echo "Build the app first: sh scripts/build.sh"; exit 1; }

echo "== Static checks: $APP"
codesign --verify --strict "$APP" 2>/dev/null && pass "code signature is valid" || fail "code signature is valid"
codesign -dv "$APP" 2>&1 | grep -q "flags=.*runtime" && pass "hardened runtime is on" || fail "hardened runtime is on"
if codesign -d --entitlements - --xml "$APP" 2>/dev/null | grep -q "<key>"; then
    fail "no entitlements (no network, JIT, or debugger rights)"
else
    pass "no entitlements (no network, JIT, or debugger rights)"
fi
if otool -L "$BIN" | grep -qiE "CFNetwork|/Network.framework|WebKit"; then
    fail "links no networking frameworks"
else
    pass "links no networking frameworks"
fi
if nm -u "$BIN" 2>/dev/null | grep -qiE "URLSession|NSURLConnection|CFHTTP|CFSocket|_nw_|getaddrinfo|_sendto|_bind\$|_listen\$"; then
    fail "imports no HTTP, DNS, or listening APIs"
else
    pass "imports no HTTP, DNS, or listening APIs (connect() is used only by the self-check)"
fi
IDENTIFIED=""
for needle in "$(id -un)" "$HOME" "$(pwd)" "$(scutil --get ComputerName 2>/dev/null || true)" "$(hostname -s)"; do
    [ "${#needle}" -ge 4 ] || continue
    strings -a "$BIN" "$APP/Contents/Info.plist" | grep -qiF -- "$needle" && IDENTIFIED=1
done
if [ -z "$IDENTIFIED" ]; then pass "app contains no user, path, or machine names"; else fail "app contains no user, path, or machine names"; fi
if xattr "$BIN" 2>/dev/null | grep -q "com.apple.provenance"; then
    fail "app carries no provenance tag (it was built from inside another app; rebuild from Terminal.app with: sh scripts/build.sh)"
else
    pass "app carries no provenance tag, so the files it writes won't either"
fi
if strings -a "$BIN" | grep -qiE "claude|anthropic"; then fail "no AI-tool attribution in binary"; else pass "no AI-tool attribution in binary"; fi

echo "== Runtime checks: the exact lockdown the app applies at launch"
WORK="$(mktemp -d)"
swiftc -O -parse-as-library -module-name OpenEncryptCore \
    Sources/OpenEncryptCore/*.swift Sources/OpenEncrypt/Lockdown.swift scripts/LockdownCheck.swift \
    -o "$WORK/lockdown-check" || { fail "compile runtime check"; exit 1; }
"$WORK/lockdown-check" "$WORK" || FAILED=1
rm -rf "$WORK"

echo "== Leftover traces from earlier runs"
FOUND="$(find "$HOME/Library" "$(getconf DARWIN_USER_CACHE_DIR)" "$(getconf DARWIN_USER_TEMP_DIR)" \
    -iname '*openencrypt*' 2>/dev/null | head -5)"
if [ -n "$FOUND" ]; then echo "$FOUND"; fail "no per-app folders on disk"; else pass "no per-app folders on disk"; fi
if defaults read org.openencrypt.OpenEncrypt >/dev/null 2>&1; then fail "no preferences file"; else pass "no preferences file"; fi

echo
[ "$FAILED" -eq 0 ] && echo "All checks passed." || echo "Some checks FAILED."
exit "$FAILED"
