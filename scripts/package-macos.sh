#!/bin/sh
# Package the native app for direct distribution, independently of the App Store.
set -eu

usage() {
    cat <<'USAGE'
Usage from the checked-out release source on an Apple silicon Mac with Xcode:
  sh scripts/package-macos.sh prepare   SIGNED.dmg
  sh scripts/package-macos.sh submit    SIGNED.dmg
  sh scripts/package-macos.sh finalize  SIGNED.dmg SUBMISSION_ID RELEASE.dmg

Prepare uses OPENENCRYPT_DEVELOPER_ID, the name or fingerprint of a Developer
ID Application identity in your Keychain. Submit and finalize use
OPENENCRYPT_NOTARY_PROFILE, the name of a profile saved by notarytool in your
Keychain. Submit prints Apple's submission ID. Finalize can resume with that
same ID. It waits for acceptance, verifies the ticket and Gatekeeper checks,
and prints the SHA-256 of the final disk image. Use new file paths in existing
directories for both outputs. Publish the output of finalize.
USAGE
}

fail() { printf '%s\n' "$*" >&2; exit 1; }

[ "$#" -ge 1 ] || { usage; exit 2; }
case "$1" in -h|--help) usage; exit 0;; esac
[ "$(uname -s)" = Darwin ] || fail 'macOS with Xcode is required.'
root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)
app_id=org.openencrypt.OpenEncrypt
image_id=$app_id.diskimage
workspace=''
mountpoint=''
cleanup() {
    if [ -n "$mountpoint" ]; then
        hdiutil detach "$mountpoint" >/dev/null || return
    fi
    if [ -n "$workspace" ]; then rm -rf "$workspace"; fi
}
trap 'result=$?; cleanup; exit "$result"' EXIT
trap 'exit 1' HUP INT TERM

# Stage beside the output so that publishing a completed file is atomic.
prepare_output() {
    case "$1" in *.dmg) ;; *) fail 'The output name must end in .dmg.';; esac
    parent=$(CDPATH='' cd -- "$(dirname -- "$1")" && pwd -P)
    output=$parent/$(basename -- "$1")
    if [ -e "$output" ] || [ -L "$output" ]; then fail "Output already exists: $output"; fi
    workspace=$(mktemp -d "$parent/.openencrypt-dmg.XXXXXX")
}

verify_signature() {
    codesign --verify --strict --verbose=2 "$1"
    details=$(codesign --display --verbose=4 "$1" 2>&1)
    printf '%s\n' "$details" | grep -Fqx "Identifier=$2" || fail "Unexpected code-signing identifier: $1"
    printf '%s\n' "$details" | grep -q '^Authority=Developer ID Application:' || fail "A Developer ID Application signature is required: $1"
}

# The HFS disc writer supplies Finder type metadata. Remove only that packaging
# metadata from the signed bundle in the writable staging image. Never alter
# the downloaded or installed app, and never remove quarantine attributes.
check_app_metadata() {
    find "$1" -exec sh -eu -c '
        mode=$1; shift
        for item do
            attrs=$(xattr -s "$item")
            if printf "%s\n" "$attrs" | grep -Fqx com.apple.provenance; then
                printf "The distribution contains inherited build metadata at %s\n" "$item" >&2
                exit 1
            fi
            if [ "$mode" = staging ] && printf "%s\n" "$attrs" | grep -Fqx com.apple.FinderInfo; then
                xattr -s -d com.apple.FinderInfo "$item"
            fi
        done
    ' sh "$2" {} +
}

verify_volume() {
    [ "$(readlink "$1/Applications")" = /Applications ] || fail 'The Applications drop target is missing.'
    cmp "$root/scripts/macos-release-layout/Finder-layout.bin" "$1/.DS_Store"
    check_app_metadata "$1/OpenEncrypt.app" verify
    verify_signature "$1/OpenEncrypt.app" "$app_id"
}

case "$1" in
    prepare)
        [ "$#" -eq 2 ] || { usage; exit 2; }
        [ -n "${OPENENCRYPT_DEVELOPER_ID:-}" ] || fail 'Set the Developer ID Application identity name or fingerprint.'
        [ "$(uname -m)" = arm64 ] || fail 'Use a native Apple silicon shell to prepare the arm64 release.'
        prepare_output "$2"
        sh "$root/scripts/build.sh"
        disc=$workspace/disc
        mkdir "$disc"
        app=$disc/OpenEncrypt.app
        ditto --norsrc --noextattr "$root/build/OpenEncrypt.app" "$app"
        [ "$(lipo -archs "$app/Contents/MacOS/OpenEncrypt")" = arm64 ] || fail 'The direct release requires an arm64 app binary.'
        codesign --force --sign "$OPENENCRYPT_DEVELOPER_ID" --timestamp --options runtime \
            --identifier "$app_id" --entitlements "$root/Resources/OpenEncrypt.entitlements" "$app"
        verify_signature "$app" "$app_id"
        ln -s /Applications "$disc/Applications"
        # The Finder template contains the window size and the two icon positions.
        cp "$root/scripts/macos-release-layout/Finder-layout.bin" "$disc/.DS_Store"
        # Assemble the HFS filesystem from file contents rather than importing
        # the build machine's per-file extended attributes into the product.
        hdiutil makehybrid -hfs -hfs-volume-name 'Drag OpenEncrypt to Applications' \
            -o "$workspace/layout.dmg" "$disc"
        hdiutil convert "$workspace/layout.dmg" -format UDRW -o "$workspace/writable.dmg"
        mkdir "$workspace/mounted"
        hdiutil attach -readwrite -nobrowse -mountpoint "$workspace/mounted" "$workspace/writable.dmg" >/dev/null
        mountpoint=$workspace/mounted
        check_app_metadata "$mountpoint/OpenEncrypt.app" staging
        verify_volume "$mountpoint"
        hdiutil detach "$mountpoint" >/dev/null
        mountpoint=''
        hdiutil convert "$workspace/writable.dmg" -format UDZO -o "$workspace/signed.dmg"
        codesign --force --timestamp --sign "$OPENENCRYPT_DEVELOPER_ID" \
            --identifier "$image_id" "$workspace/signed.dmg"
        verify_signature "$workspace/signed.dmg" "$image_id"
        hdiutil attach -readonly -nobrowse -mountpoint "$workspace/mounted" "$workspace/signed.dmg" >/dev/null
        mountpoint=$workspace/mounted
        verify_volume "$mountpoint"
        hdiutil detach "$mountpoint" >/dev/null
        mountpoint=''
        link "$workspace/signed.dmg" "$output"
        shasum -a 256 "$output"
        ;;
    submit)
        [ "$#" -eq 2 ] || { usage; exit 2; }
        [ -n "${OPENENCRYPT_NOTARY_PROFILE:-}" ] || fail 'Set the name of the notarytool Keychain profile.'
        verify_signature "$2" "$image_id"
        xcrun notarytool submit "$2" --keychain-profile "$OPENENCRYPT_NOTARY_PROFILE" \
            --no-progress --output-format json
        ;;
    finalize)
        [ "$#" -eq 4 ] || { usage; exit 2; }
        [ -n "${OPENENCRYPT_NOTARY_PROFILE:-}" ] || fail 'Set the name of the notarytool Keychain profile.'
        prepare_output "$4"
        # The original upload stays intact. Only the staged release receives the ticket.
        staged=$workspace/release.dmg
        ditto "$2" "$staged"
        verify_signature "$staged" "$image_id"
        xcrun notarytool wait "$3" --keychain-profile "$OPENENCRYPT_NOTARY_PROFILE" \
            --output-format json || printf '%s\n' 'Checking the submission log for its final result.' >&2
        xcrun notarytool log "$3" --keychain-profile "$OPENENCRYPT_NOTARY_PROFILE" "$workspace/log.json"
        status=$(plutil -extract status raw -o - "$workspace/log.json")
        [ "$status" = Accepted ] || { cat "$workspace/log.json" >&2; fail "Apple reported $status."; }
        reported_hash=$(plutil -extract sha256 raw -o - "$workspace/log.json")
        actual_hash=$(shasum -a 256 < "$staged" | cut -c 1-64)
        [ "$reported_hash" = "$actual_hash" ] || fail 'The Apple receipt belongs to different disk image bytes.'
        xcrun stapler staple "$staged"
        xcrun stapler validate "$staged"
        verify_signature "$staged" "$image_id"
        spctl --assess --type open --context context:primary-signature --verbose=4 "$staged"
        mkdir "$workspace/mounted" "$workspace/Applications"
        hdiutil attach -readonly -nobrowse -mountpoint "$workspace/mounted" "$staged" >/dev/null
        mountpoint=$workspace/mounted
        verify_volume "$mountpoint"
        installed=$workspace/Applications/OpenEncrypt.app
        ditto "$mountpoint/OpenEncrypt.app" "$installed"
        hdiutil detach "$mountpoint" >/dev/null
        mountpoint=''
        verify_signature "$installed" "$app_id"
        spctl --assess --type execute --verbose=4 "$installed"
        link "$staged" "$output"
        shasum -a 256 "$output"
        ;;
    *) usage; exit 2;;
esac
