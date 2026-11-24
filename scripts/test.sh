#!/bin/sh
# Runs the unit tests. With only the Xcode Command Line Tools installed, SwiftPM sometimes
# fails to locate the swift-testing macro plugin; pointing at it explicitly avoids that.
set -eu
cd "$(dirname "$0")/.."
PLUGINS="$(xcode-select -p)/usr/lib/swift/host/plugins/testing"
if [ -d "$PLUGINS" ]; then
    exec swift test -Xswiftc -plugin-path -Xswiftc "$PLUGINS" "$@"
else
    exec swift test "$@"
fi
