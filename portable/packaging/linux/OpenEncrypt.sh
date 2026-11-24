#!/bin/sh
set -eu
app_root=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd)
export TCL_LIBRARY="$app_root/runtime/lib/tcl9.0"
export TK_LIBRARY="$app_root/runtime/lib/tk9.0"
exec "$app_root/runtime/bin/python3" -I -B -m openencrypt_portable "$@"
