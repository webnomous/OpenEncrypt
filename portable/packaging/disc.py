"""Package mountable software discs from the audited native portable bundles."""
import argparse
import hashlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKAGING = Path(__file__).resolve().parent
PORTABLE = PACKAGING.parent
NOTICES = PACKAGING / "third-party-notices"
RELEASE = "1.0.0-preview.1"


def digest(path):
    check = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            check.update(block)
    return check.hexdigest()


def make_image(folder, platform, label, output):
    target = output / f"OpenEncrypt-{RELEASE}-{platform}.iso"
    subprocess.run(
        ["hdiutil", "makehybrid", "-udf", "-udf-version", "1.02", "-joliet", "-iso",
         "-default-volume-name", label, "-publisher", "Webnomous, LLC", "-o", str(target), str(folder)],
        check=True,
    )
    print(target.name, target.stat().st_size, digest(target), flush=True)


def new_disc(platform, media):
    root = media / platform
    root.mkdir(parents=True)
    shutil.copytree(NOTICES, root / "Third-party notices")
    shutil.copyfile(PORTABLE.parent / "LICENSE", root / "LICENSE.txt")
    return root


WINDOWS_README = """OpenEncrypt for Windows x64
Version 1.0.0-preview.1

Double-click OpenEncrypt.cmd on this mounted disc. The file and folder picker
opens using the included Windows runtime. Choose a file or folder on a
writable drive. The result is saved beside it.

For the terminal interface, open Command Prompt in the mounted drive and run
OpenEncrypt-cli.cmd --help. Eject the disc after closing OpenEncrypt.

This is a preview. The launcher has no Windows Authenticode publisher signature.
Use the release checksum and its signature to verify the disc before mounting.
Windows policies requiring signed programs may prevent it from running.

Source and updates: https://github.com/webnomous/OpenEncrypt
"""

LINUX_README = """OpenEncrypt for {platform} x86-64
Version 1.0.0-preview.1

Mount this image with your desktop's Disk Image Mounter. Open a terminal in the
mounted volume and type:

    sh ./OpenEncrypt.sh

Choose a file or folder in a writable location. The result is saved beside it.
For command-line options, run sh ./OpenEncrypt.sh --help.

The launcher extracts the bundled application into a private temporary
directory and removes that copy when the app exits. It works from a read-only
disc and includes its own Python runtime. The app requires an x86-64 glibc
system (2.34 or later), desktop X11 or XWayland, and 2 GiB of available
memory for default encryption, plus memory for the OS and the app.

{specific}

Verify the image's SHA-256 and release signature before mounting.
Source and updates: https://github.com/webnomous/OpenEncrypt
"""

STARTER = """#!/bin/sh
set -eu
umask 077
if [ "$(uname -m)" != "x86_64" ]; then
    echo "This OpenEncrypt image requires x86-64 Linux." >&2
    exit 1
fi
disc=$(CDPATH='' cd -P -- "$(dirname -- "$0")" && pwd)
archive="$disc/OpenEncrypt.tar.gz"
printf '%s  %s\n' '__DIGEST__' "$archive" | sha256sum --status -c ||
    { echo "The bundled OpenEncrypt archive failed its SHA-256 check." >&2; exit 1; }
# Some live desktops mount both optical media and /tmp with noexec. Use a
# private user directory when the normal temporary filesystem disallows launch.
runtime_dir=''
for parent in "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}" "$HOME"; do
    [ -d "$parent" ] || continue
    candidate=$(mktemp -d "$parent/.openencrypt-run.XXXXXXXX") || continue
    if cp /bin/true "$candidate/exec-check" && "$candidate/exec-check" 2>/dev/null; then
        runtime_dir=$candidate
        rm -f -- "$candidate/exec-check"
        break
    fi
    rm -rf -- "$candidate"
done
if [ -z "$runtime_dir" ]; then
    echo "OpenEncrypt needs a writable folder that allows running programs." >&2
    exit 1
fi
trap 'rm -rf -- "$runtime_dir"' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
tar -xzf "$archive" -C "$runtime_dir"
"$runtime_dir/OpenEncrypt/OpenEncrypt.sh" "$@"
"""


def write_images(work, output):
    if not (NOTICES / "sources.txt").is_file():
        raise SystemExit("Upstream third-party notices are required.")
    windows = new_disc("windows", work / "media")
    payload = work / "staging/windows/OpenEncrypt"
    shutil.copytree(payload / "runtime", windows / "runtime")
    for filename in ("OpenEncrypt.cmd", "OpenEncrypt-cli.cmd", "build-inputs.json"):
        shutil.copyfile(payload / filename, windows / filename)
    (windows / "Read me.txt").write_bytes(WINDOWS_README.replace("\n", "\r\n").encode())
    make_image(windows, "Windows-x64", "OpenEncrypt Windows", output)

    payload = work / "bundles/OpenEncrypt-Linux-Tails-x86_64-preview.tar.gz"
    linux_help = "On Linux, choose a file in your home folder or on a writable external drive."
    tails_help = (
        "On Tails, use the Files app to open the mounted OpenEncrypt disc.\n"
        "For files that must survive shutdown, select a location in your unlocked\n"
        "Persistent Storage (such as the Persistent folder) or on another writable\n"
        "drive. Files in the normal live session disappear on shutdown. This disc\n"
        "contains only the OpenEncrypt application and opens in an existing Tails session."
    )
    for platform, hints in (("Linux", linux_help), ("Tails", tails_help)):
        disc = new_disc(platform.lower(), work / "media")
        shutil.copyfile(payload, disc / "OpenEncrypt.tar.gz")
        shutil.copyfile(PACKAGING / "inputs.json", disc / "build-inputs.json")
        starter = disc / "OpenEncrypt.sh"
        starter.write_text(STARTER.replace("__DIGEST__", digest(payload)))
        starter.chmod(0o755)
        (disc / "Read me.txt").write_text(LINUX_README.format(platform=platform, specific=hints))
        make_image(disc, platform + "-x86_64", "OpenEncrypt " + platform, output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="Directory for the three data images")
    parser.add_argument("--cache", required=True, type=Path, help="Cache for upstream digest-locked inputs")
    args = parser.parse_args()
    if not shutil.which("hdiutil"):
        parser.error("Build these UDF/ISO hybrid images on macOS with hdiutil.")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.glob(f"OpenEncrypt-{RELEASE}-*.iso")):
        parser.error("Choose a fresh output directory to preserve existing disk images.")
    with tempfile.TemporaryDirectory(prefix="openencrypt-image-build-") as scratch:
        work = Path(scratch)
        for platform in ("windows", "linux"):
            subprocess.run([sys.executable, str(PACKAGING / "bundle.py"), platform,
                            "--cache", str(args.cache.resolve() / platform),
                            "--stage", str(work / "staging"), "--output", str(work / "bundles")],
                           check=True)
        write_images(work, output)


if __name__ == "__main__":
    main()
