"""One-off, native x86-64 leg of the OpenPOWER round trip.

The input is a POWER9-generated container containing five synthetic invoices.
The return container in the log is also synthetic. No user data is involved.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest

FIXTURES = Path(__file__).resolve().parent / "fixtures"
ISO = "https://github.com/webnomous/OpenEncrypt/releases/download/v1.0.0-preview.1/OpenEncrypt-1.0.0-preview.1-Linux-x86_64.iso"
ISO_DIGEST = "ffba3368734dd8a1d988bc6cb60391a8407aa81ae5d3925f5a2356219d93a40b"
INPUT_DIGEST = "14c214c22fc321c1732706423703ec4a8fd4d64651c2736454e1908ef9ad7cca"
PASSWORD = b"Disposable Webnomous invoice fixture"
WRONG = b"Deliberately wrong sample phrase"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run_cli(app, root, action, source, destination, password):
    import errno
    import pty
    import select
    import time

    destination.mkdir()
    command = [str(app / "OpenEncrypt.sh"), action, str(source), "--output-dir", str(destination)]
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(root)
        os.execv(command[0], command)
    prompts = [b"Password: "]
    if action == "encrypt":
        prompts.append(b"Confirm password: ")
    transcript = b""
    deadline = time.monotonic() + 180
    try:
        while True:
            if time.monotonic() > deadline:
                raise TimeoutError("Timed out waiting for CLI")
            if not select.select([fd], [], [], 1)[0]:
                continue
            try:
                data = os.read(fd, 8192)
            except OSError as err:
                if err.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            transcript += data
            if prompts and prompts[0] in transcript:
                os.write(fd, password + b"\n")
                prompts.pop(0)
    finally:
        os.close(fd)
        rc = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    if prompts:
        raise RuntimeError(transcript.decode(errors="replace"))
    print(f"OpenEncrypt.sh {action} {source.name} --output-dir {destination.name} exited {rc}", flush=True)
    return rc, transcript


@unittest.skipUnless(platform.system() == "Linux" and platform.machine() == "x86_64",
                     "requires the native Linux x86-64 runner")
class Power9Exchange(unittest.TestCase):
    def test_released_linux_preview(self):
        cpuinfo = Path("/proc/cpuinfo").read_text()
        model = next(s.split(":", 1)[1].strip() for s in cpuinfo.splitlines() if s.startswith("model name"))
        self.assertTrue("AMD" in model or "Intel" in model, model)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            iso = root / "preview.iso"
            subprocess.run(["curl", "-fsSL", "--retry", "3", "--max-time", "120", "-o", iso, ISO], check=True)
            self.assertEqual(sha(iso), ISO_DIGEST)
            print("Verified Linux x86-64 preview ISO", ISO_DIGEST, flush=True)
            sevenzip = shutil.which("7z") or shutil.which("7zz")
            self.assertIsNotNone(sevenzip)
            subprocess.run([sevenzip, "x", "-tudf", iso, "OpenEncrypt.tar.gz"], cwd=root, check=True)
            subprocess.run(["tar", "-xzf", "OpenEncrypt.tar.gz"], cwd=root, check=True)
            app = root / "OpenEncrypt"
            python = app / "runtime/bin/python3"
            versions = subprocess.check_output([
                python, "-I", "-B", "-c",
                "import platform,json; from importlib.metadata import version; "
                "print(json.dumps(dict(python=platform.python_version(), arch=platform.machine(), "
                "argon2=version('argon2-cffi'), cryptography=version('cryptography'))))"
            ])
            result = json.loads(versions)
            self.assertEqual(result["arch"], "x86_64")
            result.update(cpu=model, kernel=platform.release(), os=platform.freedesktop_os_release()["PRETTY_NAME"])
            print("Preview environment", json.dumps(result), flush=True)
            incoming = FIXTURES / "from-power9.oenc"
            self.assertEqual(sha(incoming), INPUT_DIGEST)
            result["input"] = sha(incoming)
            negative = root / "negative"
            rc, text = run_cli(app, root, "decrypt", incoming, negative, WRONG)
            self.assertEqual(rc, 1, text)
            self.assertIn(b"Incorrect password or damaged encrypted file.", text)
            self.assertEqual(list(negative.iterdir()), [])
            result["negative"] = "exit 1, empty destination"
            restored = root / "restored"
            rc, text = run_cli(app, root, "decrypt", incoming, restored, PASSWORD)
            self.assertEqual(rc, 0, text)
            self.assertEqual(sha(incoming), INPUT_DIGEST)
            self.assertEqual(list(restored.iterdir()), [restored / "Invoices"])
            subprocess.run([python, "-I", "-B", FIXTURES / "synthetic_invoices.py"], cwd=root, check=True)
            source = root / "Invoices"
            recovered = restored / "Invoices"
            expected = {p.name: sha(p) for p in source.iterdir()}
            self.assertEqual(len(expected), 5)
            self.assertEqual({p.name: sha(p) for p in recovered.iterdir()}, expected)
            for name in expected:
                self.assertEqual((recovered / name).read_bytes(), (source / name).read_bytes())
            result.update(files_restored=len(expected), bytes_restored=sum(p.stat().st_size for p in recovered.iterdir()),
                          sha256=expected, unchanged_input=True)
            self.assertEqual(result["bytes_restored"], 1400)
            out = root / "out"
            rc, text = run_cli(app, root, "encrypt", recovered, out, PASSWORD)
            self.assertEqual(rc, 0, text)
            container, = list(out.iterdir())
            self.assertEqual(container.suffix, ".oenc")
            data = container.read_bytes()
            self.assertEqual(struct.unpack("<8sBBBBIIII", data[:28]),
                             (b"OENC\r\n\x1a\n", 1, 1, 1, 0, 2097152, 4, 4, 1048576))
            self.assertEqual({p.name: sha(p) for p in recovered.iterdir()}, expected)
            self.assertNotEqual(sha(container), INPUT_DIGEST)
            result["output"] = sha(container)
            print("OE_RESULT", json.dumps(result, sort_keys=True), flush=True)
            print("CONTAINER64", base64.b64encode(data).decode(), flush=True)
