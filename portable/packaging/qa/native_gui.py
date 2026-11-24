"""Exercise the packaged Tk app and fixture decryption on a native CI desktop."""

import shutil
import sys
import tempfile
import time
import tkinter as tk
from pathlib import Path
from unittest.mock import patch

from openencrypt_portable.gui import Window


def main():
    fixture = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="OpenEncrypt QA ") as temp:
        folder = Path(temp)
        selected = folder / fixture.name
        shutil.copyfile(fixture, selected)
        root = tk.Tk()
        try:
            window = Window(root)
            root.update()
            assert root.title() == "OpenEncrypt"
            assert window.action.instate(["disabled"])
            # Only the operating system file chooser is substituted; press the real
            # widgets and wait for the app's real background decryption to finish.
            with patch("tkinter.filedialog.askopenfilename", return_value=str(selected)):
                window.file_button.invoke()
            assert window.action.cget("text") == "Decrypt"
            window.password.insert(0, "OpenEncrypt café fixture")
            window.action.invoke()
            deadline = time.monotonic() + 20
            while window.busy and time.monotonic() < deadline:
                root.update()
                time.sleep(0.02)
            assert not window.busy, "GUI worker did not finish"
            restored = folder / "mac-fixture.txt"
            status = window.status.get()
            assert status.startswith("Saved to "), status
            # Windows can return both short and long names for the same temp directory.
            reported = Path(status.removeprefix("Saved to "))
            assert reported.samefile(restored), f"{reported} differs from {restored}"
            assert restored.read_bytes() == b"This harmless interoperability fixture was written by the original Swift core.\n"
            assert window.password.get() == ""
        finally:
            root.destroy()
    print("Native GUI restored the original Swift fixture.")


if __name__ == "__main__":
    main()
