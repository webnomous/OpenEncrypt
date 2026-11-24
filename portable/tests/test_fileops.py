"""Exercise filesystem handling with small KDF fixtures, without replacing user files."""
import io
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from openencrypt_portable import archive, engine, fileops

PASSWORD = "test passphrase 123"


class FileOpsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.dest = self.root / "output"
        self.dest.mkdir()
        kdf = patch.object(engine, "_STANDARD_KDF", (32, 1, 1))
        kdf.start()
        self.addCleanup(kdf.stop)

    def test_file_restores_without_overwrite(self):
        source = self.root / "notes.txt"
        source.write_bytes(b"saved locally")
        output = fileops.encrypt_path(source, PASSWORD)
        self.assertTrue(fileops.is_container(output))
        self.assertFalse(fileops.is_container(source))
        first = fileops.decrypt_path(output, PASSWORD)
        second = fileops.decrypt_path(output, PASSWORD)
        self.assertEqual(first.name, "notes 2.txt")
        self.assertEqual(second.name, "notes 3.txt")
        self.assertEqual(second.read_bytes(), source.read_bytes())

    def test_folder_roundtrip(self):
        source = self.root / "project"
        source.mkdir()
        (source / "empty").mkdir()
        (source / "nested").mkdir()
        data = bytes(range(255)) * 4235
        (source / "nested" / "document").write_bytes(data)
        output = fileops.encrypt_path(source, PASSWORD)
        restored = fileops.decrypt_path(output, PASSWORD, self.dest)
        self.assertEqual((restored / "nested" / "document").read_bytes(), data)
        self.assertTrue((restored / "empty").is_dir())
        self.assertEqual(fileops.decrypt_path(output, PASSWORD, self.dest).name, "project 2")

    def test_wrong_password_and_truncated_payload_leave_no_published_data(self):
        source = self.root / "document"
        source.write_bytes(b"x" * (archive.BLOCK + 17))
        output = fileops.encrypt_path(source, PASSWORD)
        with self.assertRaises(ValueError):
            fileops.decrypt_path(output, "incorrect input", self.dest)
        data = bytearray(output.read_bytes())
        data[-1] ^= 32
        output.write_bytes(data)
        with self.assertRaises(ValueError):
            fileops.decrypt_path(output, PASSWORD, self.dest)
        self.assertEqual(list(self.dest.iterdir()), [])

    def test_archive_error_removes_staging(self):
        path = self.root / "invalid.oenc"
        item = b"inside"
        record = struct.pack("<BHH", archive.FILE, 0o600, len(item)) + item + struct.pack("<Q", 5) + b"value"
        sealed = io.BytesIO()
        engine.encrypt_stream([record + b"\x00trailing"], sealed, PASSWORD, "folder", 2)
        path.write_bytes(sealed.getvalue())
        with self.assertRaises(ValueError):
            fileops.decrypt_path(path, PASSWORD, self.dest)
        self.assertEqual(list(self.dest.iterdir()), [])

    @unittest.skipUnless(os.name == "nt", "Windows uses NTFS download-origin metadata")
    def test_download_marker_survives_restore(self):
        folder = self.root / "folder"
        folder.mkdir()
        (folder / "text").write_bytes(b"example")
        sealed = fileops.encrypt_path(folder, PASSWORD)
        zone = b"[ZoneTransfer]\r\nZoneId=3\r\n"
        Path(str(sealed) + ":Zone.Identifier").write_bytes(zone)
        restored = fileops.decrypt_path(sealed, PASSWORD, self.dest)
        self.assertEqual(Path(str(restored / "text") + ":Zone.Identifier").read_bytes(), zone)

    def test_windows_reserved_names_are_rejected(self):
        for name in ["CON.txt", "file:stream", "com¹", "name.", "x\\y", "PRN .log"]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                archive.check_name(name, windows=True)

    def test_unwritable_download_marker_gives_destination_guidance(self):
        # Model a marked download being restored to a volume without ADS support.
        staged = self.root / "restored"
        staged.write_bytes(b"example")
        with patch("builtins.open", side_effect=OSError("unsupported stream")):
            with self.assertRaisesRegex(OSError, "writable NTFS"):
                fileops._retain_download_zone(staged, b"[ZoneTransfer]")

    def test_destination_cannot_be_child_of_input(self):
        with self.assertRaises(ValueError):
            fileops.encrypt_path(self.root, PASSWORD, self.dest)
        self.assertEqual(list(self.dest.iterdir()), [])

    @unittest.skipIf(os.name == "nt", "Windows port deliberately rejects symlinks")
    def test_symbolic_links(self):
        source = self.root / "project"
        source.mkdir()
        (source / "item").write_bytes(b"inside")
        (source / "linked").symlink_to("item")
        output = fileops.encrypt_path(source, PASSWORD)
        restored = fileops.decrypt_path(output, PASSWORD, self.dest)
        self.assertEqual(os.readlink(restored / "linked"), "item")
        (source / "outside").symlink_to("../anything")
        with self.assertRaises(ValueError):
            fileops.encrypt_path(source, PASSWORD, self.dest)
        self.assertEqual(list(self.dest.iterdir()), [restored])


if __name__ == "__main__":
    unittest.main()
