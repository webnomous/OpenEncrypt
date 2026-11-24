import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from openencrypt_portable import engine
from openencrypt_portable.fileops import decrypt_path


FIXTURES = Path(__file__).with_name("fixtures")
PASSWORD = "OpenEncrypt café fixture"
MESSAGE = b"This harmless interoperability fixture was written by the original Swift core.\n"


class ContainerTests(unittest.TestCase):
    def test_reads_mac_fixture_with_both_password_spellings(self):
        for password in (PASSWORD, "OpenEncrypt cafe\u0301 fixture"):
            with (FIXTURES / "mac-v1.oenc").open("rb") as source:
                kind, name, content = engine.decrypt_stream(source, password)
                self.assertEqual(kind, engine.FILE)
                self.assertEqual(name, "mac-fixture.txt")
                self.assertEqual(b"".join(content), MESSAGE)

    def test_restores_folder_written_by_mac_core(self):
        with TemporaryDirectory() as temp:
            restored = decrypt_path(FIXTURES / "mac-folder-v1.oenc", PASSWORD, Path(temp))
            self.assertEqual(restored.name, "folder-fixture")
            self.assertEqual((restored / "inside" / "notes.txt").read_bytes(),
                             b"Original Swift folder interoperability fixture.\n")
            self.assertEqual((restored / "zero-byte.txt").read_bytes(), b"")
            self.assertTrue((restored / "empty").is_dir())

    def test_empty_partial_exact_and_multiple_chunks(self):
        with patch.object(engine, "_STANDARD_KDF", (64, 2, 2)), patch.object(engine, "_CHUNK_SIZE", 4096):
            for size in (0, 20, 4096, 4097, 8192, 9000):
                with self.subTest(size=size):
                    original = (b"\x00\xf7\x7f" * (size // 3 + 1))[:size]
                    pieces = (original[n:n + 39] for n in range(0, size, 39))
                    output = io.BytesIO()
                    engine.encrypt_stream(pieces, output, PASSWORD, "input.bin", engine.FILE)
                    output.seek(0)
                    kind, name, content = engine.decrypt_stream(output, PASSWORD)
                    self.assertEqual((kind, name, b"".join(content)), (engine.FILE, "input.bin", original))

    def test_wrong_password_malformed_header_or_damaged_content_fails(self):
        envelope = (FIXTURES / "mac-v1.oenc").read_bytes()
        with self.assertRaises(engine.ContainerError):
            engine.decrypt_stream(io.BytesIO(envelope), "a different password")
        for altered in (envelope[:-1], envelope + b"z", envelope[:-1] + bytes([envelope[-1] ^ 1])):
            with self.assertRaises(engine.ContainerError):
                _, _, content = engine.decrypt_stream(io.BytesIO(altered), PASSWORD)
                list(content)
        with self.assertRaises(engine.ContainerError):
            engine.decrypt_stream(io.BytesIO(envelope[:8] + b"\x02" + envelope[9:]), PASSWORD)


if __name__ == "__main__":
    unittest.main()
