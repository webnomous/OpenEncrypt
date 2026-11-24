"""Exercise production encryption costs from the mounted release's own Python."""
from pathlib import Path
from tempfile import TemporaryDirectory
from openencrypt_portable.fileops import decrypt_path, encrypt_path

with TemporaryDirectory(prefix="OpenEncrypt release test ") as temp:
    root = Path(temp)
    source = root / "Folder sample"
    nested = source / "nested"
    nested.mkdir(parents=True)
    (nested / "café.txt").write_text("OpenEncrypt release test\n", encoding="utf-8")
    (source / "empty").mkdir()
    recover = root / "Restored"
    recover.mkdir()
    password = "Disposable native build verification only"
    sealed = encrypt_path(source, password)
    restored = decrypt_path(sealed, password, output_dir=recover)
    assert (restored / "nested" / "café.txt").read_bytes() == (nested / "café.txt").read_bytes()
    assert (restored / "empty").is_dir()
    print("The final packaged runtime restored a folder using the shipping Argon2id cost.")
