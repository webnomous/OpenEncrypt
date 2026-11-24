"""User-selected paths only. Stage each result privately and publish without replacing."""
from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile

from . import archive, engine


def _validate_destination(directory):
    if os.name == "nt" and sys.version_info < (3, 13):
        raise RuntimeError("Windows requires Python 3.13 or newer for private staging directories.")
    directory = Path(directory).resolve(strict=True)
    if not directory.is_dir():
        raise ValueError("Choose an existing destination directory.")
    return directory


def _rename_without_replacing(source, destination):
    """Atomic no-replace for files and directories on each supported OS."""
    if os.name == "nt":
        # Unlike POSIX rename, Windows rename never replaces an existing path.
        return os.rename(source, destination)
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux"):
        call = getattr(libc, "renameat2", None)
        if call is not None:
            call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            result = call(-100, os.fsencode(source), -100, os.fsencode(destination), 1)
    elif sys.platform == "darwin":
        call = getattr(libc, "renamex_np", None)
        if call is not None:
            call.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            result = call(os.fsencode(source), os.fsencode(destination), 4)
    else:
        call = None
    if call is None:
        raise OSError(errno.ENOTSUP, "No supported atomic no-replace operation is available.")
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), destination)


def _publish(temp, output_dir, name):
    archive.check_name(name)
    leaf = Path(name)
    # Start at the literal requested name; add a suffix only on a real collision.
    number = 1
    while True:
        candidate = name if number == 1 else f"{leaf.stem} {number}{leaf.suffix}"
        final = output_dir / candidate
        try:
            _rename_without_replacing(temp, final)
        except OSError as exc:
            if exc.errno in (errno.EEXIST, errno.ENOTEMPTY) or getattr(exc, "winerror", None) == 183:
                number += 1
                continue
            # MoveFileEx can report access denied for an existing *directory* on
            # Windows. Detect that collision after the no-replace move failed.
            if os.name == "nt" and getattr(exc, "winerror", None) == 5 and os.path.lexists(final):
                number += 1
                continue
            raise
        return final


def _selected_path(source):
    source = Path(source)
    # Resolve the parent so relative inputs work; never silently follow a link
    # in the leaf selected by the user.
    if not source.name or source.name in (".", ".."):
        raise ValueError("Select a specific file or folder.")
    archive.check_name(source.name)
    return source.parent.resolve(strict=True) / source.name


def _private_output(path):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb")


def is_container(source: Path) -> bool:
    source = _selected_path(source)
    info = source.lstat()
    if not stat.S_ISREG(info.st_mode) or archive.is_reparse(info):
        return False
    with archive.open_regular(source, info) as stream:
        return stream.read(len(engine.MAGIC)) == engine.MAGIC


def encrypt_path(source: Path, password: str, output_dir: Path | None = None) -> Path:
    source = _selected_path(source)
    original = source.lstat()
    directory = _validate_destination(output_dir if output_dir is not None else source.parent)
    folder = stat.S_ISDIR(original.st_mode)
    if archive.is_reparse(original) or not (folder or stat.S_ISREG(original.st_mode)):
        raise ValueError("Select a regular file or folder. Special files and root links are unsupported.")
    if folder and (source == directory or source in directory.parents):
        raise ValueError("Choose an output location outside the source folder.")
    with tempfile.TemporaryDirectory(prefix=".openencrypt-", dir=directory) as temporary:
        staged = Path(temporary) / "sealed"
        with _private_output(staged) as output:
            if folder:
                chunks = archive.pack_folder(source, original)
                try:
                    engine.encrypt_stream(chunks, output, password, source.name, 2)
                finally:
                    chunks.close()
            else:
                with archive.open_regular(source, original) as stream:
                    chunks = archive.read_file(stream, os.fstat(stream.fileno()))
                    engine.encrypt_stream(chunks, output, password, source.name, 1)
            output.flush()
            os.fsync(output.fileno())
        return _publish(staged, directory, secrets.token_hex(12) + ".oenc")


def _windows_zone(source):
    if os.name != "nt":
        return None
    try:
        with open(str(source) + ":Zone.Identifier", "rb") as marker:
            zone = marker.read(65537)
    except FileNotFoundError:
        return None
    except OSError as exc:
        # FAT volumes have no alternate streams. Permission and sharing errors
        # from a filesystem that may have a marker should still stop the restore.
        if getattr(exc, "winerror", None) in (1, 50, 123) or exc.errno == errno.EINVAL:
            return None
        raise
    if len(zone) > 65536:
        raise ValueError("Unexpected length of Windows download-origin metadata.")
    return zone


def _retain_download_zone(staged, zone):
    """Preserve the Windows download-origin mark on every restored regular file."""
    if zone is None:
        return
    if staged.is_dir():
        paths = (Path(base) / name for base, _, names in os.walk(staged) for name in names)
    else:
        paths = (staged,)
    for path in paths:
        try:
            with open(str(path) + ":Zone.Identifier", "wb") as marker:
                marker.write(zone)
                marker.flush()
                os.fsync(marker.fileno())
        except OSError as exc:
            raise OSError(
                "Could not preserve the Windows download-origin mark. "
                "Restore to a writable NTFS folder with enough free space."
            ) from exc


def decrypt_path(source: Path, password: str, output_dir: Path | None = None) -> Path:
    source = _selected_path(source)
    directory = _validate_destination(output_dir if output_dir is not None else source.parent)
    with archive.open_regular(source) as stream:
        zone = _windows_zone(source)
        kind, name, chunks = engine.decrypt_stream(stream, password)
        archive.check_name(name)
        with tempfile.TemporaryDirectory(prefix=".openencrypt-", dir=directory) as temporary:
            staged = Path(temporary) / "restored"
            if kind == 2:
                staged.mkdir(mode=0o700)
                archive.unpack_folder(chunks, staged)
            elif kind == 1:
                with _private_output(staged) as output:
                    for piece in chunks:
                        output.write(piece)
                    output.flush()
                    os.fsync(output.fileno())
            else:
                raise ValueError("Unknown container content type.")
            _retain_download_zone(staged, zone)
            return _publish(staged, directory, name)
