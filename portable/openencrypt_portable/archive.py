"""OpenEncrypt v1 streaming folder entries. No plaintext archive file is created."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import stat
import struct
from contextlib import contextmanager, ExitStack

DIRECTORY, FILE, LINK = 1, 2, 3
PATH_LIMIT = 1023
LINK_BYTES_LIMIT = 64 * 1024 * 1024
BLOCK = 1024 * 1024
_HEADER = struct.Struct("<BHH")
_U16 = struct.Struct("<H")
_U64 = struct.Struct("<Q")
_WINDOWS_DEVICES = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}
_WINDOWS_DEVICES.update(p + n for p in ("LPT", "COM") for n in "0123456789¹²³")


def check_name(name: str, *, windows=None):
    """A single filesystem name, including authenticated container metadata."""
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        raise ValueError("Invalid file name in the container.")
    if windows is None:
        windows = os.name == "nt"
    if windows:
        # Windows paths also recognize device aliases with an extension and ADSs.
        base = name.partition(".")[0].rstrip(" ").upper()
        if (any(ord(c) < 32 or c in '<>:"\\|?*' for c in name)
                or name.endswith((" ", ".")) or base in _WINDOWS_DEVICES):
            raise ValueError("This name cannot be safely restored on Windows.")


def is_reparse(info):
    return bool(getattr(info, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _windows_handle(path, access, flags):
    """Open the exact leaf entry without following file-system reparse points."""
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    open_handle = kernel.CreateFileW
    open_handle.restype = wintypes.HANDLE
    open_handle.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                            wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    # OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT; shared read/write, deny rename.
    handle = open_handle(str(path), access, 3, None, 3, flags | 0x00200000, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    return kernel, handle


@contextmanager
def open_regular(path, expected=None, parent_fd=None):
    """Check the object behind the opened handle before reading any content."""
    if expected is None:
        expected = os.stat(path, dir_fd=parent_fd, follow_symlinks=False)
    if not stat.S_ISREG(expected.st_mode) or is_reparse(expected):
        raise ValueError("Select a regular file. Links and devices cannot be opened as files.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    if os.name == "nt":
        import msvcrt
        kernel, handle = _windows_handle(path, 0x80000000, 0)
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            kernel.CloseHandle(handle)
            raise
    else:
        fd = os.open(path, flags, dir_fd=parent_fd)
    with os.fdopen(fd, "rb") as stream:
        current = os.fstat(stream.fileno())
        if is_reparse(current) or not stat.S_ISREG(current.st_mode) or not os.path.samestat(current, expected):
            raise ValueError("The source file changed before it could be opened.")
        yield stream


def read_file(stream, info):
    """Abort when a selected file changes rather than silently sealing a partial file."""
    remaining = info.st_size
    while remaining:
        chunk = stream.read(min(BLOCK, remaining))
        if not chunk:
            raise ValueError("The source file became shorter during encryption.")
        remaining -= len(chunk)
        yield chunk
    after = os.fstat(stream.fileno())
    if stream.read(1) or (after.st_size, after.st_mtime_ns) != (info.st_size, info.st_mtime_ns):
        raise ValueError("The source file changed during encryption.")


@contextmanager
def _windows_directory(path, expected):
    """Hold a directory against replacement while enumerating its children."""
    # FILE_READ_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS for a directory.
    kernel, handle = _windows_handle(path, 0x80, 0x02000000)
    try:
        current = os.lstat(path)
        if is_reparse(current) or not os.path.samestat(current, expected):
            raise ValueError("A source directory was replaced.")
        yield path
    finally:
        kernel.CloseHandle(handle)


def _pack_dir(root, location, relative, directory, expected, link_budget):
    with ExitStack() as stack:
        if os.name == "nt":
            location = stack.enter_context(_windows_directory(location, expected))
            parent_fd = None
        else:
            fd = os.open(location, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
            stack.callback(os.close, fd)
            if not os.path.samestat(os.fstat(fd), expected):
                raise ValueError("A source directory was replaced.")
            location, parent_fd = fd, fd
        names = sorted(os.listdir(location), key=os.fsencode)
        for name in names:
            check_name(name)
            relative_path = relative / name
            encoded = os.fsencode(relative_path.as_posix())
            if len(encoded) > PATH_LIMIT:
                raise ValueError("A folder entry path exceeds 1,023 bytes.")
            child = location / name if os.name == "nt" else name
            info = os.stat(child, dir_fd=parent_fd, follow_symlinks=False)
            mode = info.st_mode & 0o777
            if is_reparse(info):
                raise ValueError("Windows reparse points cannot be archived by this version.")
            if stat.S_ISDIR(info.st_mode):
                yield _HEADER.pack(DIRECTORY, mode, len(encoded)) + encoded
                yield from _pack_dir(root, child, relative_path, parent_fd, info, link_budget)
            elif stat.S_ISREG(info.st_mode):
                with open_regular(child, info, parent_fd) as stream:
                    original = os.fstat(stream.fileno())
                    yield _HEADER.pack(FILE, mode, len(encoded)) + encoded + _U64.pack(original.st_size)
                    yield from read_file(stream, original)
            elif stat.S_ISLNK(info.st_mode):
                target = os.readlink(child, dir_fd=parent_fd)
                target_bytes = os.fsencode(target)
                if not 1 <= len(target_bytes) <= PATH_LIMIT:
                    raise ValueError("Unsupported link target length.")
                _check_link(root, relative_path, target)
                link_budget[0] += len(encoded) + len(target_bytes) + 4
                if link_budget[0] > LINK_BYTES_LIMIT:
                    raise ValueError("Folder contains too many symbolic links.")
                yield _HEADER.pack(LINK, mode, len(encoded)) + encoded + _U16.pack(len(target_bytes)) + target_bytes
            else:
                raise ValueError("Folders containing pipes, sockets, or devices are unsupported.")
        final = os.lstat(location) if os.name == "nt" else os.fstat(parent_fd)
        if final.st_mtime_ns != expected.st_mtime_ns:
            raise ValueError("A source directory changed during encryption.")


def pack_folder(root: Path, expected):
    yield from _pack_dir(root, root, Path(), None, expected, [0])
    yield b"\0"


def _check_link(root, relative_path, target):
    if not target or "\0" in target or os.path.isabs(target):
        raise ValueError("Only relative symbolic links within the selected folder are supported.")
    try:
        (root / relative_path.parent / target).resolve().relative_to(root.resolve())
    except (ValueError, RuntimeError, OSError) as exc:
        raise ValueError("Symbolic link leaves the selected folder or forms a loop.") from exc


class _Reader:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.buffer = memoryview(b"")

    def part(self, limit):
        while not self.buffer:
            try:
                self.buffer = memoryview(next(self.chunks))
            except StopIteration:
                return memoryview(b"")
        piece = self.buffer[:limit]
        self.buffer = self.buffer[len(piece):]
        return piece

    def exact(self, size):
        result = bytearray()
        while len(result) < size:
            piece = self.part(size - len(result))
            if not piece:
                raise ValueError("Truncated folder archive.")
            result.extend(piece)
        return bytes(result)


def unpack_folder(chunks, root: Path):
    """Extract only into a newly created private directory; create links last."""
    reader = _Reader(chunks)
    links = []
    link_bytes = 0
    while True:
        tag = reader.exact(1)[0]
        if tag == 0:
            if reader.part(1):
                raise ValueError("Data follows the archive end marker.")
            break
        if tag not in (DIRECTORY, FILE, LINK):
            raise ValueError("Unknown archive entry type.")
        mode, length = struct.unpack("<HH", reader.exact(4))
        if not 1 <= length <= PATH_LIMIT:
            raise ValueError("Invalid archive path length.")
        components = os.fsdecode(reader.exact(length)).split("/")
        for component in components:
            check_name(component)
        relative_path = Path(*components)
        dest = root / relative_path
        # All folders in this empty staging tree were made by an earlier record.
        # Symbolic links do not exist until every other record has been processed.
        if not dest.parent.is_dir():
            raise ValueError("Archive entry precedes its parent directory.")
        if tag == DIRECTORY:
            dest.mkdir(mode=0o700)
        elif tag == FILE:
            size, = _U64.unpack(reader.exact(8))
            descriptor = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(descriptor, "wb") as handle:
                while size:
                    part = reader.part(min(size, BLOCK))
                    if not part:
                        raise ValueError("Truncated file in folder archive.")
                    handle.write(part)
                    size -= len(part)
                if os.name != "nt" and mode & 0o111:
                    os.fchmod(handle.fileno(), 0o700)
                handle.flush()
                os.fsync(handle.fileno())
        else:
            if os.name == "nt":
                raise ValueError("Restoring folders containing symbolic links is unsupported on Windows.")
            size, = _U16.unpack(reader.exact(2))
            if not 1 <= size <= PATH_LIMIT:
                raise ValueError("Invalid symbolic link target length.")
            target = os.fsdecode(reader.exact(size))
            _check_link(root, relative_path, target)
            link_bytes += length + size + 4
            if link_bytes > LINK_BYTES_LIMIT:
                raise ValueError("Folder contains too many symbolic links.")
            links.append((relative_path, target))
    for relative_path, target in links:
        os.symlink(target, root / relative_path)
    # A chain of individually relative links may still resolve outside the tree.
    for relative_path, target in links:
        _check_link(root, relative_path, target)
