"""Read and write the OpenEncrypt v1 envelope using its native Mac parameters.

Filesystem selection, staging and publication belong to the calling layer.
Decrypted chunks must remain private until the iterator has reached EOF.
"""

import os
import struct
import unicodedata
from typing import BinaryIO, Iterable, Iterator, Tuple

from argon2.exceptions import HashingError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


MAGIC = b"OENC\r\n\x1a\n"
FILE = 1
FOLDER = 2
_HEADER = struct.Struct("<8sBBBBIIII32s")
_METADATA_SIZE = 1024
_TAG_BYTES = 32
_CHUNK_SIZE = 1 << 20
_STANDARD_KDF = (2_097_152, 4, 4)


class ContainerError(ValueError):
    """The input is invalid, damaged, unreadable with this password, or unsupported."""


class _Cipher:
    def __init__(self, header: bytes, password: str, kdf: Tuple[int, int, int], salt: bytes):
        memory, passes, lanes = kdf
        normalized = unicodedata.normalize("NFC", password).encode("utf-8")
        try:
            master = hash_secret_raw(normalized, salt, passes, memory, lanes, 64, Type.ID, version=19)
        except HashingError as error:
            raise ContainerError("Key derivation failed. Check available memory.") from error

        def derive(label: bytes) -> bytes:
            return HKDF(algorithm=hashes.SHA512(), length=32, salt=None, info=label).derive(master)

        self.aes = AESGCM(derive(b"OpenEncrypt v1 AES-256-GCM"))
        self.chacha = ChaCha20Poly1305(derive(b"OpenEncrypt v1 ChaCha20-Poly1305"))
        self.header = header

    def seal(self, plaintext: bytes, index: int, final: bool) -> bytes:
        nonce = struct.pack("<Q3xB", index, final)
        inner = self.aes.encrypt(nonce, plaintext, self.header)
        return self.chacha.encrypt(nonce, inner, self.header)

    def open(self, sealed: bytes, index: int, final: bool) -> bytes:
        nonce = struct.pack("<Q3xB", index, final)
        try:
            inner = self.chacha.decrypt(nonce, sealed, self.header)
            return self.aes.decrypt(nonce, inner, self.header)
        except InvalidTag as error:
            raise ContainerError("Incorrect password or damaged encrypted file.") from error


def _read_exact(source: BinaryIO, size: int) -> bytes:
    data = source.read(size)
    if len(data) == size:
        return data
    result = bytearray(data)
    while len(result) < size:
        extra = source.read(size - len(result))
        if not extra:
            raise ContainerError("Truncated encrypted file.")
        result.extend(extra)
    return bytes(result)


def _pack_chunks(blocks: Iterable[bytes], size: int) -> Iterator[bytes]:
    """Reblock variable-length producer pieces without spooling a plaintext archive."""
    buffer = bytearray()
    for block in blocks:
        view = memoryview(block)
        while view:
            amount = min(size - len(buffer), len(view))
            buffer.extend(view[:amount])
            view = view[amount:]
            if len(buffer) == size:
                yield bytes(buffer)
                buffer.clear()
    if buffer:
        yield bytes(buffer)


def encrypt_stream(
    chunks: Iterable[bytes], output: BinaryIO, password: str, name: str, kind: int
) -> None:
    """Write into a caller-owned private temporary file. Leave source data intact."""
    if len(unicodedata.normalize("NFC", password)) < 12:
        raise ValueError("Choose an encryption password of at least 12 characters.")
    encoded_name = name.encode("utf-8")
    if kind not in (FILE, FOLDER) or not 1 <= len(encoded_name) <= _METADATA_SIZE - 3:
        raise ValueError("Unsupported item type or filename.")
    metadata = struct.pack("<BH", kind, len(encoded_name)) + encoded_name
    salt = os.urandom(32)
    header = _HEADER.pack(MAGIC, 1, 1, 1, 0, *_STANDARD_KDF, _CHUNK_SIZE, salt)
    cipher = _Cipher(header, password, _STANDARD_KDF, salt)
    output.write(header)
    output.write(cipher.seal(metadata.ljust(_METADATA_SIZE, b"\0"), 0, False))
    blocks = _pack_chunks(chunks, _CHUNK_SIZE)
    current = next(blocks, b"")
    index = 1
    for following in blocks:
        output.write(cipher.seal(current, index, False))
        current = following
        index += 1
    # The final flag authenticates EOF, including when the content is empty.
    output.write(cipher.seal(current, index, True))


def decrypt_stream(source: BinaryIO, password: str) -> Tuple[int, str, Iterator[bytes]]:
    """Authenticate the name and return a content iterator for a seekable file.

    The authenticated name is still untrusted as a filesystem path. The caller
    must validate it and must exhaust the iterator before publishing any output.
    """
    start = source.tell()
    source.seek(0, os.SEEK_END)
    size = source.tell() - start
    source.seek(start)
    header = _read_exact(source, _HEADER.size)
    magic, version, suite, algorithm, reserved, memory, passes, lanes, chunk_size, salt = _HEADER.unpack(header)
    if magic != MAGIC or (version, suite, algorithm, reserved) != (1, 1, 1, 0):
        raise ContainerError("Unrecognized or unsupported OpenEncrypt container.")
    if not 1 <= lanes <= 64 or not 1 <= passes <= 16 or not 8 * lanes <= memory <= 4_194_304:
        raise ContainerError("Invalid key derivation settings.")
    if not 4096 <= chunk_size <= (1 << 26) or chunk_size & (chunk_size - 1):
        raise ContainerError("Invalid chunk size.")
    sealed_size = chunk_size + _TAG_BYTES
    remaining = size - _HEADER.size - _METADATA_SIZE - _TAG_BYTES
    if remaining < _TAG_BYTES:
        raise ContainerError("Truncated encrypted file.")
    full, tail = divmod(remaining, sealed_size)
    if tail and (tail < _TAG_BYTES or (tail == _TAG_BYTES and full)):
        raise ContainerError("Invalid final chunk size.")
    count = full + int(bool(tail))
    cipher = _Cipher(header, password, (memory, passes, lanes), salt)
    meta = cipher.open(_read_exact(source, _METADATA_SIZE + _TAG_BYTES), 0, False)
    kind, name_length = struct.unpack_from("<BH", meta)
    if kind not in (FILE, FOLDER) or name_length > _METADATA_SIZE - 3 or any(meta[3 + name_length:]):
        raise ContainerError("Invalid encrypted metadata.")
    name = meta[3:3 + name_length].decode("utf-8", errors="replace")

    def content() -> Iterator[bytes]:
        for index in range(1, count + 1):
            final = index == count
            length = tail if final and tail else sealed_size
            yield cipher.open(_read_exact(source, length), index, final)
        if source.read(1):
            raise ContainerError("Encrypted file changed while it was being read.")

    return kind, name, content()
