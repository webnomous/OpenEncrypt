# OpenEncrypt design and file format

This document specifies format version 1 completely enough to write an independent decryptor.

## Goals

1. Confidentiality and integrity of any file, folder or package, of any size, under a password.
2. Make offline password guessing as expensive as is practical on ordinary hardware.
3. Leave no identifying information in encrypted files.
4. Leave no record of use from the app itself, and never touch the network.

## Non-goals

- Key files, public-key recipients, sharing or sync.
- Hiding that a file is an OpenEncrypt file, or hiding its approximate size.
- Defending a machine that is already compromised.

## Cryptographic construction

```
salt        = 32 random bytes (arc4random_buf, kernel CSPRNG), new for every file
master      = Argon2id(password_NFC_UTF8, salt, m = 2 GiB, t = 4, p = 4, version 0x13, tag = 64 bytes)
k_aes       = HKDF-SHA512(ikm = master, salt = "", info = "OpenEncrypt v1 AES-256-GCM",        L = 32)
k_chacha    = HKDF-SHA512(ikm = master, salt = "", info = "OpenEncrypt v1 ChaCha20-Poly1305", L = 32)

for chunk i with plaintext P_i:
  nonce_i   = LE64(i) || 00 00 00 || final_i        (12 bytes; final_i = 01 for the last chunk, else 00)
  inner     = AES-256-GCM(k_aes, nonce_i, aad = header, P_i)            -> ciphertext || 16-byte tag
  outer     = ChaCha20-Poly1305(k_chacha, nonce_i, aad = header, inner) -> ciphertext || 16-byte tag
  C_i       = outer
```

- **Password normalisation.** The password is converted to Unicode NFC before UTF-8 encoding,
  so the same password typed on different keyboards gives the same key.
- **Why two ciphers.** AES-256-GCM and ChaCha20-Poly1305 are unrelated designs. With
  independent keys, an attacker has to break both. It costs one extra pass over the data,
  which is negligible next to disk I/O.
- **Why counter nonces are safe.** Every file has a fresh random salt, so every file has unique
  keys, and the chunk index never repeats within a file. No (key, nonce) pair is ever reused.
- **Truncation and reordering.** The STREAM construction (Hoang, Reyhanitabar, Rogaway, Vizár,
  2015): each nonce encodes the chunk's position and whether it's the last chunk. A decryptor
  derives the expected number of chunks from the file length, so dropping, adding, duplicating
  or swapping chunks fails authentication.
- **Header binding.** The full 60-byte header is the associated data of every chunk. Changing
  any parameter, including the cost settings, the salt or reserved bytes, fails authentication.
- **Argon2id cost.** 2 GiB × 4 passes takes about 1.2 s on an Apple M3 Pro. RFC 9106's first
  recommendation is 2 GiB with 1 pass, so this is four times its time cost. The parameters are
  stored per file, so future versions can raise them without breaking old files.

## File layout

```
+-------------------+ 0
| header (60 bytes) |
+-------------------+ 60
| chunk 0: metadata |  1024 bytes plaintext + 32 bytes of tags = 1056 bytes
+-------------------+ 1116
| chunk 1           |  chunk_size + 32 bytes   (all content chunks are full except the last)
|                   |  content = the file's bytes, or a folder's archive (below)
| ...               |
| chunk N (final)   |  0 ... chunk_size bytes plaintext + 32
+-------------------+
```

The encrypted size is `plaintext + 1116 + 32 × max(1, ceil(plaintext / chunk_size))`.
An empty file is one empty final chunk. Chunk 0 is never final. An empty final chunk
appears only for empty content; readers reject one that follows full chunks, so every
plaintext has exactly one encrypted layout.

### Header

All integers are little-endian.

| Offset | Size | Field | Version 1 value |
|---:|---:|---|---|
| 0 | 8 | magic | `4F 45 4E 43 0D 0A 1A 0A` (`OENC\r\n\x1a\n`) |
| 8 | 1 | format version | `01` |
| 9 | 1 | cipher suite | `01` = AES-256-GCM inside ChaCha20-Poly1305 |
| 10 | 1 | KDF | `01` = Argon2id v1.3 |
| 11 | 1 | reserved | `00` |
| 12 | 4 | Argon2 memory (KiB) | 2097152 |
| 16 | 4 | Argon2 passes | 4 |
| 20 | 4 | Argon2 lanes | 4 |
| 24 | 4 | chunk size (bytes) | 1048576 |
| 28 | 32 | salt | random |

There are no timestamps, names, usernames, hostnames, device IDs, app versions or UUIDs.

Readers must reject the following before doing any work, so a hostile file can't exhaust the
machine:

- memory above 4 GiB, or below 8 × lanes KiB
- passes outside 1–16
- lanes outside 1–64
- a chunk size that isn't a power of two between 4 KiB and 64 MiB

### Metadata chunk (chunk 0)

The 1024-byte plaintext holds:

| Offset | Size | Field |
|---:|---:|---|
| 0 | 1 | content kind: `01` = one regular file, `02` = a folder or package |
| 1 | 2 | `LE16(name_length)`, at most 1021 |
| 3 | name_length | the original file or folder name in UTF-8 |
| … | … | zero padding up to 1024 bytes |

The padding hides the length of the name. Readers reject any other kind, a longer name and
non-zero padding, so every valid block has exactly one meaning. (Format version 1 was never
released with the earlier layout, which lacked the kind byte.)

On decryption, the stored name is sanitised:

- control characters and invisible format characters (bidi overrides such as U+202E,
  zero-width spaces) are removed
- `/` and `:` become `_`
- whitespace is trimmed and the name is cut to 255 bytes
- an empty name, `.` or `..` becomes `Decrypted file`

The output is always created inside the folder containing the encrypted file.

### Folder archive (kind 2)

A folder or package (`.app`, `.rtfd`, `.photoslibrary`, `.logicx`, iWork documents) is
stored as a stream of entries that is produced while reading the folder and fed straight
into the chunks. No archive is ever written to disk in plaintext, on encryption or on
decryption. Entries come in pre-order: every folder comes before anything inside it. All
integers are little-endian.

| Field | Size | Contents |
|---|---:|---|
| type | 1 | `01` folder, `02` file, `03` symbolic link, `00` end of archive |
| mode | 2 | permission bits (`st_mode & 0o777`) |
| path_len | 2 | 1–1023 |
| path | path_len | relative path, components separated by `/` |
| size | 8 | files only; then exactly `size` bytes of content |
| target_len | 2 | links only, 1–1023; then the link's target bytes |

The end marker is the single byte `00` and must be the last byte of the content. The
dropped folder itself is the implicit root and has no entry; an empty folder is just `00`.
Names are stored as the raw bytes the file system returns, sorted bytewise within each
folder, so the same tree always produces the same archive.

Not stored: owners, group IDs, dates, extended attributes (including Finder tags and
resource forks), ACLs and file flags. Hard links are stored as separate copies.

**Encrypting.** The folder is walked twice. The first pass reads no file contents: before
the key is derived, it rejects what the format can't hold and folders or links that can't be
read, and it measures the archive for the progress bar. The second pass produces the stream. Symbolic links are stored as links
and never followed, and every path is opened relative to the dropped folder with
`O_NOFOLLOW_ANY | O_RESOLVE_BENEATH`. A file is read up to the size it had when opened. If
it shrinks while being read, or its name now points to a different file, encryption fails.
Encryption also fails for:

- pipes, sockets and devices
- paths longer than 1023 bytes, and link targets longer than 1023 bytes
- items that can't be read (for example, without read permission)
- more symbolic links than the 64 MiB limit below

**Restoring.** Decryption extracts into a new hidden folder, `.oenc-<uuid>.partial` (mode
`0700`), next to the output, and moves it into place only after the final chunk has been
authenticated and the archive has ended cleanly. On any error or cancellation the hidden
folder is deleted with everything in it, so a rejected archive leaves nothing behind. The
deletion works relative to the hidden folder (`unlinkat` with `AT_SYMLINK_NOFOLLOW_ANY |
AT_RESOLVE_BENEATH`), so restored paths longer than the 1024-byte absolute-path limit are
no obstacle and no link is followed. If anything still can't be removed, the error says so
and names the hidden folder. If the app is killed while restoring, the hidden folder stays
until it's deleted by hand; nothing sweeps for it later. The
archive is treated as hostile even though it is authenticated, because anyone who knows the
password can write one:

- **Paths.** A path must be relative. It has no empty, `.` or `..` components and no NUL
  bytes, and it is at most 1023 bytes. A single name has no limit of its own beyond the file
  system's: APFS allows 255 characters, which can be more than 255 bytes.
- **Parents.** An item's parent must be a folder already created from the same archive.
  Parents are opened relative to the hidden folder with `O_NOFOLLOW_ANY | O_RESOLVE_BENEATH`,
  so the kernel refuses any path that passes through a symbolic link or leaves the folder.
- **Never replace anything.** Folders are created with `mkdirat`, files with
  `O_CREAT | O_EXCL | O_NOFOLLOW`, links with `symlinkat`. None of them opens or replaces
  something that exists, so a duplicate fails, including names that differ only in case or
  Unicode form on a volume that treats those as equal.
- **Links last.** Symbolic links are created only after every file has been written and
  closed, so nothing is ever written through a link. Until then they wait in memory, capped
  at 64 MiB (paths plus targets plus 4 bytes per link). Link targets aren't restricted, as
  with `tar` or `zip`, but none is followed while restoring.
- **Lengths.** Unknown entry types, out-of-range lengths, a stream that ends inside an entry
  and any data after the end marker are all rejected.
- **Flushing.** Restored files aren't flushed to the drive one by one; an `fsync` per item
  would make large folders crawl. The `.oenc` is never touched, so a crash just after
  restoring can't lose anything.
- **Permissions.** Restored items are private to the user who decrypts them: folders `0700`,
  files `0600`, or `0700` when any execute bit was stored. Set-user-ID, set-group-ID and
  sticky bits are never restored.
- **Quarantine.** If the `.oenc` was quarantined, the restored folder and every file and
  folder in it get the same `com.apple.quarantine` value, so Gatekeeper still checks an app
  that was inside.

## File handling

- Output is written to a hidden temporary file (`.oenc-<uuid>.partial`, mode `0600`, created
  with `O_EXCL`) in the destination folder. A restored folder goes into a hidden temporary
  folder of the same name instead (see "Folder archive"). A file is `fsync`ed, then it is
  moved into place with `renamex_np(RENAME_EXCL)`, so an existing file or folder is never replaced.
  Volumes without exclusive rename (exFAT, FAT32, many network shares) reserve the final name
  with an `O_EXCL` create (`mkdir` for a folder), then rename over that placeholder. On any
  error or cancellation the temporary file or folder is deleted.
- During decryption, the metadata chunk is authenticated before any output file is created,
  so a wrong password leaves nothing behind.
- Encrypted output gets:
  - permissions `0600`
  - every extended attribute removed (quarantine, download source, Finder tags and so on)
  - creation, modification and access dates set to 1980-01-01 00:00:00 UTC
- `com.apple.provenance` can't be removed by any process. The macOS kernel adds it when the
  writing process descends from a Gatekeeper-assessed app. That includes a downloaded copy of
  OpenEncrypt after its first launch, or one compiled inside such an app. A copy built from
  Terminal doesn't produce it. The app checks its own executable at launch and warns if it's
  tagged.
- Decrypted output inherits the `com.apple.quarantine` attribute of a downloaded `.oenc`, so
  Gatekeeper still assesses apps or installers that were inside it.
- With **Delete originals**, a folder or package is never deleted: the result says it was
  kept because folders are never deleted. A file is unlinked only if all of these hold:
  1. The dropped item isn't a symbolic link.
  2. Its size and modification time didn't change while it was being read.
  3. The encrypted copy was flushed to the drive (`F_FULLFSYNC`, plus a sync of the folder) and
     decrypted in full.
  4. The SHA-256 of the decrypted output matches the SHA-256 of the bytes that were read.
  5. Right before deleting, `fstatat(AT_SYMLINK_NOFOLLOW)` on the parent folder shows the name
     still refers to the same device, inode, size and modification time that were read. An
     editor or sync client that saved a newer version in the meantime keeps its version. The
     delete itself is `unlinkat` on that folder.

  Whenever the original is kept, the result states why. If verification fails, the unverified
  encrypted copy is removed.

## Process hardening (applied before any UI exists)

| Measure | Effect |
|---|---|
| `sandbox_init` with a custom Seatbelt profile | The kernel denies this process every network operation (connect, bind, listen, send, DNS). The app never asks other system services (URLSession, WebKit, etc.) to fetch anything |
| Launch self-test | Argon2id (RFC 9106 §5.3), AES-256-GCM (GCM spec test case 16) and ChaCha20-Poly1305 (RFC 8439 §2.8.2) known answers, plus a round trip with a tamper check; encryption is disabled on mismatch |
| Same profile, `deny file-write*` | The process can't create its saved-state, cache, cookie, HTTP-storage, WebKit, log or Application Support folders |
| Launch-time cleanup | Removes any such folders left by a crash or an earlier version |
| `ApplePersistence = NO`, `isRestorable = false` | No window or app state is saved (in-memory registration domain only) |
| `RLIMIT_CORE = 0` | A crash can't write process memory to a core file |
| Hardened runtime, no entitlements | No library injection, no JIT, no debugger attachment, no network rights |
| `mlock` + `memset_s` | Password bytes are kept out of swap and zeroed after use (best effort; Swift `String`s typed into the UI can't be wiped) |
| Clipboard copy | This Mac only (no Universal Clipboard), marked concealed for clipboard managers, cleared after 60 s |

The direct edition applies its own Seatbelt profile. The Mac App Store target uses Apple’s App Sandbox and the hardened runtime. It has user-selected read/write access and can restore executable items inside user-selected folders. It requests neither incoming nor outgoing network access. At launch it checks the signed sandbox entitlements and verifies an outbound UDP connect is denied before enabling file operations. macOS creates a sandbox container and can maintain its own records. The app retains user-selected access only while needed, with no saved security-scoped bookmarks.

## Threat model

**Protected against**

- An attacker who obtains encrypted files: confidentiality, integrity, and offline guessing
  at a cost of 2 GiB × 4 passes per guess.
- Tampering, truncation, reordering or splicing of encrypted files.
- Metadata in encrypted files (names, dates, extended attributes, identifiers).
- The app writing state, caches or logs, or reaching the network.

**Not protected against**

- Weak passwords, or passwords captured by malware on the machine.
- Plaintext that persists elsewhere: originals, backups, snapshots, cloud copies, SSD
  remapping, Quick Look thumbnails, Spotlight's index of decrypted files.
- Usage records kept by macOS itself: LaunchServices registration, Recent Items, Screen Time
  and Biome, TCC permission records, unified logs, crash reports, and the FSEvents log (which
  records file creations and renames, and so can link an original name to its random
  encrypted name on that volume).
- Leaks of file size, and the fact that a file is an OpenEncrypt file. For a folder, the
  encrypted size also reflects roughly how many items it holds.
- Symbolic links inside a restored folder that point outside it. They are restored as
  stored, like `tar` or `zip` would, and are never followed while restoring.
- Coercion.

## Verification

- `Tests/OpenEncryptCoreTests` contains:
  - BLAKE2b known answers (cross-checked against Python's `hashlib`)
  - all three RFC 9106 Argon2 vectors and six reference-implementation Argon2id vectors
  - the AES-256-GCM and ChaCha20-Poly1305 published vectors used by the launch self-test
  - format, tamper and truncation tests
  - folder round trips (an `.app`-shaped bundle with nested and empty folders, empty files,
    execute bits, framework-style relative links, absolute and dangling links, a file spanning
    several chunks) and hostile archives (path traversal, absolute paths, a link followed by a
    file through it, duplicates, truncated and malformed entries), each of which must fail
    with nothing left on disk
  - name-sanitisation, collision, hygiene and >4 GiB layout tests
- `scripts/audit.sh` checks the built binary and runs the real lockdown code to show that
  networking and trace folders are denied while encrypting files and folders still works.
