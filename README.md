# OpenEncrypt

OpenEncrypt encrypts a file or folder locally with a password. The original macOS app uses Swift. The [portable development preview](portable/README.md) implements the same version 1 file format for Windows, Linux and Tails.

[RISC-V Linux test results](docs/risc-v.md) show how we restored five Mac files under emulation and fixed a small-screen layout bug. The report includes before-and-after screenshots, a repeatable test and an [illustrated recovery guide (PDF)](docs/risc-v-guide.pdf).

## Mac app

The [Mac App Store Xcode project](OpenEncryptStore.xcodeproj) uses Apple’s App Sandbox. Choose or drop inputs, enter a password, and choose the folder for the encrypted or restored output. OpenEncrypt holds access to those locations only while processing the selection. The Store edition checks that outbound networking is denied before enabling file operations. Select **OpenEncrypt → Privacy Policy** to read the offline notice.

To build the Store edition, open `OpenEncryptStore.xcodeproj` in Xcode and select the **OpenEncryptStore** scheme. The Swift package and shell scripts described below build the direct edition, which writes beside each input by default.

Drop any file or folder on the window, type a password, and get an encrypted copy. Drop the
encrypted file back on to restore it.

- **Streaming encryption.** The app processes files in 1 MiB chunks. The destination needs enough space for the encrypted copy and key derivation needs 2 GiB of memory.
- **Folders and packages too.** A folder, or a package such as an `.app`, `.rtfd`,
  `.photoslibrary`, Logic project or Pages document, becomes one encrypted file. It's packed on
  the fly inside the encryption, so no unencrypted copy is ever written to disk.
- **Strong encryption.** Your password goes through Argon2id with 2 GiB of memory and 4 passes,
  which yields two independent 256-bit keys. Every piece is sealed twice: AES-256-GCM, then
  ChaCha20-Poly1305.
- **Tamper-evident.** Any change, truncation, reordering or appended data is detected. A wrong
  password never produces output.
- **No network.** At launch, the app asks the macOS kernel to deny its process all networking
  for the rest of its life, and it uses no system service that fetches anything on its behalf.
  You can verify this yourself.
- **Private by default.** The Mac app writes no settings, history, caches, logs or window state. Original names are stored inside encrypted metadata, and the output filename is random by default. The operating system can keep its own records.
- **No dependencies.** About 2,600 lines of Swift, using only Apple's system frameworks.

## Requirements

- macOS 26 (Tahoe) or later
- The Xcode Command Line Tools (`xcode-select --install`) or Xcode, to build
- Works on APFS, Mac OS Extended, exFAT and FAT32 drives (FAT32 can't hold files over 4 GiB)

## Build

From Terminal, change into the root of your copy of this repository and run

```sh
sh scripts/build.sh
open build/OpenEncrypt.app
```

The build script compiles a release build without debug info and strips it. It then refuses to
package the app if your username, home folder, project path or computer name appears anywhere
in the binary. Finally it signs the app with the hardened runtime and no entitlements, and sets
every file date in the bundle to 1980-01-01, so nothing reveals when it was built.

**Why from Terminal?** macOS tags each file it creates with `com.apple.provenance` when the
creating process descends from a downloaded app, such as an editor, IDE or AI coding assistant.
An app compiled inside one of those inherits the tag and passes it on to every file it writes.
The tag is an ID that links those files to each other and to that Mac's records. Finder copies to
Mac-formatted drives and Finder-made zips keep it, while `git push` and browser uploads don't.
A build from Terminal has no tag at all, as long as the script runs through `sh` as shown: executing a tagged script directly (`./scripts/build.sh`) tags the build too. If a copy of OpenEncrypt is tagged, it shows an orange
banner, and `./scripts/audit.sh` fails.

**Local builds.** The build script produces an ad hoc-signed app for development on your Mac. For public downloads and release status, see [OpenEncrypt](https://openencrypt.app/download).

For a public Apple silicon disk image, run `sh scripts/package-macos.sh --help` from the release checkout. The script builds the drag-to-Applications image with your Developer ID Application identity, submits it with a Keychain profile, and verifies the Apple ticket and Gatekeeper assessments before writing the release file.

## Use

1. **Drop files or folders** on the window. OpenEncrypt checks each file's first bytes, so
   `.oenc` files are decrypted and everything else is encrypted.
2. **Enter a password** of at least 12 characters, or press the wand to generate a 150-bit
   one. Write it down: there is no recovery, no back door and no reset.
3. Press **Encrypt** (or **Decrypt**).

The direct edition saves next to each original. The Store edition saves in the folder you choose. Encrypted files have names like `q3k8x2m9v4b7n6c5z6dw.oenc`.
Decrypting restores the original name. An existing file or folder is never overwritten; you get
`name 2.ext` instead. As soon as a batch starts, the password is cleared from the app's fields.
If a `.oenc` file was downloaded, its quarantine flag carries over to the decrypted file, so
Gatekeeper still checks whatever was inside.

A restored folder keeps its structure, every file's contents, its symbolic links and which
files are executable. Dates, owners, Finder tags, other extended attributes and the remaining
permissions aren't stored, and restored items are readable only by you. A folder is checked
completely before it appears under its real name: a damaged or tampered one leaves nothing
behind. A folder containing pipes, sockets or devices can't be encrypted.

| Option | Default | What it does |
|---|---|---|
| Hide file names | On | Random output names. The real name is sealed inside, padded so even its length is hidden. |
| Delete originals after encrypting | Off | Deletes an original only after its encrypted copy is flushed to disk, fully decrypted, and its SHA-256 matched, and only if the name still points to the exact file that was read. If an editor or sync app saved a newer version in the meantime, that version is kept. Symbolic links are never followed for deletion. Folders and packages are never deleted. Whenever an original is kept, the app says why. |

## Verify the claims

```sh
./scripts/test.sh     # unit tests, including the official RFC 9106 Argon2 test vectors
sh scripts/build.sh
./scripts/audit.sh    # checks the built app and the launch-time lockdown
```

`audit.sh` checks the code signature and hardened runtime. It confirms there are no
entitlements, no networking frameworks or APIs, and no identifying strings. Then it runs the
same lockdown the app uses and proves the following:

- An outbound connection is refused by the kernel.
- DNS lookups fail.
- The folders where macOS keeps per-app state and caches can't be created.
- Encryption still works.

## How it works

| Step | What happens |
|---|---|
| Key derivation | Argon2id v1.3 (RFC 9106): 2 GiB, 4 passes, 4 lanes, random 32-byte salt per file, 64-byte output |
| Key separation | HKDF-SHA512 splits that output into one AES key and one ChaCha20 key |
| Encryption | Each 1 MiB chunk: AES-256-GCM, then ChaCha20-Poly1305 over the result |
| Integrity | The chunk index and an end-of-file flag are bound into every nonce; the whole header is authenticated with every chunk |
| Folders | Packed into a minimal archive (folders, files, links, execute bits) as it's encrypted; restored with checks against path tricks, duplicates and links |
| Self-test | Every launch checks Argon2id (RFC 9106), AES-256-GCM (GCM spec test case 16) and ChaCha20-Poly1305 (RFC 8439) against their published test vectors, then runs a full round trip with a tamper check. On any mismatch, encryption is disabled |

The complete file format and threat model are in [docs/DESIGN.md](docs/DESIGN.md).

On an M3 Pro, key derivation takes about 1.2 s per file. Encryption itself runs at disk speed.
The encrypted file is the original size plus 1,116 bytes, plus 32 bytes per MiB.

## What OpenEncrypt can't protect against

Be clear-eyed about these:

- **Weak passwords.** Argon2id makes guessing slow and expensive, but it can't save
  `password123`.
- **A compromised Mac.** Malware running while you type can capture the password. While the
  password is hidden, the fields use macOS secure input, which stops ordinary keyloggers, but
  that's all.
- **Other copies of your files.** Originals you keep, Time Machine backups, iCloud, APFS
  snapshots and SSD wear-levelling can all retain plaintext. Deleting a file on an SSD can't
  guarantee it's erased. Turn on **FileVault**.
- **Records macOS keeps on its own.** That an app was launched (Screen Time, LaunchServices,
  Apple menu > Recent Items), privacy-permission records when you allow access to Desktop or
  Documents, and a crash report if the app ever crashes. The file-system event log (FSEvents)
  records creations and renames, which can link an original's name to its random encrypted name
  on that disk. Setting Recent Items to "None" in System Settings > Desktop & Dock reduces some
  of this.
- **Size and type.** An encrypted file reveals its approximate size, and `.oenc` files are
  recognisable as OpenEncrypt files.
- **Interrupted decryption.** If the app is force-quit mid-decryption, a hidden partial file
  or folder named `.oenc-….partial` can remain next to the output. Normal quitting cleans it up.

There is no public-key cryptography involved, so quantum attacks on RSA or elliptic curves
don't apply. 256-bit symmetric keys keep at least 128-bit strength against Grover's algorithm.

## Status

OpenEncrypt has **not** been independently audited. The Mac App Store listing and signed binary downloads are tracked on the [download page](https://openencrypt.app/download). The cryptographic building blocks are
standard (RFC 9106, RFC 8439, NIST SP 800-38D, RFC 5869), and the Argon2 implementation passes
the official test vectors. Even so, review the code before trusting it with anything that
matters. See [SECURITY.md](SECURITY.md) to report a problem.

## Sponsors

Localized with [localize.dev](https://uselocalize.dev).

[![Translated with Transglot](https://api.transglot.ai/badge/webnomous/openencrypt.svg)](https://transglot.ai)

[See all OpenEncrypt sponsors](https://openencrypt.app/#sponsors).

## License

[MIT](LICENSE). Copyright © 2026 Webnomous, LLC.
