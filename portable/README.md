# OpenEncrypt Portable — developer preview

OpenEncrypt encrypts a user-selected file or folder locally. This preview implements the Mac app's version 1 container format for Windows x64 and desktop Linux x86-64, including a package to test on Tails. It includes a graphical file picker and a terminal interface. The [Mac app](../README.md) is the original Swift implementation. Its [format specification and threat model](../docs/DESIGN.md) describe the shared container.

## Run a locally built preview

- **Windows x64:** Extract the entire ZIP to a local user-owned folder. Double-click **OpenEncrypt.cmd**. For terminal use, open a command prompt in the extracted folder and run `OpenEncrypt-cli.cmd encrypt "C:\Users\you\Documents\test.txt"` or `OpenEncrypt-cli.cmd decrypt "C:\Users\you\Documents\test.oenc"`. This is an unsigned preview, not an Authenticode release.
- **Desktop Linux x86-64:** Extract the tar archive and run `./OpenEncrypt.sh` from the extracted OpenEncrypt folder. You need a glibc-based distribution with glibc 2.34 or later, a graphical desktop with the normal X11 libraries for Tk, and a writable local filesystem. For terminal use run `./OpenEncrypt.sh encrypt my-document.pdf` or `./OpenEncrypt.sh decrypt my-file.oenc`. The bundled interpreter does not require pip or system installation.
- **Tails x86-64:** Use a disposable file first in a fresh Tails session. Extract the Linux archive to a user-owned location where programs can run. Open a terminal there and run `./OpenEncrypt.sh`. Keep the extracted bundle, input, or output on unlocked Persistent Storage only if you deliberately want those items to survive reboot. No network, root access, changes to Tor, or package-manager installs are needed by the app. Testing so far includes a Tails virtual machine. Recovery after reboot from Persistent Storage on physical hardware is still pending.

## Encrypt and restore

1. Choose **Choose file** or **Choose folder**. Enter and confirm a password of at least 12 characters. Click **Encrypt**.
2. The app writes one randomly named encrypted copy alongside the original. Keep the password and the original until you have verified recovery. There is no password reset.
3. Select the encrypted container with **Choose file**. OpenEncrypt recognizes its header. Enter the password and click **Decrypt**. The restored name gains a numeric suffix if already in use.
4. The terminal accepts one path at a time and prompts privately for the password. To use a different existing destination add `--output-dir DIRECTORY`.

## Compatibility and privacy

The writing profile uses the original 2 GiB Argon2id settings. Allow that working memory in addition to memory for your operating system and GUI. A small-memory Tails machine may fail or terminate the process. Output also needs free disk space. The app uses standard cryptographic libraries and does not implement a weaker low-memory write mode.

A source file or folder is processed only after you select it. The port keeps originals and does not overwrite existing destinations. It stages decryption in a private temporary directory and publishes only a fully authenticated result. A normal failure cleans up staging. An abrupt process termination or power loss can leave a partial temporary directory beside the destination. Encrypted output does not protect any original, backups, snapshots, or plaintext you restore.

Use ordinary portable filenames. Special files and unsafe paths are rejected. Windows rejects reparse points and symbolic-link entries, as well as names that its filesystem cannot represent. POSIX can retain supported relative internal links. Folder contents and supported executable bits travel through the container, but platform ownership, extended attributes and NTFS ACLs are not archived. Retain original backups of platform-specific app bundles or system trees. Use a trusted local directory with normal user-only access, especially on shared or removable filesystems.

On Windows, v1 archives the main data stream of each file. NTFS alternate data streams and EFS encryption state are outside the format. When restoring a downloaded container carrying a Windows download-origin mark, choose a writable NTFS destination. The app copies the mark to the restored files. An exFAT or FAT drive cannot store the mark, so the restore stops before publishing output.

The application code makes no network requests and includes no updater, analytics or account service. The portable runtime does not replicate the native Mac process lockdown or promise secure erasure of password memory. Updates are downloaded separately from a verified release channel.

## Developers

From this directory, a Python environment with `argon2-cffi` and `cryptography` can run `python -m openencrypt_portable`. Source execution on Windows requires Python 3.13 or newer for private staging. Tk is required for the GUI. Run `python -m unittest discover -s tests -v` to exercise the format and filesystem tests. The Mac fixtures are documented in the tests directory. No real user data is needed.

To assemble a bundled preview on a Mac, Linux, or Windows builder, run `python packaging/bundle.py windows --cache cache --stage stage --output dist` or use `linux` as the target. Choose fresh staging for each build. Building the Linux tar from a POSIX host preserves symlinks. The script downloads the pinned runtime and wheels from Astral and PyPI, verifies their recorded SHA-256 values, and copies license notices into the bundle. The ISO builder adds the upstream Tcl/Tk and libffi notices alongside the app and its other licenses. This network access occurs during packaging, not while using the app.

To create the Windows, Linux and Tails ISO images on macOS, run `python3 portable/packaging/disc.py --cache /path/to/cache --output /path/to/empty-output` from the repository root. It stages the application with the pinned runtime and dependencies, includes the upstream license notices, and assembles optical data images using `hdiutil`. The filesystem creation time can change the image digest. The released images are verified against their own published hashes.

## Release status

The portable builds are development previews. See the [download page](https://openencrypt.app/download) for current availability and testing status. Before public release, run the native OS matrix, test a clean install with downloads marked as coming from the internet, sign final assets and publish a detached signature for their checksums.

OpenEncrypt application code is distributed under the accompanying MIT License. Runtime and dependencies retain their own licenses.
