# OpenEncrypt on emulated POWER9 Linux

1 January 2027 (Austin) · [Portable source at 8a1fc14](https://github.com/webnomous/OpenEncrypt/tree/8a1fc14c20dae7c9e602355f800467617ab0a8e9/portable)

**Emulated round trip passed. Native OpenPOWER Hub verification is pending.** The native check stopped before login and produced no measurements. Both systems below were emulated. A separate run on the Hub VM is needed to verify the hardware.

## Round-trip results

The x86-64 guest ran the command-line preview from source and encrypted a folder containing five fictional invoices. The ppc64le guest restored it and encrypted the restored folder again. A clean x86-64 guest opened that new archive. Each restore matched the original filenames, SHA-256 digests and bytes. Each input archive was unchanged.

| Direction | Files matched | Bytes matched | Deliberately incorrect phrase |
| --- | ---: | ---: | --- |
| x86-64 → QEMU POWER9 | 5/5 | 1,400/1,400 | Exit 1, empty destination |
| QEMU POWER9 → x86-64 | 5/5 | 1,400/1,400 | Exit 1, empty destination |

The negative checks produced the expected message, `Incorrect password or damaged encrypted file.` No output or temporary entry remained. On every guest the portable suite passed 12 tests and skipped one Windows-only NTFS metadata check. No application test failed.

## Versions and limits

| System | Linux kernel | Python | argon2-cffi | cryptography |
| --- | --- | --- | --- | --- |
| QEMU x86-64 | 6.8.0-31-generic | 3.12.3 | 21.1.0 | 41.0.7 |
| QEMU POWER9 (ppc64le) | 6.8.0-155-generic | 3.12.3 | 21.1.0 | 41.0.7 |

<details>
<summary>Ubuntu 24.04 package revisions in the QEMU guests</summary>

| Package | x86-64 | ppc64le |
| --- | --- | --- |
| python3.12-minimal | 3.12.3-1 | 3.12.3-1ubuntu0.18 |
| python3-argon2 | 21.1.0-2build1 | 21.1.0-2build1 |
| libargon2-1 | 0~20190702+dfsg-4build1 | 0~20190702+dfsg-4build1 |
| python3-cffi-backend | 1.16.0-2build1 | 1.16.0-2build1 |
| python3-cryptography | 41.0.7-4build3 | 41.0.7-4ubuntu0.4 |

</details>

The local guests used QEMU 11.1.4 with TCG, one virtual CPU, 4 GiB RAM, no swap and no guest networking. The x86-64 guest used `-machine pc -cpu max`. The Power guest used `-machine pseries -cpu power9`. QEMU warned that TCG did not support the requested `cap-cfpc`, `cap-ibs` and `cap-ccf-assist` features. Both guests booted.

Each archive used the standard v1 profile with 2 GiB of Argon2id memory, four passes, four lanes and 1 MiB chunks. This small check covers the portable CLI and five text files. It does not measure performance or test the desktop interface or a packaged Power release.

## Reproduce the file transfer

Use a clean working directory on each system. Start in the linked revision’s `portable/` directory with Python, `argon2-cffi` and `cryptography` installed. Use a terminal for the password prompts. The disposable phrase for this synthetic example was `Disposable Webnomous invoice fixture`. Never use it to protect private data.

```sh
uname -srm
python3 -V
python3 -c 'from importlib.metadata import version; print(version("argon2-cffi"), version("cryptography"))'
python3 -B -m unittest discover -s tests -v
```

<details>
<summary>Generate the same five fictional invoices on each guest</summary>

```sh
python3 -B - <<'PYTHON'
from pathlib import Path

rows = [
    ("Orchard Sample Studio", "Design hours", 3, 4250, "Proof sheets", 2, 450, 0),
    ("North Sample Lab", "Cable sets", 8, 875, "Labels", 10, 150, 500),
    ("Lake Demo Print", "Booklets", 35, 325, "Setup", 1, 1800, 0),
    ("River Sample Works", "Desk stands", 4, 2899, "Storage cases", 5, 640, 1296),
    ("East Demo Supply", "Shipping cartons", 12, 278, "Packing rolls", 3, 1230, 375),
]
folder = Path("Invoices")
folder.mkdir()
for i, (name, a, n, x, b, m, y, discount) in enumerate(rows, 1):
    title = f"DEMO-{i:02d}"
    data = (
        f"FICTIONAL TEST INVOICE     NO PAYMENT DUE\n\n{name}\n{title}\n\n"
        "Description             Quantity   Unit USD   Line USD\n"
        f"{a:<24}{n:8}{x/100:11.2f}{n*x/100:11.2f}\n"
        f"{b:<24}{m:8}{y/100:11.2f}{m*y/100:11.2f}\n\n"
        f"Discount USD    {discount/100:.2f}\n"
        f"Total USD       {(n*x+m*y-discount)/100:.2f}\n"
    )
    (folder / f"{title}.txt").write_bytes(data.encode("ascii"))
PYTHON
sha256sum Invoices/*.txt
```

</details>

### 1. Create the archive on x86-64

```sh
mkdir out
python3 -B -m openencrypt_portable encrypt Invoices --output-dir out
sha256sum out/*.oenc
```

Copy the single archive into the Power working directory as `outbound.oenc`. Compare its SHA-256 digest after the copy.

### 2. Restore and re-encrypt on Power

Enter `Deliberately wrong sample phrase` only for the first decrypt prompt. The command should exit with status 1. Use the original test phrase for the remaining prompts.

```sh
set -eu
mkdir negative restored out
sha256sum outbound.oenc
rc=0
python3 -B -m openencrypt_portable decrypt outbound.oenc --output-dir negative || rc=$?
test "$rc" -eq 1
test -z "$(ls -A negative)"
python3 -B -m openencrypt_portable decrypt outbound.oenc --output-dir restored
diff -r Invoices restored/Invoices
sha256sum restored/Invoices/*.txt
python3 -B -m openencrypt_portable encrypt restored/Invoices --output-dir out
sha256sum outbound.oenc out/*.oenc
```

Copy the new file from `out/` to a fresh x86-64 working directory as `reply.oenc`. Compare the new archive’s digest on both systems.

### 3. Verify the return on x86-64

Generate the original invoices again. Repeat the incorrect phrase first, then the correct phrase.

```sh
set -eu
mkdir negative restored
sha256sum reply.oenc
rc=0
python3 -B -m openencrypt_portable decrypt reply.oenc --output-dir negative || rc=$?
test "$rc" -eq 1
test -z "$(ls -A negative)"
python3 -B -m openencrypt_portable decrypt reply.oenc --output-dir restored
diff -r Invoices restored/Invoices
sha256sum restored/Invoices/*.txt reply.oenc
```

## Recorded SHA-256 digests

New encryptions produce different archive bytes. Compare each archive across its own transfer. The five plaintext digests should repeat exactly.

```text
0c45e5cb01ce1591bf4939eed7de1753bb19a14ac6e4b9b9b7bf97dc44b62a86  x86-64 outbound
6df33882eba915bad481acd8b02b129abec5ef73b587cfcb75bbb9b378a2521b  QEMU POWER9 reply

f6e66692686cb7d9c1876d3bbaf4ee380b76c3d071442a40e795dd51f150380a  DEMO-01.txt
6ca0dd9436ddc4ba85e885f8bcf5d6e8a16bbf0c8c8dd7447edfe8999f6d44d8  DEMO-02.txt
c914c4c0e9a58336870ac435114cda9c58477a874e5cd58ff0d47c3848c3f90f  DEMO-03.txt
ef555bf18eb6fe76c04a50fb04973ad382d8122718b9a8c5cb4b29582a472e90  DEMO-04.txt
536f42ed376da912f0393ff01d16ebbec0eef6b79d4834e33df91c172af6dbbf  DEMO-05.txt
```

The [OpenPOWER Hub at Oregon State University’s Open Source Lab](https://openpowerfoundation.org/hub/oregonstateuniversity/) provided a separate VM for the planned native check. The emulated tests ran locally.
