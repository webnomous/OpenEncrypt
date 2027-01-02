# OpenEncrypt on POWER9 and Linux x86-64

**Passed on 2 January 2027 UTC.** The released Linux x86-64 preview restored a folder encrypted on POWER9. We encrypted that restored folder on x86-64 and sent it back. POWER9 recovered all five synthetic invoices, 1,400 bytes in total. Every filename, byte and SHA-256 digest matched the originals.

Thanks to OpenPOWER and [Oregon State University’s Open Source Lab](https://osuosl.org/services/powerdev/) for the POWER9 test VM. This check covers the terminal interface and version 1 files. It measures compatibility only.

## Results

| Archive writer | Reader | Correct password | Wrong password |
| --- | --- | --- | --- |
| POWER9 | POWER9 | 5/5 identical | Exit 1, empty destination |
| POWER9 | Linux x86-64 preview | 5/5 identical | Exit 1, empty destination |
| Linux x86-64 preview | POWER9 | 5/5 identical | Exit 1, empty destination |

All successful commands exited 0. Each reader left its input archive unchanged. All three wrong-password attempts returned `Incorrect password or damaged encrypted file.` No partial file or folder appeared. Both writers used the default Argon2id settings of 2 GiB, four passes and four lanes, with 1 MiB payload chunks.

**Setup failure.** The POWER9 VM initially raised `ModuleNotFoundError: No module named 'argon2'`. We checked the native Ubuntu package against the package index and unpacked it in a temporary directory. We removed both test directories after the runs. No system packages changed.

**Test suites.** On POWER9, 12 of 14 tests passed. The suite skipped the Windows NTFS metadata test and the small-screen GUI test, which requires an X display. The [Linux x86-64 job](https://github.com/webnomous/OpenEncrypt/actions/runs/53233956340/job/164853373734) passed 13 tests including the exchange and skipped the same two. No tests failed.

## Systems and versions

| | POWER9 | x86-64 |
| --- | --- | --- |
| Program | [Portable source at 8a1fc14](https://github.com/webnomous/OpenEncrypt/tree/8a1fc14c20dae7c9e602355f800467617ab0a8e9/portable) | [Linux ISO v1.0.0-preview.1](https://github.com/webnomous/OpenEncrypt/releases/tag/v1.0.0-preview.1) |
| CPU | POWER9 rev. 2.3, PVR `004e 1203`, `ppc64le` | Intel Xeon 6975P-C, `x86_64` |
| Host environment | OSU OpenStack, KVM, 1 vCPU | GitHub Actions Ubuntu runner |
| Ubuntu | 24.04.5 LTS, kernel `6.8.0-155-generic` | 24.04.5 LTS, kernel `7.0.0-1018-aws` |
| Python | 3.12.3 | 3.13.18 |
| argon2-cffi | 21.1.0 | 25.1.0 |
| cryptography | 41.0.7 | 50.0.2 |

POWER9 used Ubuntu’s `ppc64el` packages. Versions were `python3-argon2 21.1.0-2build1`, `libargon2-1 0~20190702+dfsg-4build1`, `python3-cffi-backend 1.16.0-2build1`, `python3-cryptography 41.0.7-4ubuntu0.4` and `libssl3t64 3.0.13-0ubuntu3.18`. The Linux preview used its bundled interpreter and packages. The runner verified the ISO before extracting it.

## Reproduce the exchange

Use new working directories and allow over 2 GiB of free memory on each machine. The [test commit](https://github.com/webnomous/OpenEncrypt/commit/8f8478f764088d5abb5e57f391d9a68125ae3d04) adds only the fixture, its generator and the x86-64 test. It leaves the program unchanged.

### 1. Create and check the POWER9 archive

The following commands reproduce the run from a clean checkout. We staged the source and verified Ubuntu package over SSH. The example downloads the same package with APT. Enter `Disposable Webnomous invoice fixture` at the terminal prompts, except for the negative checks where the input is `Deliberately wrong sample phrase`. Both phrases are public test data.

```sh
uname -srm
lscpu
systemd-detect-virt
python3 -V
dpkg --print-architecture
dpkg-query -W libargon2-1 python3-cffi-backend python3-cryptography libssl3t64
git clone https://github.com/webnomous/OpenEncrypt.git
cd OpenEncrypt
test_commit=8f8478f764088d5abb5e57f391d9a68125ae3d04
git checkout --detach 8a1fc14c20dae7c9e602355f800467617ab0a8e9
cd portable
git show "$test_commit:portable/tests/fixtures/synthetic_invoices.py" > fixtures.py
mkdir packages
apt download python3-argon2=21.1.0-2build1
deb=python3-argon2_21.1.0-2build1_ppc64el.deb
echo "17e23daee8c67bf31a4edb22f426ea4f6563e4b32c978ed4d11cc70a0360b30d  $deb" | sha256sum -c - && dpkg-deb -x "$deb" packages
export PYTHONPATH="$PWD/packages/usr/lib/python3/dist-packages"
export PYTHONNOUSERSITE=1
python3 -B -m unittest discover -s tests -v
python3 -B fixtures.py
sha256sum Invoices/*.txt > originals.sha256
mkdir out negative restored
python3 -B -m openencrypt_portable encrypt Invoices --output-dir out
mv out/*.oenc from-power9.oenc
sha256sum from-power9.oenc
```

For each negative check below, enter the wrong phrase once. Expect exit 1. Run the next decrypt with the correct phrase.

```sh
python3 -B -m openencrypt_portable decrypt from-power9.oenc --output-dir negative
test "$?" -eq 1 && test -z "$(ls -A negative)"
python3 -B -m openencrypt_portable decrypt from-power9.oenc --output-dir restored
(cd restored && sha256sum -c ../originals.sha256)
diff -r Invoices restored/Invoices
```

### 2. Restore and re-encrypt on Linux x86-64

Copy `from-power9.oenc` and `originals.sha256` to a clean directory on x86-64. Set `app` to the extracted preview’s OpenEncrypt directory. The [automated test](https://github.com/webnomous/OpenEncrypt/blob/8f8478f764088d5abb5e57f391d9a68125ae3d04/portable/tests/test_power9_exchange.py) includes the ISO download, digest check and extraction commands. It drives these prompts through a terminal.

```sh
mkdir negative restored out
sha256sum from-power9.oenc
"$app/OpenEncrypt.sh" decrypt from-power9.oenc --output-dir negative
test "$?" -eq 1 && test -z "$(ls -A negative)"
"$app/OpenEncrypt.sh" decrypt from-power9.oenc --output-dir restored
(cd restored && sha256sum -c ../originals.sha256)
"$app/OpenEncrypt.sh" encrypt restored/Invoices --output-dir out
mv out/*.oenc from-x86.oenc
sha256sum from-x86.oenc
```

### 3. Restore the return archive on POWER9

Copy `from-x86.oenc` back into the original POWER9 `portable` directory. Compare the archive digest on each side of each transfer.

```sh
mkdir negative-return restored-return
sha256sum from-x86.oenc
python3 -B -m openencrypt_portable decrypt from-x86.oenc --output-dir negative-return
test "$?" -eq 1 && test -z "$(ls -A negative-return)"
python3 -B -m openencrypt_portable decrypt from-x86.oenc --output-dir restored-return
(cd restored-return && sha256sum -c ../originals.sha256)
diff -r Invoices restored-return/Invoices
```

## SHA-256 records

The five plaintext hashes should match on every run. Fresh encryptions generate different archive hashes. These two archive digests identify the copies sent and received in this run.

```text
f6e66692686cb7d9c1876d3bbaf4ee380b76c3d071442a40e795dd51f150380a  Invoices/DEMO-01.txt
6ca0dd9436ddc4ba85e885f8bcf5d6e8a16bbf0c8c8dd7447edfe8999f6d44d8  Invoices/DEMO-02.txt
c914c4c0e9a58336870ac435114cda9c58477a874e5cd58ff0d47c3848c3f90f  Invoices/DEMO-03.txt
ef555bf18eb6fe76c04a50fb04973ad382d8122718b9a8c5cb4b29582a472e90  Invoices/DEMO-04.txt
536f42ed376da912f0393ff01d16ebbec0eef6b79d4834e33df91c172af6dbbf  Invoices/DEMO-05.txt

14c214c22fc321c1732706423703ec4a8fd4d64651c2736454e1908ef9ad7cca  from-power9.oenc
5cffeec4ed59a5caf7bf4bd07f1b39492b0a71c53349e7b0b880a3cc3ffe25b1  from-x86.oenc
ffba3368734dd8a1d988bc6cb60391a8407aa81ae5d3925f5a2356219d93a40b  OpenEncrypt-1.0.0-preview.1-Linux-x86_64.iso
```
