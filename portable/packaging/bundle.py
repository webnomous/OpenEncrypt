"""Build an offline, single-directory Windows x64 or Linux x86-64 preview."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tarfile
import tempfile
import urllib.request
import zipfile

PROJECT = Path(__file__).resolve().parent.parent
INPUTS = PROJECT / "packaging" / "inputs.json"


def fetch_verified(item, cache):
    file = cache / item["filename"]
    if not file.exists():
        with tempfile.NamedTemporaryFile(dir=cache, delete=False) as out:
            temp = Path(out.name)
            try:
                with urllib.request.urlopen(item["url"], timeout=60) as src:
                    shutil.copyfileobj(src, out)
            except BaseException:
                out.close()
                temp.unlink(missing_ok=True)
                raise
        temp.replace(file)
    h = hashlib.sha256()
    with file.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(block)
    if h.hexdigest() != item["sha256"]:
        raise ValueError(f"Digest mismatch: {file}")
    return file


def unpack_runtime(archive, target):
    links = []
    with tarfile.open(archive) as tf:
        for member in tf:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or path.parts[:1] != ("python",):
                raise ValueError(f"Unexpected runtime path: {member.name}")
            rel = path.relative_to("python")
            # Terminal capability aliases can collide on a case-insensitive build host.
            # The launcher and our plain terminal password prompts do not use that database.
            if rel.parts[:2] == ("share", "terminfo"):
                continue
            dst = target.joinpath(*rel.parts)
            if member.isdir():
                dst.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                dst.parent.mkdir(parents=True, exist_ok=True)
                with tf.extractfile(member) as source, dst.open("wb") as output:
                    shutil.copyfileobj(source, output)
                dst.chmod(member.mode & 0o777)
            elif member.issym():
                links.append((dst, member.linkname))
            else:
                raise ValueError(f"Unexpected runtime object: {member.name}")
    for dst, reference in links:
        if Path(reference).is_absolute():
            raise ValueError("Unexpected absolute runtime link")
        (dst.parent / reference).resolve().relative_to(target.resolve())
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.symlink_to(reference)


def unpack_wheel(wheel, packages):
    with zipfile.ZipFile(wheel) as z:
        for entry in z.infolist():
            p = PurePosixPath(entry.filename)
            if p.is_absolute() or ".." in p.parts or "\\" in entry.filename or any(x.endswith(".data") for x in p.parts):
                raise ValueError(f"Unexpected layout in {wheel.name}: {p}")
            dst = packages.joinpath(*p.parts)
            if entry.is_dir():
                dst.mkdir(parents=True, exist_ok=True)
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            with z.open(entry) as src, dst.open("xb") as out:
                shutil.copyfileobj(src, out)


def stage(platform, directory, cache):
    items = json.loads(INPUTS.read_text())[platform]
    runtime = directory / "runtime"
    unpack_runtime(fetch_verified(items["runtime"], cache), runtime)
    packages = runtime / ("Lib" if platform == "windows" else "lib/python3.13") / "site-packages"
    for wheel in items["wheels"]:
        unpack_wheel(fetch_verified(wheel, cache), packages)
    shutil.copytree(PROJECT / "openencrypt_portable", packages / "openencrypt_portable",
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    for doc in ("LICENSE", "README.md"):
        shutil.copyfile(PROJECT / doc, directory / doc)
    shutil.copyfile(INPUTS, directory / "build-inputs.json")
    for launcher in (PROJECT / "packaging" / platform).iterdir():
        shutil.copyfile(launcher, directory / launcher.name)
        if platform == "linux":
            (directory / launcher.name).chmod(0o755)


def write_archive(platform, directory, archive):
    """Use stable headers and keep the builder's account out of release artifacts."""
    def portable_info(info):
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = 0
        info.pax_headers = {}
        return info

    with tempfile.TemporaryDirectory(dir=archive.parent) as scratch:
        built = Path(scratch) / archive.name
        if platform == "linux":
            with built.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as gz:
                with tarfile.open(mode="w|", fileobj=gz) as tar:
                    tar.add(directory, arcname=directory.name, filter=portable_info)
        else:
            with zipfile.ZipFile(built, "w", compression=zipfile.ZIP_DEFLATED) as z:
                for path in sorted(directory.rglob("*")):
                    if path.is_file():
                        info = zipfile.ZipInfo(path.relative_to(directory.parent).as_posix())
                        info.create_system = 3
                        info.external_attr = 0o100644 << 16
                        info.compress_type = zipfile.ZIP_DEFLATED
                        with path.open("rb") as src, z.open(info, "w") as dst:
                            shutil.copyfileobj(src, dst)
        os.replace(built, archive)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("windows", "linux"))
    for option in ("cache", "stage", "output"):
        parser.add_argument("--" + option, type=Path, required=True)
    a = parser.parse_args()
    for path in (a.cache, a.stage, a.output):
        path.mkdir(parents=True, exist_ok=True)
    directory = a.stage / a.platform / "OpenEncrypt"
    if directory.exists():
        parser.error(f"Use a fresh staging directory: {directory}")
    directory.mkdir(parents=True)
    stage(a.platform, directory, a.cache)
    base = a.output / ("OpenEncrypt-Windows-x64-preview" if a.platform == "windows" else "OpenEncrypt-Linux-Tails-x86_64-preview")
    suffix = ".zip" if a.platform == "windows" else ".tar.gz"
    archive = Path(str(base) + suffix)
    write_archive(a.platform, directory, archive)
    print(archive)


if __name__ == "__main__":
    main()
