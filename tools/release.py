"""Reproducible source distribution. Build outside the checkout with Python 3.12."""

import argparse
import binascii
import hashlib
import io
import json
import re
import struct
import tarfile
from pathlib import Path

from .guide import render

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / "VERSION").read_text().strip()
PREFIX = "SOC-" + VERSION
TOP = set(
    (
        ".dockerignore .editorconfig .gitattributes .gitignore Dockerfile VERSION README.md NOTICE.md LICENSE "
        "compose.yaml requirements.in requirements.lock start.sh install.sh configure.sh bootstrap-host.sh agents.sh "
        "backup.sh bundle.sh healthcheck.sh prune.sh restore.sh rotate.sh update.sh verify.sh "
        "fieldkit/__init__.py fieldkit/offline_cache.py fieldkit/test_cache.py "
        "fieldkit/agent_ready.py fieldkit/test_agent_ready.py"
    ).split()
)
DIRECTORIES = "adapters agents config dashboards decoders docs manifests ops rules soc tests tools".split()
EXTENSIONS = set(
    (
        "bat c cmd conf cs css example exe html in js json jsonl lock md ndjson ps1 py service sh sql "
        "svg ttf txt vbs xml yml yaml"
    ).split()
)
SKIP = {"docs/SOC.html", "SHA256SUMS", "CONTENTS.json"}


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def discover():
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9a-z.-]+)?", VERSION):
        raise ValueError("Invalid version")
    paths = [ROOT / v for v in TOP]
    for sub in DIRECTORIES:
        folder = ROOT / sub
        if not folder.is_dir() or folder.is_symlink():
            raise ValueError(sub)
        for f in folder.rglob("*"):
            if f.is_symlink():
                raise ValueError("Link in release " + str(f))
            if f.is_dir() or "__pycache__" in f.parts or f.suffix == ".pyc":
                continue
            key = f.relative_to(ROOT).as_posix()
            if key in SKIP:
                continue
            if (
                not re.fullmatch(r"[A-Za-z0-9_./-]+", key)
                or ".." in key
                or any(v.startswith(".") for v in f.relative_to(ROOT).parts)
            ):
                raise ValueError("Unexpected path " + key)
            if key not in ("manifests/LICENSE.wazuh-docker", "tests/directory/Dockerfile") and (
                f.suffix[1:] not in EXTENSIONS
                or f.name in ("site.json", "credentials.json", "enrollment.sec")
            ):
                raise ValueError("Unlisted extension or private file " + key)
            if f.suffix in (".exe", ".ttf") and key not in (
                "agents/windows/legacy/SOC-ReadPolicy.exe",
                "soc/static/fonts/GolosText.ttf",
            ):
                raise ValueError("Unlisted binary " + key)
            paths.append(f)
    for f in paths:
        if not f.is_file() or f.is_symlink() or f.resolve() != f or f.stat().st_size > 16 * 1024 * 1024:
            raise ValueError(f.name)
    return dict(sorted((f.relative_to(ROOT).as_posix(), f.read_bytes()) for f in paths))


def pack(files, description=None):
    delivery = json.loads(files["manifests/release.json"])
    if delivery.get("version") != VERSION or delivery.get("product") != "SOC":
        raise ValueError("Check manifests/release.json")
    bundle = dict(files)
    bundle["docs/SOC.html"] = render(files, VERSION, description).encode("utf8")
    meta = {
        "product": "SOC",
        "version": VERSION,
        "os": "CentOS Stream 10 x86_64",
        "format": 1,
        "files": {n: {"bytes": len(raw), "sha256": digest(raw)} for n, raw in sorted(bundle.items())},
    }
    bundle["CONTENTS.json"] = (json.dumps(meta, ensure_ascii=False, indent=2) + "\n").encode()
    bundle["SHA256SUMS"] = "".join(
        digest(raw) + "  " + name + "\n" for name, raw in sorted(bundle.items())
    ).encode("ascii")
    return bundle


def stored_gzip(payload):
    """A fixed, portable gzip stream with stored DEFLATE blocks (no compressor heuristics).
    Stock zlib and zlib-ng choose different match sequences for identical input.
    The small application archive uses one 65535-byte block at a time. The multi-GB
    offline dependencies remain in their separate, independently sealed medium.
    """
    out = bytearray(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
    for offset in range(0, max(1, len(payload)), 65535):
        block = payload[offset : offset + 65535]
        n = len(block)
        out.extend(struct.pack("<BHH", int(offset + n == len(payload)), n, n ^ 65535))
        out.extend(block)
    out.extend(struct.pack("<II", binascii.crc32(payload), len(payload) & 0xFFFFFFFF))
    return bytes(out)


def archive(bundle):
    # Write only regular files, explicit directories and deterministic metadata.
    sink = io.BytesIO()
    directories = {PREFIX}
    for name in bundle:
        parts = name.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            directories.add(PREFIX + "/" + "/".join(parts[:i]))

    def add(tar, name, raw=None):
        t = tarfile.TarInfo(name)
        t.uid = t.gid = t.mtime = 0
        t.uname = t.gname = "root"
        t.mode = 0o755 if raw is None or name.endswith(".sh") else 0o644
        if raw is None:
            t.type = tarfile.DIRTYPE
            tar.addfile(t)
        else:
            t.size = len(raw)
            tar.addfile(t, io.BytesIO(raw))

    with tarfile.open(mode="w|", fileobj=sink, format=tarfile.GNU_FORMAT) as tar:
        for name in sorted(directories):
            add(tar, name)
        for key, raw in sorted(bundle.items()):
            add(tar, PREFIX + "/" + key, raw)
    data = stored_gzip(sink.getvalue())
    checked = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t:
            if m.isdir():
                continue
            rel = m.name.removeprefix(PREFIX + "/")
            if not m.isfile() or rel in checked or rel not in bundle or m.mtime:
                raise ValueError("Invalid tar")
            checked[rel] = t.extractfile(m).read()
    if checked != bundle:
        raise ValueError("Archive content mismatch")
    return data


def make(output):
    path = output.expanduser().resolve()
    if path.is_relative_to(ROOT) or path.exists():
        raise ValueError("Нужен новый каталог вне проекта")
    files = discover()
    bundle = pack(files)
    data = archive(bundle)
    if data != archive(pack(discover())):
        raise ValueError("Repeat build changed")
    path.mkdir(mode=0o755, parents=True)
    name = PREFIX + ".tar.gz"
    (path / name).write_bytes(data)
    (path / (name + ".sha256")).write_bytes((digest(data) + "  " + name + "\n").encode("ascii"))
    (path / "SOC.html").write_bytes(bundle["docs/SOC.html"])
    print(name, digest(data), len(data), "bytes", len(bundle), "files")
    return digest(data)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--output", type=Path)
    group.add_argument("--guide", action="store_true")
    group.add_argument("--verify", type=Path, help="Rebuild locally and compare with a release")
    a = p.parse_args()
    if a.guide:
        html = render(discover(), VERSION, None)
        (ROOT / "docs/SOC.html").write_bytes(html.encode("utf8"))
        print("docs/SOC.html", len(html.encode("utf8")), "bytes")
    elif a.verify:
        data = archive(pack(discover()))
        if data != a.verify.read_bytes():
            raise SystemExit("Build differs")
        print("Reproducible", digest(data))
    else:
        make(a.output)


if __name__ == "__main__":
    main()
