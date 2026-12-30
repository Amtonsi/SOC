"""Verify historical SOC archives without extracting or executing them. Python 3.12+."""

import argparse
import hashlib
import io
import json
import re
import tarfile
import zipfile
from pathlib import Path

CATALOG = Path(__file__).resolve().parents[2] / "laboratory/history.json"


def require(ok, label):
    if not ok:
        raise ValueError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def examine(blob, version):
    files = {}
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as t:
        total = 0
        for entry in t:
            prefix, _, name = entry.name.partition("/")
            require(
                prefix == "SOC-" + version and not entry.issym() and not entry.islnk(),
                entry.name,
            )
            require(".." not in name and not name.startswith("/"), entry.name)
            if entry.isdir():
                continue
            require(
                entry.isfile()
                and re.fullmatch(r"[A-Za-z0-9._/-]+", name)
                and name not in files,
                entry.name,
            )
            total += entry.size
            require(total <= 32 * 1024**2 and len(files) < 1000, version)
            files[name] = t.extractfile(entry).read()
    require(files["VERSION"].decode("ascii").strip() == version, "VERSION")
    sums = files.pop("SHA256SUMS").decode("ascii").splitlines()
    wanted = [digest(b) + "  " + name for name, b in files.items()]
    require(sorted(wanted) == sorted(sums), "SHA256SUMS")
    return len(files) + 1


def additional_files():
    root = CATALOG.parents[1]
    names = (
        "LICENSE",
        "NOTICE.md",
        "manifests/LICENSE.wazuh-docker",
        "manifests/sources.json",
        "soc/static/fonts/OFL.txt",
    )
    return {
        "history.json": CATALOG.read_bytes(),
        "README.md": (CATALOG.parent / "edition/history.md").read_bytes(),
        **{name: (root / name).read_bytes() for name in names},
    }


def check(path):
    catalog = CATALOG.read_bytes()
    entries = json.loads(catalog)["archives"]
    names = {row["path"] for row in entries}
    require(len(names) == len(entries) > 0, "catalog")
    extra = additional_files()
    fixed = set(extra) | {"SHA256SUMS"}
    with zipfile.ZipFile(path) as z:
        require(
            set(z.namelist()) == names | fixed
            and len(z.infolist()) == len(names) + len(fixed),
            "ZIP members",
        )
        require(
            all(0 < m.file_size <= 12 * 1024**2 for m in z.infolist()),
            "ZIP member size",
        )
        require(
            z.read("history.json") == catalog,
            "Use a catalog from the matching repository revision",
        )
        wanted = []
        for row in entries:
            path = row["path"]
            data = z.read(path)
            require(len(data) == row["bytes"] and digest(data) == row["sha256"], path)
            require(examine(data, row["version"]) == row["files"], path)
            wanted.append(row["sha256"] + "  " + path)
        for name, data in extra.items():
            require(z.read(name) == data, name)
            wanted.append(digest(data) + "  " + name)
        require(
            sorted(wanted) == sorted(z.read("SHA256SUMS").decode("ascii").splitlines()),
            "ZIP hashes",
        )
    print(
        f"Проверены все архивы ({len(entries)}). Сверены версии, наборы файлов и SHA-256."
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zip", type=Path)
    check(parser.parse_args().zip)
