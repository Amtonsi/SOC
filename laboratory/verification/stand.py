"""Verify laboratory sources in place. No scripts or payloads are executed."""

import argparse
import ast
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

DEFAULT = Path(__file__).resolve().parents[1] / "stand"


def require(test, key):
    if not test:
        raise ValueError(key)


def unique(pairs):
    items = dict(pairs)
    require(len(items) == len(pairs), "Repeated JSON key")
    return items


def check(path):
    path = path.absolute()
    require(path.is_dir() and path.resolve() == path, "Use the directory with files.json")
    files = {}
    for p in path.rglob("*"):
        name = p.relative_to(path).as_posix()
        require(p.resolve() == p and not p.is_symlink(), name)
        if p.is_dir():
            continue
        require(
            p.is_file() and 0 < p.stat().st_size <= 4 * 1024**2 and re.fullmatch(r"[A-Za-z0-9._/-]+", name),
            name,
        )
        files[name] = p
    require("files.json" in files and len(files) <= 1500, "files.json")
    catalog = json.loads(files.pop("files.json").read_bytes(), object_pairs_hook=unique)
    require(type(catalog) is dict and catalog and sorted(catalog) == sorted(files), "Different file set")
    require(len(set(k.lower() for k in files)) == len(files), "Ambiguous names")
    counters = Counter()
    for name, record in catalog.items():
        require(set(record) == {"template", "bytes", "sha256"} and type(record["template"]) is bool, name)
        data = files[name].read_bytes()
        require(
            type(record["bytes"]) is int
            and len(data) == record["bytes"]
            and hashlib.sha256(data).hexdigest() == record["sha256"],
            name,
        )
        if name.endswith(".py"):
            ast.parse(data.decode("utf-8-sig"), filename=name)
            counters["python"] += 1
        counters["bytes"] += len(data)
        counters["templates"] += int(record["template"])
    print(
        f"Файлов {len(files)}, из них шаблонов {counters['templates']}, "
        f"проверен синтаксис файлов Python {counters['python']}. Объём {counters['bytes']} байт."
    )
    return catalog


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("folder", type=Path, nargs="?", default=DEFAULT)
    check(cli.parse_args().folder)
