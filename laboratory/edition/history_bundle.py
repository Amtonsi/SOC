"""Collect only the historical packages pinned in the public catalog. Python 3.12+."""

import argparse
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from laboratory.edition.archives import clean, pack, require, sha
from laboratory.verification import history


def content(source):
    """Use the versioned catalog from this checkout, independent of the input directory."""
    base = history.additional_files()
    files = {name: (data, False) for name, data in base.items()}
    entries = json.loads(base["history.json"])["archives"]
    names = {row["path"] for row in entries}
    require(len(names) == len(entries) and not names.intersection(base), "catalog")
    source = source.resolve(strict=True)
    archive = None
    try:
        if source.is_file():
            archive = zipfile.ZipFile(source)
            require(
                len(set(archive.namelist())) == len(archive.namelist()),
                "duplicate ZIP entries",
            )
        for row in entries:
            name = row["path"]
            require(
                clean(name)
                and name.endswith(".tar.gz")
                and 0 < row["bytes"] < 12 * 1024**2,
                name,
            )
            if archive is None:
                item = source / name
                require(item.resolve(strict=True) == item and item.is_file(), name)
                require(item.stat().st_size == row["bytes"], name)
                data = item.read_bytes()
            else:
                info = archive.getinfo(name)
                require(info.file_size == row["bytes"], name)
                data = archive.read(info)
            require(len(data) == row["bytes"] and sha(data) == row["sha256"], name)
            require(history.examine(data, row["version"]) == row["files"], name)
            files[name] = (data, False)
    finally:
        if archive is not None:
            archive.close()
    return pack(files)


def main(source, target, compare):
    target = target.expanduser().absolute()
    require(
        target.resolve() == target and not target.is_relative_to(ROOT),
        "separate destination",
    )
    data = content(source)
    if not compare:
        with target.open("xb") as output:
            output.write(data)
    require(target.read_bytes() == data, "ZIP differs")
    history.check(target)
    print(sha(data) + "  " + target.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "source", type=Path, help="Directory with previous and development, or a ZIP"
    )
    parser.add_argument("target", type=Path)
    parser.add_argument("--compare", action="store_true")
    args = parser.parse_args()
    main(args.source, args.target, args.compare)
