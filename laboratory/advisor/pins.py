"""Read-only inventory shared by staging and runtime."""

import hashlib
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
PIN = json.loads((BASE / "models.lock.json").read_bytes())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def verify(file, row):
    require(
        file.resolve() == file
        and file.is_file()
        and not file.is_symlink()
        and file.stat().st_size == row["size"],
        "Wrong file or size: " + file.name,
    )
    with file.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    require(actual == row["sha256"], "SHA-256 mismatch: " + file.name)
    print("Verified", file.name, row["size"], actual, flush=True)
