"""Check the six local ten-minute trial inputs for the current release before publication.

Run from the repository root with python -B -m laboratory.verification.check_run DIRECTORY.
This checks consistency. Authenticating the originals requires independently sealed hashes.
"""

from datetime import datetime
import json
import os
from pathlib import Path
import stat
import sys
from uuid import UUID

from . import performance
from .matrix import RELEASE


def regular(path, directory=False):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise OSError
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise OSError
    return info


def read_sources(directory):
    # Inspect each component before descending, including Windows junctions.
    if os.fspath(directory).startswith(("//", "\\\\")):
        raise OSError
    root = Path(os.path.abspath(directory))
    if os.name == "nt":
        import ctypes

        if root.drive.startswith("\\\\") or ctypes.windll.kernel32.GetDriveTypeW(root.anchor) not in (2, 3, 5, 6):
            raise OSError
    for parent in reversed(root.parents):
        regular(parent, directory=True)
    regular(root, directory=True)
    sources = {}
    for name in performance.SOURCES:
        path = root / name
        info = regular(path)
        with path.open("rb") as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise OSError
            sources[name] = stream.read()
    return sources


def unique(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def invalid_constant(_):
    raise ValueError


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)


def check_metadata(sources):
    """Check fields that are deliberately omitted from the public numeric projection."""
    metrics = decode(sources["metrics.json"])
    first = decode(sources["index-final.json"])
    second = decode(sources["index-after-reboot.json"])
    repeat = decode(sources["repeat-exports.json"])
    minutes = performance.MINUTES
    events = minutes * performance.PER_MINUTE
    if not (
        type(metrics["minutes"]) is int and metrics["minutes"] == minutes
        and metrics["release"] == repeat["release"] == RELEASE
        and UUID(metrics["before"]) != UUID(metrics["after"])
        and first["outside_scope"] == second["outside_scope"] == 0
        and first["total"]["received"] == events
        and performance.digest(metrics["id_sha256"]) and metrics["id_sha256"] == first["total"]["id_sha256"]
        and datetime.fromisoformat(first["finished"]) < datetime.fromisoformat(second["finished"])
        and repeat["after_logout"] == 401 and repeat["identical"] == minutes and repeat["events"] == events
        and len(repeat["series"]) == minutes
        and all(row["events"] == performance.PER_MINUTE for row in repeat["series"])
        and len({row["sha256"] for row in repeat["series"]}) == minutes
    ):
        raise ValueError
    rows = [decode(line) for line in sources["minutes.jsonl"].splitlines()]
    if len(rows) != minutes or len({row["subject"] for row in rows}) != minutes:
        raise ValueError
    for line in sources["resources.jsonl"].splitlines():
        decode(line)


def check(directory):
    sources = read_sources(directory)
    check_metadata(sources)
    data = performance.extract(sources.__getitem__, RELEASE)
    board = performance.summarize(data, RELEASE)
    repeated = sum(row["repeat_exported"] for row in data["minutes"])
    return (
        f"SERIES PASS files={len(sources)} minutes={len(board['series'])} frames={board['frames']} "
        f"events={board['counts']['sent']} csv={len(data['minutes'])} repeated_events={repeated} "
        f"eps={board['measured_eps']:.3f} samples={board['resource']['samples']}"
    )


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or not args[0] or args[0].startswith("-"):
        help_only = args in (["-h"], ["--help"])
        print("python -B -m laboratory.verification.check_run DIRECTORY", file=sys.stdout if help_only else sys.stderr)
        return 0 if help_only else 2
    try:
        result = check(args[0])
    except OSError:
        print("SERIES FAIL local files required", file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
        # Parsing errors can include private paths, source fields, or event fragments.
        print("SERIES FAIL invalid or inconsistent data", file=sys.stderr)
        return 1
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
