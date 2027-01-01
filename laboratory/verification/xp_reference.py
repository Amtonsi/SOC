"""Prepare or compare the 24 stock Wazuh 4.14.12 files used by the offline XP check."""

import os
from pathlib import Path
import stat
import sys

from tools.windows import XP_LIMIT, xp_files

ROOT = Path(__file__).resolve().parents[2]


def inspect_path(path, directory=False):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError
    if directory:
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError
    elif not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError
    return info


def local_path(value):
    path = Path(value).absolute()
    if os.fspath(path).startswith(("//", "\\\\")):
        raise ValueError
    if os.name == "nt":
        import ctypes

        if ctypes.windll.kernel32.GetDriveTypeW(path.anchor) not in (2, 3, 5, 6):
            raise ValueError
        if any(":" in part for part in path.parts[1:]):
            raise ValueError
    # Check each ancestor before collapsing '..' or expanding Windows short names.
    for parent in reversed(path.parents):
        inspect_path(parent, directory=True)
    return path.parent.resolve(strict=True) / path.name


def read_file(path, limit):
    info = inspect_path(path)
    if info.st_size > limit:
        raise ValueError
    with path.open("rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError
        return stream.read(limit + 1)


def compare(folder, files):
    inspect_path(folder, directory=True)
    if {entry.name for entry in folder.iterdir()} != files.keys():
        raise ValueError
    for name, expected in files.items():
        if read_file(folder / name, len(expected)) != expected:
            raise ValueError


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3 or args[0] not in ("prepare", "check"):
        print("Usage: xp_reference prepare SOURCE DEST | check SOURCE INSTALLED", file=sys.stderr)
        return 2
    action, source, target = args
    try:
        files = xp_files(read_file(local_path(source), XP_LIMIT))
        if len(files) != 24:
            raise ValueError
        folder = local_path(target)
        if action == "prepare":
            if folder.is_relative_to(ROOT):
                raise ValueError
            folder.mkdir(mode=0o700)
            inspect_path(folder, directory=True)
            files = {"group-" + name: data for name, data in files.items()}
            for name, data in files.items():
                with (folder / name).open("xb") as stream:
                    stream.write(data)
        compare(folder, files)
    except (OSError, ValueError, RuntimeError):
        print("XP", action, "FAIL", file=sys.stderr)
        return 1
    print("XP", action, "PASS files=24")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
