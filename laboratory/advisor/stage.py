"""Make a fresh, minimal build context and an independent read-only model volume."""

import argparse
import shutil
from pathlib import Path

from pins import BASE, PIN, require, verify

SOURCES = (
    "Dockerfile",
    "cpu_build.py",
    "pins.py",
    "models.lock.json",
    "app.js",
    "reader.js",
    "casebook.js",
    "index.html",
    "icon.svg",
    "style.css",
    "engine.py",
    "policy.py",
    "connection.py",
    "capacity.py",
    "cards.py",
    "server.py",
    "examples/site.json",
    "examples/card.csv",
    "examples/events.csv",
)


def copy(source, target):
    require(source.is_file() and source.resolve() == source and not source.is_symlink(), "Unexpected file")
    with source.open("rb") as src, target.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    target.chmod(0o444)


def stage(src, root):
    require(
        root.resolve() == root
        and src.resolve() == src
        and not root.exists()
        and not root.is_relative_to(BASE)
        and not root.is_relative_to(src),
        "Use a fresh external directory",
    )
    require(shutil.disk_usage(root.parent).free > 2_147_483_648, "Reserve 2 GiB for staging")
    runtime = [PIN["cpu_linux"], *PIN["linux_deps"]]
    for item in [*runtime, PIN["model"]]:
        verify(src / item["name"], item)
    root.mkdir(mode=0o700)
    build = root / "build"
    for d in (build, build / "examples", build / "media", root / "model"):
        d.mkdir()
        d.chmod(0o755)
    for name in SOURCES:
        copy(BASE / name, build / name)
    for item in runtime:
        copy(src / item["name"], build / "media" / item["name"])
    model = PIN["model"]
    copy(src / model["name"], root / "model" / model["name"])
    verify(root / "model" / model["name"], model)
    for name in ("compose.yaml", "build.sh"):
        copy(BASE / name, root / name)
    print("Staged", len(SOURCES), "source files. See README.md for the offline start procedure.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("media", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage(args.media.absolute(), args.output.absolute())
