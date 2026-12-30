"""Check one previously authenticated advisor image archive without loading or extracting it."""

import argparse
import gzip
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile

from pins import BASE, PIN, require

TAG = "soc/advisor:" + PIN["version"]
ENTRYPOINT = ["python", "-E", "-s", "-B", "-u", "/opt/advisor/server.py"]
APP = {
    "app.js",
    "reader.js",
    "casebook.js",
    "index.html",
    "icon.svg",
    "style.css",
    "models.lock.json",
    "pins.py",
    "engine.py",
    "policy.py",
    "connection.py",
    "capacity.py",
    "cards.py",
    "server.py",
    "examples/site.json",
    "examples/card.csv",
    "examples/events.csv",
}
LIMIT = 192 * 1024 * 1024


def safe(name):
    p = PurePosixPath(name)
    require(not p.is_absolute() and ".." not in p.parts and "\\" not in name, "Unexpected archive path")
    return p.as_posix()


def fetch(archive, name, bound):
    member = archive.getmember(name)
    require(member.isfile() and 0 < member.size <= bound, "Unexpected member")
    with archive.extractfile(member) as src:
        b = src.read(bound + 1)
    require(len(b) == member.size, "Truncated member")
    return b


def decoded(data):
    if data.startswith(b"\x1f\x8b"):
        source = gzip.GzipFile(fileobj=io.BytesIO(data))
    elif data.startswith(b"\x28\xb5\x2f\xfd"):
        try:
            from compression import zstd
        except ImportError:
            raise ValueError("Use Python 3.14 for zstd-compressed layers") from None
        source = zstd.ZstdFile(io.BytesIO(data))
    else:
        return data
    with source:
        raw = source.read(LIMIT + 1)
    require(0 < len(raw) <= LIMIT, "Layer too large")
    return raw


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def inspect_image(file, image_id, checksum=None):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id), "Provide the trusted image ID")
    require(file.resolve() == file and file.is_file() and 0 < file.stat().st_size < 450000000, "Image path")
    seen = set()
    executable = False
    with file.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(checksum is None or actual == checksum, "Archive digest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:*") as ar:
            members = set()
            for item in ar:
                k = safe(item.name)
                require(k not in members and (item.isdir() or item.isfile()), "Unexpected member")
                members.add(k)
            manifest = json.loads(fetch(ar, "manifest.json", 256 * 1024))
            require(len(manifest) == 1 and manifest[0]["RepoTags"] == [TAG], "Image tag")
            ref = manifest[0]
            cfg = fetch(ar, ref["Config"], 4 * 1024 * 1024)
            require(digest(cfg) == image_id, "Image digest")
            value = json.loads(cfg)
            image = value["config"]
            require(
                value["architecture"] == "amd64"
                and value["os"] == "linux"
                and image["User"] == "11010:11010"
                and image["Entrypoint"] == ENTRYPOINT
                and not image.get("ExposedPorts")
                and image["WorkingDir"] == "/opt/advisor",
                "Image settings",
            )
            layers = ref["Layers"]
            ids = value["rootfs"]["diff_ids"]
            require(0 < len(layers) == len(ids) <= 32, "Image layer count")
            for path, want in zip(layers, ids, strict=True):
                raw = decoded(fetch(ar, path, LIMIT))
                require(digest(raw) == want, "Layer digest")
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                    for member in tar:
                        p = safe(member.name)
                        require(
                            not p.lower().endswith(".gguf")
                            and not p.startswith(("opt/model/", "opt/soc/", "etc/soc/", "var/lib/soc/")),
                            "Model or private directory found in archive",
                        )
                        if p == "opt/cpu/llama-completion":
                            require(member.isfile() and member.size and not executable, "Decoder")
                            executable = True
                        if not p.startswith("opt/advisor/"):
                            continue
                        if member.isdir():
                            require(p == "opt/advisor/examples", "Unexpected application directory")
                            continue
                        relative = p.removeprefix("opt/advisor/")
                        require(
                            relative in APP and relative not in seen and member.isfile(),
                            "Unexpected application file",
                        )
                        src = BASE / relative
                        require(
                            src.resolve() == src and fetch(tar, member.name, 1024**2) == src.read_bytes(),
                            "Application source differs",
                        )
                        seen.add(relative)
    require(seen == APP and executable, "Missing application files")
    return dict(
        tag=TAG, imageId=image_id, sha256=actual, bytes=file.stat().st_size, layers=len(layers), files=len(seen)
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--id", required=True)
    cli.add_argument("--sha256")
    args = cli.parse_args()
    print(json.dumps(inspect_image(args.archive.absolute(), args.id, args.sha256)))
