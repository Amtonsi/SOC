"""Check offline release assets. Optionally copy only Compose and one model, without running Docker."""

import argparse
import json
import re
import shutil
import sys
from pathlib import Path

from image_audit import inspect_image
from pins import BASE, PIN, require, verify


def prepare(media, output=None, audit=False):
    require(media.is_dir() and media.resolve() == media, "Use the real media directory")
    manifest = BASE / "image.lock.json"
    require(manifest.resolve() == manifest and manifest.is_file() and manifest.stat().st_size < 4096, "Image lock")
    lock = json.loads(manifest.read_bytes())
    version = PIN["version"]
    require(
        set(lock) == {"tag", "platform", "image", "imageId", "configId", "compose"}
        and lock["tag"] == "soc/advisor:" + version
        and lock["platform"] == "linux/amd64"
        and re.fullmatch("sha256:[a-f0-9]{64}", lock["imageId"])
        and re.fullmatch("sha256:[a-f0-9]{64}", lock["configId"])
        and lock["image"]["name"] == f"SOC-Advisor-{version}-linux-amd64.tar.gz"
        and lock["compose"]["name"] == "compose.yaml"
        and re.fullmatch(r"[A-Za-z0-9_.-]+[.]gguf", PIN["model"]["name"]),
        "Incorrect release metadata",
    )
    image = media / lock["image"]["name"]
    model = media / PIN["model"]["name"]
    compose = BASE / "compose.yaml"
    verify(image, lock["image"])
    verify(model, PIN["model"])
    verify(compose, lock["compose"])
    if audit:
        info = inspect_image(image, lock["imageId"], lock["image"]["sha256"])
        require(info["configId"] == lock["configId"], "Configuration digest differs")
    if output is not None:
        require(
            output.resolve() == output
            and output.parent.is_dir()
            and not output.exists()
            and not output.is_symlink()
            and not output.is_relative_to(BASE)
            and not output.is_relative_to(media),
            "Choose a new directory outside the media and source directories",
        )
        require(shutil.disk_usage(output.parent).free > model.stat().st_size + 64 * 1024**2, "Insufficient space")
        output.mkdir(mode=0o700)
        (output / "model").mkdir()
        (output / "model").chmod(0o755)
        for src, dst, info in (
            (model, output / "model" / model.name, PIN["model"]),
            (compose, output / "compose.yaml", lock["compose"]),
        ):
            with src.open("rb") as source, dst.open("xb") as target:
                shutil.copyfileobj(source, target, 1024 * 1024)
            if sys.platform != "win32":
                dst.chmod(0o444)
            verify(dst, info)
    return lock["imageId"]


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("media", type=Path, help="Directory with the Docker archive and the GGUF")
    cli.add_argument("--prepare", type=Path, help="New runtime directory for the checked files")
    cli.add_argument("--audit", action="store_true", help="Also read the layers. Use Python 3.14 for zstd.")
    args = cli.parse_args()
    try:
        print(prepare(args.media.absolute(), args.prepare.absolute() if args.prepare else None, args.audit))
    except (KeyError, ValueError, TypeError, OSError) as exc:
        sys.exit(f"Verification failed: {exc}")
