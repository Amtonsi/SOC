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


def runtime_reference():
    file = BASE / "cpu.lock.json"
    require(file.resolve() == file and file.is_file() and file.stat().st_size <= 32768, "CPU reference")
    value = json.loads(file.read_bytes())
    require(
        value["base"] == "sha256:979e616872f487315bfcbf0363702aec93e81d3caa74ffd134082fa0e0631c68"
        and len(value["diff_ids"]) == 4 and len(value["cpu"]) == 39, "Base version"
    )
    return value


def check_component(archive, member, name, expected, seen):
    require(name in expected and name not in seen, "Unexpected CPU component")
    record = expected[name]
    if "link" in record:
        require(member.issym() and member.linkname == record["link"], "Component link differs")
    else:
        require(member.isfile() and member.size == record["size"] <= LIMIT, "Component length")
        with archive.extractfile(member) as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == record["sha256"], "CPU file differs")
        if name == "llama-completion":
            require(member.mode & 0o111 == 0o111, "Missing execute permission")
    seen.add(name)


def descriptor_path(descriptor):
    value = descriptor.get("digest")
    require(
        isinstance(value, str) and re.fullmatch("sha256:[0-9a-f]{64}", value)
        and type(descriptor.get("size")) is int and descriptor["size"] > 0, "Bad OCI descriptor"
    )
    return "blobs/sha256/" + value[7:]


def check_blob(data, descriptor):
    require(len(data) == descriptor["size"] and digest(data) == descriptor["digest"], "OCI blob differs")


def check_identity(archive, files, image_id, ref, config):
    """Check the direct single-platform OCI manifest or a classic configuration ID."""
    config_id = digest(config)
    if "index.json" not in files:
        require(image_id == config_id, "Image digest")
        return None, []
    index = json.loads(fetch(archive, "index.json", 256 * 1024))
    require(index["schemaVersion"] == 2 and len(index["manifests"]) == 1, "Expected a single image")
    root = index["manifests"][0]
    require(
        root["mediaType"] in (
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json",
        ), "Expected a single-platform manifest",
    )
    path = descriptor_path(root)
    require(image_id in (root["digest"], config_id), "Wrong manifest or configuration digest")
    raw = fetch(archive, path, 512 * 1024)
    check_blob(raw, root)
    manifest = json.loads(raw)
    require(manifest["schemaVersion"] == 2 and manifest.get("mediaType", root["mediaType"]) == root["mediaType"],
            "Manifest format")
    require(ref["Config"] == descriptor_path(manifest["config"]), "Configuration path differs")
    check_blob(config, manifest["config"])
    layers = manifest["layers"]
    require(ref["Layers"] == [descriptor_path(x) for x in layers], "Layer list differs")
    allowed_files = {
        "oci-layout", "repositories", "index.json", "manifest.json", path, ref["Config"], *ref["Layers"]
    }
    require(files <= allowed_files, "Unexpected file alongside OCI image")
    return root["digest"], layers


def inspect_image(file, image_id, checksum=None):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", image_id), "Provide the trusted image ID")
    require(file.resolve() == file and file.is_file() and 0 < file.stat().st_size < 450000000, "Image path")
    seen = set()
    cpu = set()
    ref_cpu = runtime_reference()
    with file.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(checksum is None or actual == checksum, "Archive digest")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r:*") as ar:
            members = set()
            files = set()
            for item in ar:
                k = safe(item.name)
                require(k not in members and (item.isdir() or item.isfile()), "Unexpected member")
                members.add(k)
                if item.isfile():
                    files.add(k)
            manifest = json.loads(fetch(ar, "manifest.json", 256 * 1024))
            require(len(manifest) == 1 and manifest[0]["RepoTags"] == [TAG], "Image tag")
            ref = manifest[0]
            cfg = fetch(ar, ref["Config"], 4 * 1024 * 1024)
            manifest_id, descriptors = check_identity(ar, files, image_id, ref, cfg)
            value = json.loads(cfg)
            image = value["config"]
            require(
                value["architecture"] == "amd64"
                and value["os"] == "linux"
                and image["User"] == "11010:11010"
                and image["Entrypoint"] == ENTRYPOINT
                and not any(image.get(k) for k in ("ExposedPorts", "Volumes", "Healthcheck", "OnBuild", "Cmd"))
                and image["WorkingDir"] == "/opt/advisor",
                "Image settings",
            )
            layers = ref["Layers"]
            ids = value["rootfs"]["diff_ids"]
            require(0 < len(layers) == len(ids) <= 32, "Image layer count")
            prefix = ref_cpu["diff_ids"]
            require(ids[:len(prefix)] == prefix, "Unexpected base layers")
            for i, (path, want) in enumerate(zip(layers, ids, strict=True)):
                data = fetch(ar, path, LIMIT)
                if descriptors:
                    check_blob(data, descriptors[i])
                raw = decoded(data)
                require(digest(raw) == want, "Layer digest")
                if i < len(prefix):
                    continue
                with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
                    for member in tar:
                        p = safe(member.name)
                        require(
                            not p.lower().endswith(".gguf")
                            and not p.startswith(("opt/model/", "opt/soc/", "etc/soc/", "var/lib/soc/")),
                            "Model or private directory found in archive",
                        )
                        if member.isdir():
                            require(p in {
                                "opt", "opt/cpu", "opt/cpu/doc", "opt/cpu/doc/gcc-12-base",
                                "opt/advisor", "opt/advisor/examples",
                            }, "Unexpected directory")
                            continue
                        if p.startswith("opt/cpu/"):
                            check_component(tar, member, p.removeprefix("opt/cpu/"), ref_cpu["cpu"], cpu)
                            continue
                        require(p.startswith("opt/advisor/"), "Unexpected file outside application")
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
    require(seen == APP and cpu == set(ref_cpu["cpu"]), "Missing application files")
    return dict(
        tag=TAG, imageId=image_id, sha256=actual, bytes=file.stat().st_size, layers=len(layers), files=len(seen),
        cpu=len(cpu), baseLayers=len(prefix), configId=digest(cfg), manifestId=manifest_id
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("archive", type=Path)
    cli.add_argument("--id", required=True)
    cli.add_argument("--sha256")
    args = cli.parse_args()
    print(json.dumps(inspect_image(args.archive.absolute(), args.id, args.sha256)))
