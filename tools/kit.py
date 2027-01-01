"""Build a deterministic single-file SOC distribution. No private installation paths are enumerated."""

import argparse
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
from pathlib import Path

from ops import bundle
from ops.advisor import PINS, verify_kit
from ops.common import ROOT, check, obj, sha
from ops.quickstart import OFFLINE_MARKER, offline_media

from .release import PREFIX, digest, discover, pack

NOTICES = {
    "SOC-Advisor-0.1.0-sources.zip": "bb86ef40a5be842a69b850d99408020f99b409a50bf759bc3946d6b51b85c13f",
    "Apache-2.0.txt": "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
    "SOC-Advisor-0.1.0-licenses.zip": "baa8f03da227b6e29eee7f9e473117c90118fb656ada5b6f2823711448f24200",
}


def fixed_files(manifest):
    """Only the image archive and the four createrepo_c outputs may be regenerated."""
    fixed, generated, names = {}, set(), set()
    for line in manifest.decode("ascii").splitlines():
        row = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_+@.,/=-]+)", line)
        check(row and row[2] not in names, "Ошибка или повтор записи SHA256SUMS")
        checksum, name = row.groups()
        names.add(name)
        if name in ("images.tar.zst", "host/repodata/repomd.xml"):
            generated.add(name)
        elif name.startswith("host/repodata/"):
            kind = re.fullmatch(r"host/repodata/" + checksum + r"-(primary|filelists|other)\.xml\.zst", name)
            check(kind, "Неожиданный файл host/repodata")
            generated.add(kind[1])
        else:
            fixed[name] = checksum
    check(len(names) == 182 and len(generated) == 5 and len(fixed) == 177, "Неверный состав носителя")
    return fixed


def local_export(offline, expected, source):
    expected = expected.lower()
    check(
        offline is not None and re.fullmatch(r"[a-f0-9]{64}", expected),
        "Проверьте --offline и --offline-sha256",
    )
    base = offline.absolute()
    path = base / "SHA256SUMS"
    check(base.resolve() == base and path.is_file() and not path.is_symlink(), "Проверьте путь носителя")
    manifest = path.read_bytes()
    check(digest(manifest) == expected, "Не совпадает --offline-sha256")
    release = json.loads(source["manifests/release.json"])
    pin = release["offline"]
    reference = (ROOT / "distribution/offline.SHA256SUMS").read_bytes()
    check(pin["files"] == 182 and digest(reference) == pin["sha256sums"], "Повреждена эталонная ведомость")
    check(fixed_files(manifest) == fixed_files(reference), "Изменены обязательные файлы носителя")
    selected = bundle.verify(base)
    check(len(selected) == 182 and path.read_bytes() == manifest, "Ведомость носителя изменилась")
    allowed = {path, *(base / name for name in selected)}
    for file in tuple(allowed):
        allowed.update(parent for parent in file.parents if parent.is_relative_to(base))
    check(
        all(p in allowed and not p.is_symlink() for p in base.rglob("*")),
        "Неожиданный путь в локальном экспорте",
    )
    pin["sha256sums"] = expected
    updated = (json.dumps(release, ensure_ascii=False, indent=2) + "\n").encode()
    return base, manifest, {**source, "manifests/release.json": updated}


def collect(advisor, offline, offline_sha256=None):
    advisor = advisor.absolute()
    verify_kit(advisor)
    source = discover()
    if offline_sha256 is not None:
        base, manifest, source = local_export(offline, offline_sha256, source)
    files = pack(source)
    files.pop("SHA256SUMS")
    pins = {name: digest(data) for name, data in files.items()}
    for name, expected in {**NOTICES, **{n: row[1] for n, row in PINS.items()}}.items():
        path = advisor / name
        check(path.resolve() == path and path.is_file() and sha(path) == expected, "Проверьте " + name)
        files["advisor/" + name] = path
        pins["advisor/" + name] = expected
    if offline is not None:
        if offline_sha256 is None:
            base = offline_media(ROOT, offline)
            manifest = (base / "SHA256SUMS").read_bytes()
            check(
                digest(manifest) == obj(ROOT / "manifests/release.json")["offline"]["sha256sums"],
                "Ведомость носителя изменилась",
            )
        # Bind exact relative names and expected hashes, even if files change while packing.
        for line in manifest.decode("ascii").splitlines():
            expected, name = line.split("  ", 1)
            files["offline/" + name] = base / name
            pins["offline/" + name] = expected
        files["offline/SHA256SUMS"] = manifest
        files[OFFLINE_MARKER] = b"Local installation media only. Do not use network fallback.\n"
        for name in (OFFLINE_MARKER, "offline/SHA256SUMS"):
            pins[name] = digest(files[name])
    sums = "".join(pins[k] + "  " + k + "\n" for k in sorted(pins)).encode("ascii")
    files["SHA256SUMS"] = sums
    pins["SHA256SUMS"] = digest(sums)
    return files, pins


def write_tar(path, files):
    folders = {PREFIX}
    for name in files:
        folder = (Path(PREFIX) / name).parent
        while folder != Path(PREFIX):
            folders.add(folder.as_posix())
            folder = folder.parent
    with tarfile.open(path, "w|", format=tarfile.GNU_FORMAT, bufsize=1024 * 1024) as tar:
        for name in sorted(folders):
            item = tarfile.TarInfo(name)
            item.type = tarfile.DIRTYPE
            item.mode = 0o755
            tar.addfile(item)
        for name, data in sorted(files.items()):
            item = tarfile.TarInfo(PREFIX + "/" + name)
            item.mode = 0o644
            if name.endswith(".sh") and not name.startswith(("advisor/", "offline/")):
                item.mode = 0o755
            with data.open("rb") if isinstance(data, Path) else io.BytesIO(data) as stream:
                item.size = os.fstat(stream.fileno()).st_size if isinstance(data, Path) else len(data)
                tar.addfile(item, stream)


def verify_tar(path, pins):
    remaining = dict(pins)
    with tarfile.open(path, "r|", bufsize=1024 * 1024) as tar:
        for entry in tar:
            if entry.isdir():
                continue
            name = entry.name.removeprefix(PREFIX + "/")
            check(entry.name == PREFIX + "/" + name and entry.isfile() and name in remaining, "Лишний файл")
            if name == "start.sh":
                check(entry.mode == 0o755, "Мастер запуска должен быть исполняемым")
            with contextlib.closing(tar.extractfile(entry)) as stream:
                h = hashlib.sha256()
                while chunk := stream.read(1024 * 1024):
                    h.update(chunk)
            check(h.hexdigest() == remaining.pop(name), "Нарушена целостность " + name)
    check(not remaining, "Неполная поставка")


def build(output, advisor, offline=None, offline_sha256=None):
    output = output.absolute()
    check(output.resolve() == output and not output.is_relative_to(ROOT), "Разместите результат вне проекта")
    output.mkdir(mode=0o750, parents=True, exist_ok=True)
    name = PREFIX + "-CentOS-amd64" + ("-offline" if offline is not None else "") + ".tar"
    target = output / name
    sums = output / (name + ".sha256")
    check(not target.exists() and not sums.exists(), "Выберите новый каталог для сборки")
    files, pins = collect(advisor, offline, offline_sha256)
    size = sum(len(data) if isinstance(data, bytes) else data.stat().st_size for data in files.values())
    check(shutil.disk_usage(output).free > size + 128 * 2**20, "Недостаточно места")
    with tempfile.TemporaryDirectory(dir=output) as work:
        tmp = Path(work) / name
        write_tar(tmp, files)
        verify_tar(tmp, pins)
        code = sha(tmp)
        os.link(tmp, target)
        with sums.open("x", encoding="ascii", newline="\n") as f:
            f.write(code + "  " + name + "\n")
    print(name, code, target.stat().st_size, "bytes", len(files), "files")
    return target


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output", type=Path, required=True, help="новый каталог вне проекта")
    p.add_argument("--advisor", type=Path, required=True, help="образ, модель и лицензии помощника")
    p.add_argument("--offline", type=Path, help="проверенный автономный носитель для локального применения")
    p.add_argument(
        "--offline-sha256", help="доверенная SHA-256 файла SHA256SUMS собственного экспорта --offline"
    )
    args = p.parse_args()
    if args.offline_sha256 is not None and args.offline is None:
        p.error("--offline-sha256 требует --offline")
    build(args.output, args.advisor, args.offline, args.offline_sha256)


if __name__ == "__main__":
    main()
