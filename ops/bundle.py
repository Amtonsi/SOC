"""Offline kit integrity checks use only the Python standard library on the target host."""

import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def seal(base):
    base = Path(base).resolve(strict=True)
    lines = []
    for p in sorted(base.rglob("*")):
        if p.is_symlink():
            raise ValueError("Запрещены ссылки")
        if p.is_file() and p != base / "SHA256SUMS":
            name = p.relative_to(base).as_posix()
            if not re.fullmatch("[a-zA-Z0-9_+@.,/=-]+", name):
                raise ValueError("Имя " + name)
            lines.append(digest(p) + "  " + name + "\n")
    (base / "SHA256SUMS").write_text("".join(lines), encoding="utf8", newline="\n")
    print("Записано контрольных сумм", len(lines), "· SHA256SUMS", digest(base / "SHA256SUMS"))


def verify(base, part="all"):
    base = Path(base).resolve(strict=True)
    manifest = base / "SHA256SUMS"
    if manifest.is_symlink():
        raise ValueError("Файл сумм должен быть обычным файлом")
    selected = set()
    for row in manifest.read_text().splitlines():
        m = re.fullmatch(r"([a-f0-9]{64})  ([a-zA-Z0-9_+@.,/=-]+)", row)
        if not m:
            raise ValueError("Формат SHA256SUMS")
        h, k = m.groups()
        if part != "all" and not k.startswith(part + "/"):
            continue
        p = base / k
        if k in selected or p.resolve() != p or not p.is_relative_to(base) or not p.is_file() or digest(p) != h:
            raise ValueError("Нарушена целостность " + k)
        selected.add(k)
    root = base if part == "all" else base / part
    if not selected or selected != {
        p.relative_to(base).as_posix() for p in root.rglob("*") if p.is_file() and p != manifest
    }:
        raise ValueError("Состав носителя не совпадает с манифестом")
    print("Комплект проверен", len(selected), flush=True)
    return selected


def load(base, root):
    base = Path(base).resolve(strict=True)
    selected = verify(base)
    if "images.tar.zst" not in selected:
        raise ValueError("Нет images.tar.zst")
    with subprocess.Popen(
        ["zstd", "--decompress", "-q", "-c", base / "images.tar.zst"], stdout=subprocess.PIPE
    ) as z:
        try:
            subprocess.run(["docker", "image", "load", "--quiet"], stdin=z.stdout, check=True)
        finally:
            z.stdout.close()
        if z.wait():
            raise ValueError("Повреждён архив образов")
    wheels = Path(root) / "build/wheels"
    wheels.mkdir(mode=0o700, parents=True, exist_ok=True)
    if wheels.resolve() != wheels:
        raise ValueError("Некорректный путь wheels")
    files = list((base / "wheels").glob("*.whl"))
    if not files:
        raise ValueError("Нет локальных зависимостей")
    for f in files:
        dest = wheels / f.name
        if dest.is_symlink():
            raise ValueError("Недопустимая ссылка")
        if not dest.is_file() or digest(dest) != digest(f):
            shutil.copyfile(f, dest)


def export(target, host, wheels, agents):
    from tools.images import load as images
    from tools.images import main, tag

    p = Path(target).resolve()
    if p.exists() or p.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("Нужен новый внешний каталог")
    p.mkdir(mode=0o700)
    main("verify")
    tags = [tag(i) for i in images().values()]
    with subprocess.Popen(
        ["docker", "image", "save", "--platform", "linux/amd64", *tags], stdout=subprocess.PIPE
    ) as image:
        try:
            subprocess.run(
                ["zstd", "-T2", "-3", "-q", "-o", p / "images.tar.zst"], stdin=image.stdout, check=True
            )
        finally:
            image.stdout.close()
        if image.wait():
            raise ValueError("Не удалось выгрузить образы")
    for name, src in [("host", host), ("wheels", wheels), ("agents", agents)]:
        shutil.copytree(src, p / name, symlinks=True)
    seal(p)
    verify(p)


if __name__ == "__main__":
    if len(sys.argv) < 3 or sys.argv[1] not in ("verify", "seal"):
        sys.exit(2)
    if sys.argv[1] == "verify":
        verify(*sys.argv[2:])
    else:
        seal(sys.argv[2])
