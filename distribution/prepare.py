"""Prepare the pinned SOC payload on a connected staging host or verify the original media offline."""

import argparse
import hashlib
import json
import platform
import re
import shutil
import subprocess
import sys
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OFFLINE = "53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7"
VMTOOLS = "345aa62e6ddbb1d46c5794991821d43f554a07725d2ef35b731a3623b033e88e"
CATEGORIES = {"agents": 4, "host": 3, "host/rpms": 145, "host/repodata": 4, "wheels": 25, ".": 1}


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check(p, expected):
    if p.is_symlink() or not p.is_file() or p.resolve() != p or digest(p) != expected:
        raise ValueError(f"Проверка файла не пройдена {p}")


def catalog(name="offline"):
    p = HERE / (name + ".SHA256SUMS")
    check(p, {"offline": OFFLINE, "vmtools": VMTOOLS}[name])
    files = {}
    for row in p.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9_+@.,/=-]+)", row)
        if not match:
            raise ValueError("Неверная запись в ведомости")
        s, key = match.groups()
        if ".." in key.split("/") or Path(key).as_posix() != key or key in files:
            raise ValueError(f"Недопустимое имя {key}")
        files[key] = s
    return files


def inventory(folder):
    files = set()
    for file in folder.rglob("*"):
        if file.is_symlink() or file.resolve() != file:
            raise ValueError(f"Ссылка {file}")
        if not file.is_dir():
            if not file.is_file():
                raise ValueError(f"Необычный объект {file}")
            files.add(file.relative_to(folder).as_posix())
    return files


def compare(folder, files):
    actual = inventory(folder)
    if actual != set(files):
        raise ValueError("Изменён состав комплекта " + repr(sorted(actual ^ set(files))[:10]))
    for name, s in files.items():
        check(folder / name, s)
    print("Проверено файлов", len(actual), flush=True)


def verify(folder, name):
    files = catalog(name)
    files["SHA256SUMS"] = OFFLINE if name == "offline" else VMTOOLS
    compare(folder.expanduser().resolve(strict=True), files)


def inputs(files):
    selected = {
        n: s for n, s in files.items() if not n.startswith("host/repodata/") and n != "images.tar.zst"
    }
    for n in ("docker-nevra.txt", "docker.fpr"):
        check(HERE / n, selected["host/" + n])
    urls = {
        "agents/GPG-KEY-WAZUH": "https://packages.wazuh.com/key/GPG-KEY-WAZUH",
        "host/docker.asc": "https://download.docker.com/linux/centos/gpg",
    }
    for source in ("windows-agents.json", "linux-agents.json"):
        for row in json.loads((ROOT / "manifests" / source).read_bytes()):
            key = "agents/" + row["name"]
            if key in selected:
                if selected[key] != row["sha256"] or not row["url"].startswith(
                    "https://packages.wazuh.com/4.x/"
                ):
                    raise ValueError(f"Не совпадает манифест {source}")
                urls[key] = row["url"]
    if len(urls) != 5 or len(selected) != 177:
        raise ValueError("Ошибка исходных манифестов")
    return selected, urls


def fetch(url, dest, expected):
    with urllib.request.urlopen(url, timeout=90) as stream:
        if urllib.parse.urlsplit(stream.url).scheme != "https":
            raise ValueError("Требуется HTTPS")
        with dest.open("xb") as f:
            shutil.copyfileobj(stream, f)
    check(dest, expected)


def run(*cmd):
    subprocess.run(cmd, check=True, cwd=ROOT)


def stage(src, dest, files, urls):
    target = dest.expanduser().absolute()
    if target.resolve() != target or target.is_relative_to(ROOT):
        raise ValueError("Укажите новый каталог вне репозитория без ссылок")
    if src is not None:
        src = src.expanduser().resolve(strict=True)
        if target.is_relative_to(src):
            raise ValueError("Нужен отдельный каталог назначения")
    elif sys.platform != "linux" or platform.machine() != "x86_64" or sys.version_info[:2] != (3, 12):
        raise ValueError("Для загрузки нужен хост Linux x86_64 с Python 3.12")
    target.mkdir(parents=True, mode=0o700, exist_ok=False)
    for part in ["agents", "host/rpms", "wheels"]:
        (target / part).mkdir(parents=True)
    if src:
        # A verified local mirror may also contain unrelated packages. Copy only the allowlist.
        for name, expected in files.items():
            check(src / name, expected)
            shutil.copyfile(src / name, target / name)
    else:
        for name, url in urls.items():
            fetch(url, target / name, files[name])
        for name in ("docker-nevra.txt", "docker.fpr"):
            shutil.copyfile(HERE / name, target / "host" / name)
        run(
            sys.executable,
            "-m",
            "pip",
            "download",
            "--disable-pip-version-check",
            "--require-hashes",
            "--only-binary=:all:",
            "--no-deps",
            "--dest",
            target / "wheels",
            "-r",
            ROOT / "requirements.lock",
        )
        rpms = [Path(k).stem for k in files if k.startswith("host/rpms/")]
        run("dnf", "download", "--destdir", target / "host/rpms", *rpms)
    compare(target, files)
    return target


def main():
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--plan", action="store_true", help="Сверить списки. Сеть не используется")
    g.add_argument("--verify", type=Path, metavar="OFFLINE", help="Сверить исходный носитель")
    g.add_argument("--verify-vmtools", type=Path, metavar="TOOLS")
    g.add_argument("--online", type=Path, metavar="STAGE", help="Получить файлы на машине подготовки")
    g.add_argument("--mirror", type=Path, metavar="SOURCE", help="Использовать локальный каталог")
    p.add_argument("--stage", type=Path, help="Новая папка для --mirror")
    p.add_argument("--export", type=Path, help="Сформировать новый автономный комплект")
    a = p.parse_args()
    if bool(a.mirror) != bool(a.stage) or (a.export and not (a.online or a.mirror)):
        p.error("Для --mirror укажите --stage. Экспорт доступен с --online или --mirror")
    if a.verify:
        return verify(a.verify, "offline")
    if a.verify_vmtools:
        return verify(a.verify_vmtools, "vmtools")
    files = catalog()
    if Counter(Path(k).parent.as_posix() for k in files) != CATEGORIES or len(catalog("vmtools")) != 9:
        raise ValueError("Неожиданный состав")
    selected, urls = inputs(files)
    if a.plan:
        print(
            "SOC 0.1.7 · 177 исходных файлов, 4 метаданных DNF, 1 архив образов и 9 отдельных RPM VMware Tools"
        )
        return
    target = stage(a.mirror, a.stage or a.online, selected, urls)
    if a.export:
        out = a.export.expanduser().absolute()
        if out.exists() or out.is_relative_to(target) or out.is_relative_to(ROOT) or out.resolve() != out:
            raise ValueError("Укажите отдельный новый каталог экспорта")
        run("createrepo_c", "--compress-type", "zstd", target / "host")
        if a.online:
            run(sys.executable, "-B", "-m", "tools.images", "pull")
        run(sys.executable, "-B", "-m", "tools.images", "verify")
        run(
            "bash",
            ROOT / "bundle.sh",
            "--output",
            out,
            "--host",
            target / "host",
            "--wheels",
            target / "wheels",
            "--agents",
            target / "agents",
        )
        run(sys.executable, "-B", "-m", "ops.bundle", "verify", out)
        print("SHA-256 новой ведомости", digest(out / "SHA256SUMS"))


if __name__ == "__main__":
    main()
