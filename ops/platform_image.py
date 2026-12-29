"""Exact Docker build inputs and read-only verification of /app, including cached images."""

import hashlib
import io
import re
import subprocess as sp
import tarfile
import tempfile

from .common import check, run, sha


def payload(root):
    files = [
        root / name
        for name in (
            "VERSION",
            "requirements.lock",
            "tools/__init__.py",
            "tools/windows.py",
            "manifests/windows-agents.json",
            "manifests/linux-agents.json",
        )
    ]
    for directory in ("soc", "agents/windows", "agents/linux"):
        base = root / directory
        check(base.is_dir() and base.resolve() == base, "Неверный каталог образа " + directory)
        for path in base.rglob("*"):
            if "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            check(not path.is_symlink(), "Ссылка в каталоге приложения")
            if not path.is_dir():
                files.append(path)
    result = {}
    # Host path comparisons can fold case. Match CentOS ordering in release and QA tools.
    for path in sorted(files, key=lambda entry: entry.relative_to(root).parts):
        name = path.relative_to(root).as_posix()
        check(path.is_file() and path.resolve() == path, "Ошибка файла образа " + name)
        result[name] = sha(path)
    return result


def build_archive(stream, root, expected):
    """Send bytes, not a directory snapshot. Releases may have identical file sizes and mtimes."""
    wheels = root / "build/wheels"
    check(wheels.is_dir() and wheels.resolve() == wheels, "Каталог пакетов для сборки недоступен")
    with tarfile.open(fileobj=stream, mode="w") as context:
        folder = tarfile.TarInfo("build/wheels")
        folder.type = tarfile.DIRTYPE
        folder.mode = 0o755
        context.addfile(folder)
        for name in [
            "Dockerfile",
            *expected,
            *sorted(p.relative_to(root).as_posix() for p in wheels.glob("*.whl")),
        ]:
            path = root / name
            check(path.is_file() and path.resolve() == path, "Недопустимый вход сборки " + name)
            data = path.read_bytes()
            if name in expected:
                check(
                    hashlib.sha256(data).hexdigest() == expected[name], "Файл изменён во время сборки " + name
                )
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            entry.mode = 0o755 if path.suffix == ".sh" else 0o644
            context.addfile(entry, io.BytesIO(data))


def build_from_archive(cmd, root, expected):
    # Anonymous temporary file bounds memory and leaves no previous staging tree in the context.
    with tempfile.TemporaryFile() as stream:
        build_archive(stream, root, expected)
        stream.seek(0)
        result = sp.run([*cmd, "-"], stdin=stream, cwd=root)
        check(result.returncode == 0, "Ошибка сборки образа SOC")


def verify_archive(stream, expected):
    """Read an archive from docker cp. Never extract container-controlled paths onto the host."""
    seen = set()
    with tarfile.open(fileobj=stream, mode="r|") as archive:
        for entry in archive:
            if entry.isdir():
                continue
            name = entry.name.removeprefix("./")
            check(
                entry.isfile() and name in expected and name not in seen, "Лишний или повторный файл в /app"
            )
            with archive.extractfile(entry) as fp:
                digest = hashlib.file_digest(fp, "sha256").hexdigest()
            check(digest == expected[name], "Контрольная сумма не совпала в /app/" + name)
            seen.add(name)
    missing = sorted(expected.keys() - seen)
    check(not missing, "Нет файлов в /app " + ", ".join(missing[:3]))


def verify_container(container, expected):
    check(re.fullmatch(r"[a-f0-9]{12,64}", container), "Не удалось определить ID контейнера")
    with tempfile.TemporaryFile() as stream:
        result = sp.run(["docker", "cp", container + ":/app/.", "-"], stdout=stream, timeout=90)
        check(result.returncode == 0, "Не удалось получить файлы /app")
        stream.seek(0)
        verify_archive(stream, expected)


def verify_image(image, expected):
    """Check contents before modifying the installation. Do not start the temporary container."""
    check(image and re.fullmatch(r"sha256:[a-f0-9]{64}", image), "Не найден локальный образ SOC")
    cid = run(
        "docker",
        "create",
        "--pull=never",
        "--network",
        "none",
        "--entrypoint",
        "/bin/true",
        image,
        capture=True,
    )
    check(re.fullmatch(r"[a-f0-9]{64}", cid), "Не удалось определить контрольный контейнер")
    try:
        verify_container(cid, expected)
    finally:
        run("docker", "rm", cid, quiet=True)
    print("Проверены файлы образа SOC", len(expected))


def verify_active(root, rows):
    expected = payload(root)
    for service in ("soc", "worker", "receiver"):
        cid = rows.get(service, {}).get("ID")
        check(cid, "Нет контейнера приложения " + service)
        verify_container(cid, expected)
    print("Проверены файлы /app в soc, worker, receiver", len(expected))
