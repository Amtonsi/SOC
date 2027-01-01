"""Optional, offline SOC Advisor. Keep its media outside both snapshot trees."""

import os
import shutil
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from tools.images import image_id

from .common import HOME, check, dc, mkdir, obj, run, sha
from .inputs import PROFILES, resources

BASE = HOME.with_name(HOME.name + "-advisor")
TAG = "soc/advisor:0.1.0"
# Docker reports the manifest ID with containerd and the config ID with the classic store.
IMAGE_IDS = {
    "sha256:7448dd1d178f6307007f52b45997142b2740355f9a36f16bb4f188bbf4139fa6",
    "sha256:cd89974a5e537076968088d21e02c8fc77ce0ee002e7eb35e84cce7a13adffad",
}
ARCHIVE = "SOC-Advisor-0.1.0-linux-amd64.tar.gz"
MODEL = "Qwen3.5-0.8B-Q8_0.gguf"
PINS = {
    ARCHIVE: (60225928, "f5b95599d48be47e2fab76820de43be42d80c3b895744250274fc906016d7713"),
    MODEL: (811843840, "0ad885ffd4bb022fc4f0d33a3308fa108ef8613159d3b3a67e23abca056b7a6c"),
}
PORTAL = {
    "environment": {"SOC_ADVISOR_ENABLED": "1"},
    "group_add": ["11010"],
    "volumes": ["${SOC_HOME}-advisor/run:/run/advisor:ro,z"],
}


def enabled():
    path = HOME / "compose.env"
    return path.is_file() and "COMPOSE_PROFILES=advisor" in path.read_text().splitlines()


def verify_file(path, name):
    size, digest = PINS[name]
    check(
        path.resolve() == path and path.is_file() and path.stat().st_size == size and sha(path) == digest,
        "Помощник SOC · проверьте размер и SHA-256 файла " + name,
    )


def verify_kit(media: Path):
    for name in PINS:
        verify_file(media.absolute() / name, name)


def plan(args, c, current, *, fresh=False):
    """Read-only preflight, also used by --preview. Never opt in an upgrade by discovery."""
    media = args.advisor_media
    if fresh and args.media and not media and not args.no_advisor:
        sibling = args.media.absolute().parent / "advisor"
        if args.media.name == "offline" and any((sibling / n).exists() for n in PINS):
            media = sibling
    active = not args.no_advisor and (bool(media) or current)
    print("Помощник SOC ·", "локально, без сети, изменения вручную" if active else "выключен")
    if active:
        if c and resources()[1] < PROFILES[c["profile"]][1] + 1536:
            print("Внимание. Для помощника рекомендуется ещё 1536 МиБ сверх минимума профиля.")
        if media:
            media = media.absolute()
            verify_kit(media)
            check(image_id(TAG) in IMAGE_IDS | {None}, "Помощник SOC · тег занят другим образом")
        else:
            validate_media()
    return active, media


@contextmanager
def staged(source, name):
    # Only consume a private, rechecked copy, even if the transfer medium changes after preview.
    with tempfile.TemporaryDirectory(dir=BASE) as directory:
        tmp = Path(directory) / name
        origin = source / name
        check(origin.is_file() and not origin.is_symlink(), "Помощник SOC · проверьте носитель")
        with origin.open("rb") as stream, tmp.open("xb") as target:
            remaining = PINS[name][0]
            while chunk := stream.read(min(1024 * 1024, remaining + 1)):
                remaining -= len(chunk)
                check(remaining >= 0, "Помощник SOC · изменился размер " + name)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        verify_file(tmp, name)
        yield tmp


def prepare(media):
    if not media:
        return
    check(
        BASE.resolve() == BASE
        and (not BASE.exists() or {p.name for p in BASE.iterdir()} <= {"run", "model"}),
        "Посторонние файлы в каталоге помощника SOC",
    )
    mkdir(BASE)
    mkdir(BASE / "run", 0o750, 11010, 11010)
    mkdir(BASE / "model", 0o750, 0, 11010)
    model = BASE / "model" / MODEL
    check(not model.is_symlink(), "Ссылка вместо модели")
    existing = image_id(TAG)
    check(existing in IMAGE_IDS | {None}, "Помощник SOC · тег занят другим образом")
    required = (0 if model.exists() else PINS[MODEL][0]) + (0 if existing else PINS[ARCHIVE][0])
    check(shutil.disk_usage(BASE).free >= required + 64 * 2**20, "Недостаточно места для помощника SOC")
    if model.exists():
        verify_file(model, MODEL)
    else:
        with staged(media, MODEL) as tmp:
            tmp.chmod(0o440)
            os.chown(tmp, 0, 11010)
            os.replace(tmp, model)
    if not existing:
        with staged(media, ARCHIVE) as tmp:
            run("docker", "image", "load", "--quiet", "--input", tmp, quiet=True)
    check(image_id(TAG) in IMAGE_IDS, "Помощник SOC · неверный Image ID")


def validate_media():
    check(image_id(TAG) in IMAGE_IDS, "Помощник SOC · проверьте образ или укажите --advisor-media")
    model = BASE / "model" / MODEL
    verify_file(model, MODEL)
    check(
        {p.name for p in model.parent.iterdir()} == {MODEL}
        and {p.name for p in (BASE / "run").iterdir()} <= {"advisor.sock"},
        "Посторонние файлы в подключаемых каталогах помощника SOC",
    )
    for path, mode, uid, gid in (
        (BASE, 0o700, 0, 0),
        (model.parent, 0o750, 0, 11010),
        (model, 0o440, 0, 11010),
        (BASE / "run", 0o750, 11010, 11010),
    ):
        s = path.lstat()
        check(
            path.resolve() == path and (stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid) == (mode, uid, gid),
            "Помощник SOC · проверьте владельцев и права",
        )
    sock = BASE / "run/advisor.sock"
    if os.path.lexists(sock):
        s = sock.lstat()
        check(
            stat.S_ISSOCK(s.st_mode)
            and (stat.S_IMODE(s.st_mode), s.st_uid, s.st_gid) == (0o660, 11010, 11010),
            "Помощник SOC · проверьте сокет",
        )


def validate():
    services = obj(HOME / "networks.json")["services"]
    check("advisor" not in services, "Помощник SOC · запрещена подмена контейнера в networks.json")
    soc = services.get("soc", {})
    actual = {k: soc[k] for k in PORTAL if k in soc}
    check(actual == (PORTAL if enabled() else {}), "Помощник SOC · проверьте подключение портала")
    if enabled():
        validate_media()


def reconcile(active):
    if active:
        if image_id(TAG) not in IMAGE_IDS:
            print("Помощник SOC · неверный Image ID. Основные службы продолжают работу.")
            return
        if dc("up", "-d", "--no-deps", "--pull", "never", "advisor", required=False, quiet=True):
            print("Помощник SOC · ошибка запуска. Основные службы продолжают работу.")
    else:
        # Explicit profile also finds the old container after rewriting compose.env.
        dc("--profile", "advisor", "rm", "--stop", "--force", "advisor")
        check(
            not dc("--profile", "advisor", "ps", "--all", "--quiet", "advisor", capture=True),
            "Помощник SOC · контейнер остался после отключения",
        )


def healthy(wait):
    """Read only the public catalog through the portal's mount and unprivileged UID."""
    until = time.monotonic() + min(30, wait)
    probe = "import asyncio; from soc.advisor import fetch_catalog; asyncio.run(fetch_catalog())"
    flags = (
        "{{.Image}} {{.HostConfig.NetworkMode}} {{.HostConfig.LogConfig.Type}} {{.Config.User}} "
        "{{.HostConfig.ReadonlyRootfs}} {{.HostConfig.Privileged}} {{.HostConfig.RestartPolicy.Name}}"
    )
    while True:
        cid = dc("ps", "--quiet", "advisor", capture=True, quiet=True, required=False)
        if cid:
            actual = run("docker", "inspect", "-f", flags, cid, capture=True, quiet=True, required=False)
            image, _, confinement = actual.partition(" ")
            if image not in IMAGE_IDS or confinement != "none none 11010:11010 true false unless-stopped":
                return False
            if not dc("exec", "-T", "soc", "python", "-c", probe, required=False, quiet=True):
                return True
        if time.monotonic() >= until:
            return False
        time.sleep(2)
