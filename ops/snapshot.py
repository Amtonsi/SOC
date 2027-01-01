"""Offline backup and same-version bare node recovery.

The media contains secrets and personal data. Always use a protected, encrypted destination.
No automatic deletion of old backups or of restored predecessor directories.
"""

import io
import os
import re
import secrets
import shutil
import tarfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

from . import advisor
from .checks import (
    changes,
    code_id,
    fingerprints,
    health,
    host_checks,
    readiness,
    validate,
)
from .common import (
    CFG,
    HOME,
    ROOT,
    VERSION,
    audit,
    check,
    dc,
    directory_ok,
    dump,
    now,
    obj,
    run,
    save,
    sha,
    state,
)
from .deployment import confirm, image_for, start_all
from .inputs import check_site
from .provision import firewall, render_compose


def timestamp():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def admit(info):
    if info.isdir() or info.isfile() or info.islnk():
        return info
    if info.issym():
        raise ValueError("Ссылка в резервируемых данных " + info.name)
    # Sockets and named pipes are re-created by the service that owns them.
    if info.isfifo():
        return None
    raise ValueError("Специальный файл в данных " + info.name)


def private(path):
    check(
        path.is_absolute()
        and path.resolve() == path
        and not path.is_relative_to(ROOT)
        and not path.is_relative_to(HOME),
        "Путь резервной копии",
    )
    if not path.exists():
        path.mkdir(mode=0o700, parents=True)
    st = path.stat()
    check(
        path.is_dir() and st.st_uid == 0 and st.st_mode & 0o077 == 0,
        "Нужен отдельный каталог root с правами 0700",
    )


def backup(out, prior, auto=False):
    c = prior["config"]
    check(c == obj(CFG / "site.json"), "Сначала примените настройки")
    check(not changes(prior["files"], fingerprints()), "Перед созданием копии завершите настройку")
    data = Path(c["data"])
    check(directory_ok(str(data)) and not out.is_relative_to(data), "Назначение не должно включаться в копию")
    private(out)
    label = timestamp() + "-" + secrets.token_hex(3)
    dest = out / ("soc-" + label + ".tar.gz")
    tmp = dest.with_suffix(".part")
    estimate = int(run("du", "-sb", data, capture=True).split()[0])
    check(shutil.disk_usage(out).free >= estimate + 256 * 2**20, "Недостаточно места для резервирования")
    audit("backup.start", file=dest.name, auto=auto)
    started = time.time()
    try:
        dc("stop", "-t", "90")
        check(
            not dc("ps", "--status", "running", "--quiet", capture=True),
            "Службы должны быть штатно остановлены",
        )
        with tarfile.open(tmp, "x:gz", format=tarfile.PAX_FORMAT, compresslevel=1) as arc:
            payload = dump(
                dict(
                    version=prior["version"],
                    format=1,
                    image=prior["image"],
                    advisor=prior.get("advisor", False),
                    data=str(data),
                    home=str(HOME),
                    created=now(),
                    size=estimate,
                    deployment=prior["deployment"],
                )
            ).encode()
            info = tarfile.TarInfo("snapshot.json")
            info.mode = 0o600
            info.size = len(payload)
            arc.addfile(info, io.BytesIO(payload))
            arc.add(HOME, "settings", filter=admit)
            arc.add(data, "storage", filter=admit)
        tmp.chmod(0o600)
        with tmp.open("rb") as f:
            os.fsync(f.fileno())
        os.replace(tmp, dest)
    finally:
        dc("start")
        tmp.unlink(missing_ok=True)
    digest = sha(dest)
    save(dest.with_suffix(".gz.sha256"), digest + "  " + dest.name + "\n")
    if auto:
        readiness(c, 360, started, worker_version=prior["version"])
    else:
        health(c, 360, started)
    record = dict(
        at=now(),
        bytes=dest.stat().st_size,
        sha256=digest,
        version=prior["version"],
        seconds=round(time.time() - started, 1),
    )
    audit("backup.ok", **record)
    save(data / "status/backup.json", dump(record), 0o644, 11000, 11000)
    print("Резервная копия", dest, "SHA-256", digest)
    return dest


def safe_parts(name):
    parts = PurePosixPath(name).parts
    if not parts or parts[0] not in ("storage", "settings") or ".." in parts or "\\" in name or "\x00" in name:
        raise ValueError("Недопустимый путь в копии")
    return parts


def read_info(arc):
    import json

    m = arc.next()
    check(
        m is not None and m.name == "snapshot.json" and m.isfile() and m.size <= 32768, "Формат резервной копии"
    )
    meta = json.load(arc.extractfile(m))
    check(meta["format"] == 1 and meta["home"] == str(HOME) and directory_ok(meta["data"]), "Назначение копии")
    check(meta["version"] == VERSION and meta["deployment"] == code_id(), "Требуется исходная версия комплекта")
    return meta


def unpack(arc, stages):
    dirs = []
    files = set()
    for m in arc:
        if m.name == "snapshot.json":
            continue
        parts = safe_parts(m.name)
        dst = stages[parts[0]].joinpath(*parts[1:])
        check(dst.resolve() == dst and m.name not in files, "Повтор или ссылка")
        if m.isdir():
            dst.mkdir(mode=0o700, parents=True, exist_ok=True)
            dirs.append((dst, m))
        elif m.islnk():
            target = safe_parts(m.linkname)
            check(target[0] == parts[0] and m.linkname in files, "Ссылка за пределы копии")
            os.link(stages[target[0]].joinpath(*target[1:]), dst)
        elif m.isfile():
            with dst.open("xb") as f:
                shutil.copyfileobj(arc.extractfile(m), f, 1 << 20)
            os.chown(dst, m.uid, m.gid)
            dst.chmod(m.mode & 0o777)
            os.utime(dst, (m.mtime, m.mtime))
        else:
            raise ValueError("Недопустимый объект в архиве")
        files.add(m.name)
    for d, m in reversed(dirs):
        os.chown(d, m.uid, m.gid)
        d.chmod(m.mode & 0o1777)
        os.utime(d, (m.mtime, m.mtime))
    check(
        {"settings/installed.json", "settings/config/site.json", "storage/pg/PG_VERSION"} <= files,
        "Неполная копия",
    )


def restore(args):
    host_checks()
    src = args.archive
    check(
        src.resolve() == src
        and src.is_file()
        and re.fullmatch("[a-f0-9]{64}", args.sha256)
        and sha(src) == args.sha256,
        "Проверьте SHA-256 резервной копии",
    )
    check(
        src.stat().st_uid == 0 and src.stat().st_mode & 0o077 == 0,
        "Копия должна принадлежать root. Установите режим 0600",
    )
    prior = state()
    with tarfile.open(src, "r:gz") as arc:
        meta = read_info(arc)
        active, media = advisor.plan(args, None, meta.get("advisor", False))
        data = Path(meta["data"])
        check(
            not src.is_relative_to(data) and not src.is_relative_to(HOME), "Вынесите копию из каталогов данных"
        )
        occupied = HOME.exists() and any(HOME.iterdir()) or data.exists() and any(data.iterdir())
        check(
            not occupied or prior.get("ready") and prior["config"]["data"] == str(data),
            "Неожиданная структура назначения",
        )
        targets = {"settings": HOME, "storage": data}
        check(
            not any(p.is_mount() for p in targets.values()),
            "Разместите хранилище в подкаталоге точки монтирования для атомарного переименования",
        )
        print("Восстановление", meta["created"], "·", data, "· текущие каталоги будут сохранены рядом")
        confirm(args, "Остановить службы и восстановить состояние")
        advisor.prepare(media)
        image = image_for(args)
        check(image == meta["image"], "Иной исходный код приложения. Возьмите сборку резервной копии")
        tag = timestamp() + "-" + secrets.token_hex(3)
        stages = {k: v.with_name("." + v.name + "-stage-" + tag) for k, v in targets.items()}
        for path in stages.values():
            path.mkdir(mode=0o700, parents=True)
        check(
            shutil.disk_usage(data.parent).free > meta["size"] + 512 * 2**20,
            "Не хватает места на восстановление",
        )
        unpack(arc, stages)
    c = obj(stages["settings"] / "config/site.json")
    restored = obj(stages["settings"] / "installed.json")
    check(c == restored["config"] and c["data"] == meta["data"] and restored["ready"], "Копия не завершена")
    check_site(c)
    check(restored.get("advisor", False) == meta.get("advisor", False), "Неверное состояние помощника в копии")
    if active != restored.get("advisor", False):
        render_compose(c, image, active, stages["settings"])
        restored["advisor"] = active
        save(stages["settings"] / "installed.json", dump(restored))
    saved = {}
    if prior:
        # Include the optional service even if a previous disable was interrupted after rendering.
        dc("--profile", "advisor", "down", "-t", "90")
    swapped = []
    try:
        for name, path in targets.items():
            if path.exists():
                prev = path.with_name(path.name + "-before-" + tag)
                path.rename(prev)
                saved[name] = prev
            stages[name].rename(path)
            swapped.append(name)
        check(not changes(restored["files"], fingerprints()), "Содержимое конфигурации расходится с журналом")
        firewall(c)
        validate(c)
        dc("up", "-d", "--wait", "--wait-timeout", "300", "db")
        dc(
            "exec",
            "-T",
            "db",
            "psql",
            "-U",
            "pgmaint",
            "-d",
            "soc",
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            "DELETE FROM web_session",
        )
        started = time.time()
        start_all()
        health(c, 420, started)
    except BaseException:
        if "settings" in swapped:
            dc("--profile", "advisor", "down", "-t", "75", required=False)
        for name, path in reversed(list(targets.items())):
            if name in swapped:
                path.rename(stages[name])
            if name in saved:
                saved[name].rename(path)
        if prior:
            firewall(prior["config"])
            start_all()
            health(prior["config"], 420)
        raise
    audit("restore.ok", source_sha=args.sha256, rollback=[str(p) for p in saved.values()], advisor=active)
    save(
        data / "status/backup.json",
        dump({"at": meta["created"], "sha256": args.sha256, "restored_at": now()}),
        0o644,
        11000,
        11000,
    )
    print("Проверено восстановление. Прежние каталоги", list(map(str, saved.values())))


def expired(c):
    root = Path(c["data"]) / "wlogs"
    for folder, prefix, days in [
        ("alerts", "ossec-alerts", c["retention_days"]),
        ("archives", "ossec-archive", c["raw_days"]),
    ]:
        boundary = datetime.now(timezone.utc) - timedelta(days=days + 1)
        for p in (root / folder).glob("????/???/*"):
            if not re.fullmatch(prefix + r"-\d\d\.(log|json)(?:\.gz|\.sum)", p.name):
                continue
            if p.resolve() != p or not p.is_file() or p.stat().st_nlink != 1:
                continue
            if p.stat().st_mtime >= boundary.timestamp():
                continue
            try:
                day = datetime.strptime(
                    p.parent.parent.name + "/" + p.parent.name + "/" + p.name.split(".")[0][-2:], "%Y/%b/%d"
                ).date()
            except ValueError:
                continue
            if day < boundary.date():
                yield p


def prune(args, c):
    items = list(expired(c))
    size = sum(p.stat().st_size for p in items)
    print("Завершённые архивы сверх срока", len(items), "· байт", size)
    for p in items:
        print(p)
    if not args.apply or not items:
        return
    confirm(args, "Удалить архивы за пределами срока")
    allowed = set(items)
    total = 0
    for p in expired(c):
        if p in allowed:
            p.unlink()
            total += 1
    audit("storage.prune", removed=total)
