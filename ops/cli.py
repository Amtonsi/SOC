"""SOC service commands. Invoke the shell entry points as root on the dedicated host."""

import argparse
import fcntl
import os
import sys
from pathlib import Path

from .checks import changes, fingerprints, health, setup, validate
from .common import (
    HOME,
    VERSION,
    audit,
    check,
    dump,
    installed,
    state,
)
from .deployment import configure, install
from .inputs import preflight


def parser():
    p = argparse.ArgumentParser(description="SOC " + VERSION + " · обслуживание выделенного узла")
    sub = p.add_subparsers(dest="action", required=True)
    for cmd in (
        "install",
        "configure",
        "update",
        "healthcheck",
        "verify",
        "backup",
        "restore",
        "agents",
        "rotate",
        "prune",
        "bundle",
    ):
        a = sub.add_parser(cmd, prog="./" + cmd + ".sh")
        if cmd in ("install", "configure", "update", "restore", "rotate", "prune"):
            a.add_argument("--yes", action="store_true", help="подтвердить заранее проверенные параметры")
        if cmd in ("install", "configure", "update", "restore"):
            advisor = a.add_mutually_exclusive_group()
            advisor.add_argument(
                "--advisor-media", type=Path, help="включить помощника из каталога с образом и моделью"
            )
            advisor.add_argument(
                "--no-advisor", action="store_true", help="отключить помощника, сохранив модель и образ"
            )
        if cmd in ("install", "configure", "update"):
            a.add_argument("--config", type=Path, help="site.json")
            a.add_argument("--preview", action="store_true", help="проверка параметров без применения")
        if cmd in ("install", "rotate"):
            a.add_argument("--secrets-file", type=Path, help="внешний JSON root:root 0600")
        if cmd == "install":
            a.add_argument("--assets", type=Path, help="начальный реестр JSON")
        if cmd in ("update", "configure"):
            a.add_argument("--apply", action="store_true", help="применить изменения из каталога сервера")
            a.add_argument(
                "--renew-tls", action="store_true", help="перевыпустить локальные конечные сертификаты"
            )
        if cmd in ("install", "update", "restore"):
            a.add_argument(
                "--offline",
                action="store_true",
                help="использовать предварительно загруженные образы и зависимости",
            )
            a.add_argument("--media", type=Path, help="автономный комплект, например /opt/offline")
        if cmd in ("backup", "update", "rotate"):
            a.add_argument("--backup-dir", type=Path, default=Path("/var/backups/soc"))
        if cmd == "restore":
            a.add_argument("archive", type=Path)
            a.add_argument("--sha256", required=True, help="SHA-256 из независимого журнала резервирования")
        if cmd == "healthcheck":
            a.add_argument("--wait", type=int, default=120)
        if cmd == "rotate":
            a.add_argument(
                "--scope",
                choices=("registration", "database", "indexer", "zabbix", "manager", "all"),
                default="registration",
            )
        if cmd == "bundle":
            for opt in ("output", "host", "wheels", "agents"):
                a.add_argument("--" + opt, required=True, type=Path)
        if cmd == "prune":
            a.add_argument(
                "--apply", action="store_true", help="удалить только перечисленные завершённые архивы"
            )
    return p


def main(args):
    action = args.action
    if action == "bundle":
        from .bundle import export

        return export(args.output, args.host, args.wheels, args.agents)
    if action == "install":
        return install(args)
    if action in ("configure", "update"):
        return configure(args, action == "update")
    preflight()
    if action == "restore":
        from .snapshot import restore

        return restore(args)
    c = installed()
    if action == "backup":
        from .snapshot import backup

        return backup(args.backup_dir, state())
    if action == "prune":
        from .snapshot import prune

        return prune(args, c)
    if action == "rotate":
        from .rotation import rotate

        return rotate(args, c)
    if action == "agents":
        return setup("agents")
    different = changes(state()["files"], fingerprints())
    if action == "healthcheck":
        check(0 <= args.wait <= 1800, "Неверный таймаут")
        check(not different, "Изменены файлы. Проверьте и примените параметры " + ", ".join(different))
        health(c, wait=args.wait, require_advisor=True)
    elif action == "verify":
        from tools.images import main as images

        images("verify")
        validate(c)
        print("Изменения с последнего применения", dump(different))
    else:
        raise ValueError("Неизвестная команда")


def entry():
    sys.stdout.reconfigure(line_buffering=True)
    os.umask(0o077)
    args = parser().parse_args()
    try:
        check(os.geteuid() == 0, "Требуются права root")
        # Serialize upgrades, snapshots and secret changes. Advisory lock is automatically released on exit.
        with open("/run/soc-deployment.lock", "a") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            main(args)
    except KeyboardInterrupt:
        print("Операция прервана", file=sys.stderr)
        return 130
    except Exception as ex:
        # Suppress arbitrary external values, network payloads and credential errors.
        if isinstance(ex, (ValueError, RuntimeError)) and type(ex) in (ValueError, RuntimeError):
            print("SOC ·", str(ex)[:460], file=sys.stderr)
        else:
            print("SOC ·", type(ex).__name__, getattr(ex, "filename", "") or "", file=sys.stderr)
        if (
            HOME.exists()
            and HOME.is_dir()
            and not HOME.is_symlink()
            and HOME.parent == Path("/etc")
            and (HOME / "deploy.jsonl").exists()
        ):
            audit(args.action + ".failed", reason=type(ex).__name__)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(entry())
