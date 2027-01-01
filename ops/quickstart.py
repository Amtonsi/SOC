"""First boot of the complete SOC kit on a dedicated CentOS Stream 10 host."""

import argparse
import getpass
import ipaddress
import os
import sys
import tempfile
from pathlib import Path

from . import advisor, bundle
from .common import CERT, HOME, KEYS, ROOT, VERSION, check, dump, obj, run, sha, state
from .deployment import check_syslog_ports
from .inputs import PROFILES, check_site, interfaces, network, resources, template
from .provision import gen, validate_secrets

OFFLINE_MARKER = "OFFLINE-ONLY"


def access_list(text):
    """Allow a single station without CIDR. Never infer a wider network."""
    result = []
    for item in text.split(","):
        entry = network(item.strip())
        check(
            not (entry.is_loopback or entry.is_multicast or entry.network_address.is_unspecified),
            "Нужны адреса рабочих мест или сетей",
        )
        if str(entry) not in result:
            result.append(str(entry))
    check(len(result) <= 128, "Слишком много сетей")
    return result


def ssh_hint(connection, available):
    try:
        client, _, server, _ = connection.split()
        if server in available and "/" not in client:
            return server, access_list(client)[0]
    except ValueError:
        pass
    return next(iter(available)) if len(available) == 1 else "", ""


def prompt(label, default, validate):
    while True:
        value = input(label + (f" [{default}]" if default else "") + " > ").strip() or default
        try:
            return validate(value)
        except ValueError:
            print("Проверьте адрес IPv4 или сеть в формате CIDR. Весь интернет открывать нельзя.")


def wizard():
    addresses = {ip: dev for ip, dev in interfaces().items() if not dev.startswith(("br-", "docker", "veth"))}
    check(addresses, "Задайте статический IPv4 на интерфейсе сервера")
    server, peer = ssh_hint(os.environ.get("SSH_CONNECTION", ""), addresses)

    def local(value):
        check(value in addresses, "Нет такого адреса сервера")
        return str(ipaddress.IPv4Address(value))

    print("Адреса сервера  " + "   ".join(f"{ip} ({dev})" for ip, dev in addresses.items()))
    ip = prompt("IPv4 сервера", server, local)
    print("Введите отдельный IPv4 или сеть CIDR. Несколько значений разделите запятыми.")
    admins = prompt("Кому разрешён вход в портал", peer, access_list)
    sources = prompt("Откуда принимать события и подключения АРМ", "", access_list)
    c = template()
    c.update(
        profile="minimal",
        admin_ip=ip,
        source_ip=ip,
        fqdn=ip,
        admin_networks=admins,
        source_networks=sources,
        expected_eps=PROFILES["minimal"][-1],
        timezone=timezone(),
    )
    return c


def timezone():
    base = Path("/usr/share/zoneinfo")
    try:
        return str(Path("/etc/localtime").resolve(strict=True).relative_to(base))
    except (OSError, ValueError):
        return "UTC"


def portal_password():
    check(sys.stdin.isatty(), "Для скрытого ввода пароля нужен терминал")
    print("Пароль администратора SOC · 14–64 байта, оба регистра, цифра и специальный символ")
    while True:
        value = getpass.getpass("Новый пароль > ")
        try:
            validate_secrets({"portal": value})
        except ValueError:
            print("Пароль не соответствует требованиям.")
            continue
        if value == getpass.getpass("Повторите пароль > "):
            return value
        print("Значения различаются.")


def offline_media(root, explicit):
    path = explicit or root / "offline"
    if explicit is None and not path.exists() and not path.is_symlink():
        check(not (root / OFFLINE_MARKER).exists(), "В автономной поставке отсутствует offline")
        return None
    path = path.absolute()
    pin = obj(root / "manifests/release.json")["offline"]
    manifest = path / "SHA256SUMS"
    check(
        path.resolve() == path
        and manifest.is_file()
        and not manifest.is_symlink()
        and sha(manifest) == pin["sha256sums"],
        "Проверьте SHA256SUMS автономной поставки",
    )
    check(len(bundle.verify(path)) == pin["files"], "Не совпадает состав носителя")
    return path


def download_agents(directory):
    """Stage only the four pinned downloads. Never fall back to an unverified installer."""
    dest = directory / "agents"
    dest.mkdir(mode=0o700)
    linux = obj(ROOT / "manifests/linux-agents.json")[0]
    sources = [linux] + [
        row
        for row in obj(ROOT / "manifests/windows-agents.json")
        if row["name"] in ("wazuh-agent-4.13.1-1.msi", "wazuh-agent-4.14.12-1.msi")
    ]
    sources.append(
        {
            "name": "GPG-KEY-WAZUH",
            "url": "https://packages.wazuh.com/key/GPG-KEY-WAZUH",
            "sha256": linux["key_sha256"],
        }
    )
    check(len({item["name"] for item in sources}) == 4, "Проверьте манифесты агентов Wazuh")
    for item in sources:
        p = dest / item["name"]
        check(p.parent == dest and item["url"].startswith("https://packages.wazuh.com/"), "Источники агентов")
        run(
            "curl",
            "--fail",
            "--proto",
            "=https",
            "--silent",
            "--show-error",
            "--retry",
            "2",
            "--max-time",
            "300",
            "--max-filesize",
            "268435456",
            "--output",
            p,
            item["url"],
        )
        check(sha(p) == item["sha256"], "Неверная контрольная сумма " + item["name"])


def summary(c, offline):
    print()
    print("SOC", VERSION, "· CentOS Stream 10 · единый проект Docker Compose")
    print("Портал     ", url(c), "   Учётная запись", c["admin"])
    print("Вход       ", ", ".join(c["admin_networks"]))
    print("Источники  ", ", ".join(c["source_networks"]))
    print(
        "Приём      ",
        c["source_ip"],
        "· Syslog",
        c["ports"]["syslog_udp"],
        "и 514" if c["onboarding"]["port_514"] else "",
        "· Wazuh",
        c["ports"]["agent"],
        c["ports"]["enroll"],
    )
    print(
        "Профиль    ",
        c["profile"],
        "·",
        c["timezone"],
        "·",
        c["data"],
        "· хранение",
        c["retention_days"],
        "дн.",
    )
    print("Помощник    Qwen3.5 0.8B · локально, без сети, изменения вносит оператор")
    print("Подготовка  Docker, firewalld, сертификаты, запуск служб и проверка готовности")
    print(
        "Поставка   ",
        "без сети" if offline else "СЕТЕВАЯ · RPM, образы, Python и агенты будут загружены из интернета",
    )


def url(c):
    port = c["ports"]["https"]
    return "https://" + c["fqdn"] + (f":{port}" if port != 443 else "") + "/"


def show_access(c, active):
    print()
    print("Портал SOC  ", url(c))
    print("Вход        ", c["admin"])
    print("Публичный УЦ", CERT / "edge-ca.pem", "· SHA-256 файла", sha(CERT / "edge-ca.pem"))
    if active and advisor.healthy(0):
        print("Откройте «Помощник» в портале или карточке инцидента. Рекомендации применяются вручную.")
    elif active:
        print("Помощник пока недоступен. Проверьте готовность службы с помощью ./healthcheck.sh.")
    print("Проверка    ./healthcheck.sh")


def first_start(args, install, parser):
    kit = args.advisor_media or ROOT / "advisor"
    check(kit.is_dir(), "Для быстрого запуска нужен комплект SOC с каталогом advisor и моделью")
    advisor.verify_kit(kit)
    offline = offline_media(ROOT, args.media)
    pending = HOME / "pending.json"
    if pending.is_file():
        check(not args.config, "Продолжите запуск без --config, параметры уже сохранены")
        print("Продолжение установки из сохранённых параметров")
        c = obj(pending)
    else:
        check(not HOME.exists() or not any(HOME.iterdir()), "Проверьте существующую установку в " + str(HOME))
        c = obj(args.config) if args.config else wizard()
    check_site(c)
    check_syslog_ports(c, c if pending.is_file() else None)
    check(not c["syslog_routes"], "Для настроенных вручную маршрутов используйте install.sh --assets")
    check(c["auth"] == "local", "Для LDAPS используйте install.sh")
    if resources()[1] < PROFILES[c["profile"]][1] + 1536:
        print("Внимание. Для помощника предусмотрите ещё 1536 МиБ сверх базового профиля.")
    summary(c, offline)
    if args.preview:
        print("Предпросмотр. Установка и изменение настроек не выполнялись.")
        return
    check(input("Подготовить сервер и запустить SOC? Введите ДА > ").strip() == "ДА", "Запуск отменён")
    initial = {}
    if not (KEYS / "portal").is_file() and not (HOME / "initialized").exists():
        initial["portal"] = portal_password()
    if not (KEYS / "zadmin").is_file():
        initial["zadmin"] = gen()
    validate_secrets(initial)
    print("1/3 · Подготовка CentOS и Docker")
    run(ROOT / "bootstrap-host.sh", "--yes", *(["--offline", offline] if offline else []))
    print("2/3 · Развёртывание SOC и локального помощника")
    with tempfile.TemporaryDirectory(dir="/run", prefix="soc-setup-") as tmp:
        config = Path(tmp) / "site.json"
        config.write_text(dump(c), encoding="utf8")
        cli = ["install", "--config", str(config), "--advisor-media", str(kit), "--yes"]
        staging = None
        if offline:
            cli += ["--media", str(offline)]
        else:
            staging = Path(tmp)
            download_agents(staging)
        install(parser().parse_args(cli), initial_secrets=initial, initial_agents=staging)
    print("3/3 · Службы проверены. Пароль Zabbix доступен root в", KEYS / "zadmin")
    show_access(c, advisor.enabled())


def start(args):
    from .cli import parser
    from .deployment import install

    prior = state()
    if prior.get("ready"):
        check(
            not (args.media or args.config or args.advisor_media),
            "Для изменений используйте configure.sh или update.sh",
        )
        check(prior["version"] == VERSION, "Обнаружена другая версия. Подтвердите обновление через update.sh")
        install(parser().parse_args(["install"] + (["--preview"] if args.preview else [])))
        if not args.preview:
            show_access(prior["config"], advisor.enabled())
        return
    first_start(args, install, parser)


def main():
    command = argparse.ArgumentParser(description="SOC " + VERSION + " · быстрая настройка и запуск")
    command.add_argument("--media", type=Path, help="автономный носитель, по умолчанию ./offline")
    command.add_argument("--advisor-media", type=Path, help="образ и модель, по умолчанию ./advisor")
    command.add_argument("--config", type=Path, help="файл параметров вместо интерактивного опроса")
    command.add_argument(
        "--preview", action="store_true", help="проверка комплекта и параметров без установки"
    )
    args = command.parse_args()
    os.umask(0o077)
    try:
        import fcntl

        check(os.geteuid() == 0, "Выполните sudo ./start.sh")
        release = Path("/etc/centos-release")
        check(
            os.uname().machine == "x86_64"
            and release.is_file()
            and "Stream release 10" in release.read_text(),
            "Поддерживается выделенный сервер CentOS Stream 10 x86_64",
        )
        check(HOME == Path("/etc/soc") and HOME.resolve() == HOME, "Быстрый запуск использует /etc/soc")
        with open("/run/soc-deployment.lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            start(args)
        return 0
    except (EOFError, KeyboardInterrupt):
        print("Запуск прерван", file=sys.stderr)
        return 130
    except BlockingIOError:
        print("Уже выполняется операция обслуживания SOC", file=sys.stderr)
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, ImportError) as exc:
        detail = str(exc)[:460] if type(exc) in (RuntimeError, ValueError) else type(exc).__name__
        print("SOC ·", detail, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(line_buffering=True)
    sys.exit(main())
