"""Installation and configuration of one dedicated node. Never initialize over existing data."""

import socket
import stat
import time

from . import advisor
from .bundle import load as load_media
from .checks import (
    changes,
    code_id,
    complete,
    components,
    fingerprints,
    health,
    host_checks,
    prepare_updates,
    setup,
    validate,
)
from .common import (
    CERT,
    CFG,
    HOME,
    KEYS,
    ROOT,
    SERVICES,
    VERSION,
    audit,
    build,
    check,
    dc,
    dump,
    obj,
    release_image,
    save,
    state,
)
from .inputs import check_site, preflight, wizard
from .provision import (
    agent_media,
    certificates,
    credentials,
    firewall,
    gen,
    imports,
    initial,
    keys,
    render,
    render_compose,
    validate_secrets,
    xp_group,
)


def supplied(path):
    if not path:
        return {}
    s = path.lstat()
    check(
        stat.S_ISREG(s.st_mode)
        and s.st_uid == 0
        and s.st_mode & 0o077 == 0
        and not path.resolve().is_relative_to(ROOT),
        "Секреты принимаются из отдельного обычного файла root с правами 0600",
    )
    v = obj(path)
    check(isinstance(v, dict) and all(isinstance(x, str) for x in v.values()), "Неверный файл секретов")
    return v


def confirm(args, caption):
    if not args.yes:
        check(input(caption + " · введите ДА > ").strip() == "ДА", "Действие отменено")


def preview(c):
    # Use only public allowlisted fields. File paths, webhook URLs, LDAP names and passwords are never printed.
    view = {
        k: c[k]
        for k in (
            "profile",
            "admin_ip",
            "source_ip",
            "fqdn",
            "ports",
            "data",
            "admin_networks",
            "source_networks",
            "timezone",
            "expected_eps",
            "retention_days",
            "raw_days",
            "max_lag",
            "queue_mb",
            "queue_records",
            "admin",
            "zabbix_login",
            "sites",
            "auth",
            "sources",
            "xp_agents",
            "onboarding",
            "online_feeds",
            "tls_clients",
        )
    }
    view.update(
        webhooks=len(c["notifications"]),
        routes=len(c["syslog_routes"]),
        udp_buffer="Лимит net.core.rmem_max при необходимости повысится до 4194304 байт",
        tls="импорт" if "cert" in c["tls_import"] else "локальный УЦ",
    )
    print("SOC", VERSION, "· один узел · режим наблюдения")
    print(dump(view))


def check_syslog_ports(config, previous=None):
    """Test new listeners locally before backup, stopping services or changing the firewall."""

    def endpoints(c):
        if not c:
            return set()
        ports = c["ports"]
        values = {("udp", ports["syslog_udp"]), ("tcp", ports["syslog_tcp"]), ("tcp", ports["syslog_tls"])}
        if c.get("onboarding", {}).get("port_514"):
            values.update({("udp", 514), ("tcp", 514)})
        return {(c["source_ip"], transport, number) for transport, number in values}

    for address, protocol, port in sorted(endpoints(config) - endpoints(previous)):
        try:
            kind = socket.SOCK_DGRAM if protocol == "udp" else socket.SOCK_STREAM
            with socket.socket(socket.AF_INET, kind) as sock:
                sock.bind((address, port))
        except OSError as exc:
            hint = " Настройте другой порт либо отключите onboarding.port_514." if port == 514 else ""
            raise ValueError(f"Недоступен порт Syslog {address} {protocol.upper()} {port}.{hint}") from exc


def image_for(args):
    if args.media:
        load_media(args.media, ROOT)
    return build(args.offline or bool(args.media))


def start_all(*options):
    # Keep the security services independently startable if the optional image becomes unavailable.
    dc("up", "-d", *options, *SERVICES)
    if advisor.enabled():
        advisor.reconcile(True)


def install(args, *, initial_secrets=None, initial_agents=None):
    preflight()
    host_checks()
    prior = state()
    if prior.get("ready"):
        c = obj(CFG / "site.json")
        check(
            c == prior["config"] and not changes(prior["files"], fingerprints()),
            "Есть правки. Выполните configure.sh --apply",
        )
        check(
            prior["image"] == release_image() and prior["deployment"] == code_id(),
            "Другая сборка. Используйте update.sh",
        )
        if args.config:
            check(
                c == check_site(obj(args.config), host=False),
                "Используйте configure.sh для изменения параметров",
            )
        if args.advisor_media or args.no_advisor:
            args.apply = True
            args.renew_tls = False
            return configure(args)
        print("Установка уже выполнена. Пароли и данные сохраняются.")
        if not args.preview:
            firewall(c)
            start_all("--no-recreate")
            health(c)
        return
    pending = HOME / "pending.json"
    old = obj(pending) if pending.is_file() else None
    if old:
        print("Продолжение установки. Используются сохранённые параметры.")
        if args.config:
            check(
                check_site(obj(args.config), host=False) == old,
                "Незавершённая установка с другими параметрами",
            )
        c = old
    else:
        check(
            not HOME.exists() or not any(HOME.iterdir()),
            "Каталог SOC уже содержит файлы без журнала установки",
        )
        c = obj(args.config) if args.config else wizard()
    check_site(c)
    check_syslog_ports(c, old)
    imports(c)
    requested = supplied(args.secrets_file) if initial_secrets is None else dict(initial_secrets)
    validate_secrets(requested)
    if args.assets:
        assets = obj(args.assets)
        check(
            isinstance(assets, list)
            and all(
                isinstance(a, dict) and isinstance(a.get("id"), str) and a.get("site") in c["sites"]
                for a in assets
            ),
            "Проверьте активы и площадки",
        )
        ids = {a["id"] for a in assets}
        check(len(ids) == len(assets), "Повтор ID в начальном реестре")
        check(
            all(r["asset"] in ids | {"soc-server"} for r in c["syslog_routes"]),
            "Маршрут без актива в начальном реестре",
        )
        print("Активов в начальном реестре", len(assets))
    elif not old:
        check(
            all(r["asset"] == "soc-server" for r in c["syslog_routes"]),
            "Для маршрутов Syslog укажите начальный реестр --assets",
        )
    preview(c)
    active, media = advisor.plan(args, c, advisor.enabled(), fresh=not old)
    if args.preview:
        return
    values = credentials(requested)
    del requested
    confirm(args, "Развернуть SOC")
    image = image_for(args)
    advisor.prepare(media)
    initial(c)
    agent_media(args.media or initial_agents)
    save(pending, dump(c))
    audit("install.start", image=image, resume=bool(old), advisor=active)
    if args.assets:
        check(
            not old or obj(args.assets) == obj(CFG / "assets.json"), "Активы изменены при повторе установки"
        )
        save(CFG / "assets.json", dump(obj(args.assets)), 0o644)
    render(c, image, advisor_enabled=active)
    keys(values, image)
    del values
    certificates(c)
    firewall(c)
    validate(c)
    # Web ingress starts only after service accounts, ACL and vendor defaults have been verified.
    dc("up", "-d", "--wait", "--wait-timeout", "300", "db")
    dc("up", "-d", "wazuh.indexer", "wazuh.manager", "wazuh.dashboard", "zabbix", "zabbix-web", "agent")
    setup("initialize", first=True)
    xp_group(c)
    started = time.time()
    dc("up", "-d", "soc", "worker", "receiver", "edge")
    if active or (args.no_advisor and old):
        advisor.reconcile(active)
    health(c, wait=360, fresh_after=started)
    complete(c, image, first=True)
    audit("install.ok", image=image, advisor=active)
    print("SOC доступна по HTTPS на", c["fqdn"], "порт", c["ports"]["https"])
    print("Передайте администраторам только публичную цепочку", CERT / "edge-ca.pem")


def recreate(services):
    if not services:
        return
    # Dependencies are recreated only if their own bind mounts or settings changed.
    groups = [
        ["db"],
        ["wazuh.indexer"],
        ["wazuh.manager", "zabbix", "agent"],
        ["wazuh.dashboard", "zabbix-web", "soc", "worker", "receiver"],
        ["edge"],
    ]
    for group in groups:
        part = [s for s in group if s in services]
        if part:
            dc("up", "-d", "--no-deps", "--force-recreate", "--wait", "--wait-timeout", "270", *part)


def configure(args, upgrade=False):
    preflight()
    host_checks()
    prior = state()
    check(prior.get("ready"), "Установка не завершена")
    old = prior["config"]
    live = obj(CFG / "site.json")
    explicit = bool(args.advisor_media or args.no_advisor)
    c = obj(args.config) if args.config else live if args.apply or upgrade or explicit else wizard(live)
    check_site(c)
    check_syslog_ports(c, old)
    imports(c)
    preview(c)
    previous = prior.get("advisor", False)
    active, media = advisor.plan(args, c, previous)
    toggle = active != previous or active != advisor.enabled()
    immutable = ["data", "admin", "zabbix_login"]
    check(
        all(old[k] == c[k] for k in immutable),
        "Для переноса хранилища либо смены идентификатора нужен отдельный план миграции",
    )
    check(set(old["sites"]) <= set(c["sites"]), "Перенесите или архивируйте активы до удаления площадки")
    changed = changes(prior["files"], fingerprints())
    if explicit and not (args.config or args.apply or upgrade):
        check(not changed and c == old, "Есть другие правки. Проверьте configure.sh --apply --preview")
    check(
        not any(k.startswith("secrets/") for k in changed),
        "Секреты изменены вручную. Требуется штатная ротация или восстановление",
    )
    check(
        "config/legacy-xp.js" not in changed,
        "Сверьте изменения config/legacy-xp.js. Для настройки списка измените xp_agents в site.json",
    )
    if not upgrade:
        check(
            prior["image"] == release_image() and prior["deployment"] == code_id(),
            "Сборка изменена. Используйте update.sh",
        )
    if upgrade:
        plan = prepare_updates(prior, False)
        print("Версия", prior["version"], "→", VERSION, "· файлы", dump(plan))
    print("Изменённые параметры", changes(old, c), "· файлы", changed)
    if args.preview:
        return
    confirm(args, "Установить обновление" if upgrade else "Применить настройки")
    advisor.prepare(media)
    image = prior["image"]
    if upgrade:
        image = image_for(args)
        from .snapshot import backup

        backup(args.backup_dir, prior, auto=True)
        prepare_updates(prior, True)
        agent_media(args.media)
        xp_group(c)
        if "secrets/registrar" not in prior["files"] and not (KEYS / "registrar").exists():
            save(KEYS / "registrar", gen() + "\n", 0o400, 11000, 0)
    action = "update" if upgrade else "configure"
    audit(action + ".start", files=changed, parameters=changes(old, c), image=image, advisor=active)
    if old["online_feeds"] != c["online_feeds"]:
        p = CFG / "ossec.conf"
        before = "<vulnerability-detection>\n    <enabled>" + ("yes" if old["online_feeds"] else "no")
        after = "<vulnerability-detection>\n    <enabled>" + ("yes" if c["online_feeds"] else "no")
        check(p.read_text().count(before) == 1, "Проверьте секцию vulnerability-detection")
        save(p, p.read_text().replace(before, after), 0o644)
    only_advisor = toggle and not (changed or args.renew_tls or old != c or upgrade)
    if only_advisor:
        render_compose(c, image, active, HOME)
    elif changed or args.renew_tls or old != c or upgrade:
        renew = (
            args.renew_tls
            or any(c[k] != old[k] for k in ("admin_ip", "source_ip", "fqdn"))
            or ("cert" in old["tls_import"] and "cert" not in c["tls_import"])
        )
        certificates(c, renew)
        render(c, image, advisor_enabled=active)
    validate(c)
    diff = changes(prior["files"], fingerprints())
    restart = components(
        old, c, diff, code_changed=prior["deployment"] != code_id(), image_changed=prior["image"] != image
    )
    if toggle and "soc" not in restart:
        restart.append("soc")
    if not active and (toggle or args.no_advisor):
        advisor.reconcile(False)
    print("Компоненты для пересоздания", restart)
    if not upgrade and not restart and not diff and old == c:
        if media:
            advisor.reconcile(True)
        print("Нет изменений")
        health(c)
        audit(action + ".ok", image=image, recreated=[], files=[], parameters=[], advisor=active)
        return
    # If a listening address changes, retire the old binding before replacing its ACL.
    moving = []
    for service, field, ports in (
        ("edge", "admin_ip", ("https",)),
        ("receiver", "source_ip", ("syslog_udp", "syslog_tcp", "syslog_tls")),
        ("wazuh.manager", "source_ip", ("agent", "enroll")),
    ):
        if c[field] != old[field] or any(c["ports"][p] != old["ports"][p] for p in ports):
            moving.append(service)
    if old.get("onboarding", {}).get("port_514") != c["onboarding"]["port_514"]:
        moving.append("receiver")
    if upgrade:
        moving.extend(("worker", "receiver", "soc"))
    if moving:
        dc("stop", "-t", "45", *dict.fromkeys(moving))
    if not only_advisor:
        firewall(c)
    if upgrade or any(x in diff for x in ("config/rules.json", "config/assets.json", "config/site.json")):
        setup("migrate", previous_site=old if upgrade and "onboarding" not in old else None)
    started = time.time()
    recreate(restart)
    if upgrade:
        start_all("--no-recreate")
        setup("initialize")
    else:
        if active and (toggle or media):
            advisor.reconcile(True)
        if any(x.startswith("dashboards/") for x in diff):
            setup("dashboards")
    health(c, wait=360, fresh_after=started if "worker" in restart or "receiver" in restart else None)
    complete(c, image)
    audit(
        action + ".ok", image=image, recreated=restart, files=diff, parameters=changes(old, c), advisor=active
    )
