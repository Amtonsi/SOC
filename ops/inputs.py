import ast
import getpass
import ipaddress
import os
import re
import shutil
from pathlib import Path
from zoneinfo import ZoneInfo

from .common import CFG, HOME, ROOT, check, directory_ok, obj, run

PROFILES = {
    # vCPU, minimum MiB, minimum free GiB, heap, indexer limit, manager, dashboard, PG, node, default EPS
    "minimal": (4, 5300, 35, 768, 1820, 1100, 800, 500, 512, 3),
    "standard": (6, 11500, 100, 2048, 4352, 2048, 1400, 1024, 896, 20),
    "expanded": (10, 23500, 250, 4096, 8400, 4096, 2400, 2048, 1536, 75),
}


def resources():
    mem = int(Path("/proc/meminfo").read_text().splitlines()[0].split()[1]) // 1024
    return len(os.sched_getaffinity(0)), mem


def interfaces():
    return {
        a["local"]: entry["ifname"]
        for entry in __import__("json").loads(run("ip", "-j", "-4", "address", capture=True))
        for a in entry.get("addr_info", [])
        if a["scope"] == "global"
    }


def preflight():
    check(os.geteuid() == 0, "Требуются права root на выделенном сервере")
    check(
        HOME == Path("/etc/soc")
        or (HOME.parent == Path("/etc") and re.fullmatch("soc-[a-z0-9_-]+", HOME.name)),
        "Путь SOC_HOME",
    )
    check(HOME.resolve() == HOME, "Ссылка SOC_HOME")
    check(
        os.uname().machine == "x86_64"
        and Path("/etc/centos-release").is_file()
        and "Stream release 10" in Path("/etc/centos-release").read_text(),
        "Требуется CentOS Stream 10 x86_64",
    )
    for c in ("openssl", "docker", "nft", "ip", "firewall-cmd", "getenforce"):
        check(shutil.which(c), f"Нет {c}. См. bootstrap-host.sh")
    check(run("getenforce", capture=True) == "Enforcing", "Требуется SELinux Enforcing")
    run("firewall-cmd", "--state")
    print(
        "Docker",
        run("docker", "version", "--format", "{{.Server.Version}}", capture=True),
        "Compose",
        run("docker", "compose", "version", "--short", capture=True),
        "CPU/RAM MiB",
        resources(),
    )
    print("Интерфейсы", interfaces())


def template():
    return obj(ROOT / "config/site.example.json")


def network(text):
    n = ipaddress.IPv4Network(text)
    check(n.prefixlen > 0, "Не разрешается весь интернет")
    return n


def published_sources():
    """Enumerate declarative names without importing untrusted extensions as root."""
    result = set()
    for path in (ROOT / "soc/adapters").glob("*.py"):
        if path.name.startswith("_"):
            continue
        for node in ast.parse(path.read_bytes(), filename=path.name).body:
            if not isinstance(node, ast.FunctionDef):
                continue
            for dec in node.decorator_list:
                if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Name) and dec.func.id == "adapter":
                    for arg in dec.args:
                        check(
                            isinstance(arg, ast.Constant)
                            and isinstance(arg.value, str)
                            and re.fullmatch("[a-z][a-z0-9_-]{0,31}", arg.value)
                            and arg.value not in result,
                            "Объявление адаптера",
                        )
                        result.add(arg.value)
    return result - {"soc", "agent", "wazuh"}


def check_site(c, host=True):
    default = template()
    # The 0.1.5 format had no registration policy or generic Syslog decoder.
    if isinstance(c, dict) and "onboarding" not in c:
        c["onboarding"] = default["onboarding"].copy()
        if isinstance(c.get("sources"), list) and "json" in c["sources"] and "syslog" not in c["sources"]:
            c["sources"] = c["sources"] + ["syslog"]
    check(isinstance(c, dict) and set(default) == set(c), "Сверьте набор параметров с site.example.json")
    check(c["profile"] in PROFILES, "Неизвестный профиль")
    check(
        directory_ok(c["data"])
        and not Path(c["data"]).is_relative_to(HOME)
        and not HOME.is_relative_to(c["data"]),
        "Задайте отдельный каталог данных",
    )
    for f in ("admin_ip", "source_ip"):
        check(isinstance(c[f], str), "Укажите IPv4 строкой")
        i = ipaddress.IPv4Address(c[f])
        check(not (i.is_unspecified or i.is_multicast or i.is_loopback), "Необходим конкретный IPv4 интерфейса")
        if host:
            check(str(i) in interfaces(), f"Нет локального адреса {i}")
    for f in ("source_networks", "admin_networks"):
        check(isinstance(c[f], list) and 1 <= len(c[f]) <= 128, "Укажите разрешённые сети")
        for n in c[f]:
            check(isinstance(n, str), "Используйте строки CIDR")
            network(n)
    check(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,251}", c["fqdn"]), "Ошибка FQDN")
    p = c["ports"]
    check(
        set(p) == set(default["ports"])
        and all(type(a) is int and 1 <= a <= 65535 and a != 22 for a in p.values()),
        "Ошибка портов",
    )
    check(len(set(v for k, v in p.items() if k != "syslog_udp")) == len(p) - 1, "Совпадение TCP-портов")
    auto = c["onboarding"]
    check(
        isinstance(auto, dict)
        and set(auto) == set(default["onboarding"])
        and all(type(auto[x]) is bool for x in ("syslog", "agents", "port_514"))
        and type(auto["limit"]) is int
        and 1 <= auto["limit"] <= 100000
        and isinstance(auto["profiles"], list)
        and len(auto["profiles"]) <= 1024,
        "Параметры автоматической регистрации",
    )
    if auto["port_514"]:
        check(
            all(v != 514 for k, v in p.items() if k not in ("syslog_tcp", "syslog_udp")),
            "Для Syslog нужен свободный TCP-порт 514 или отключите port_514",
        )
    ZoneInfo(c["timezone"])
    check(1 <= c["raw_days"] <= c["retention_days"] <= 3650, "Срок хранения")
    check(isinstance(c["sites"], dict) and c["sites"] and len(c["sites"]) <= 1000, "Нужна площадка")
    for k, v in c["sites"].items():
        check(
            re.fullmatch("[A-Za-z0-9_.-]{1,48}", k)
            and isinstance(v, dict)
            and set(v) == {"label", "password_days"}
            and isinstance(v["label"], str)
            and 0 < len(v["label"].strip()) <= len(v["label"]) < 121
            and v["label"].isprintable()
            and type(v["password_days"]) is int
            and 1 <= v["password_days"] <= 3650,
            "Параметры площадки",
        )
    used = set()
    for profile in auto["profiles"]:
        check(
            isinstance(profile, dict)
            and set(profile) - {"synthetic"} == {"network", "site", "zone", "segment"}
            and type(profile.get("synthetic", False)) is bool
            and all(isinstance(profile[k], str) for k in ("network", "site", "zone", "segment"))
            and profile["zone"] in ("IT", "OT", "DMZ")
            and profile["site"] in c["sites"]
            and profile["segment"].isprintable()
            and 0 < len(profile["segment"].strip()) <= len(profile["segment"]) <= 96,
            "Профиль регистрации источников",
        )
        prefix = network(profile["network"])
        check(
            str(prefix) == profile["network"]
            and prefix not in used
            and any(prefix.subnet_of(network(n)) for n in c["source_networks"]),
            "Сеть регистрации должна быть уникальной и входить в разрешённый диапазон",
        )
        used.add(prefix)
    check(
        isinstance(c["sources"], list)
        and c["sources"]
        and all(isinstance(s, str) for s in c["sources"])
        and set(c["sources"]) <= published_sources(),
        "Список источников",
    )
    check(
        1 <= c["expected_eps"] <= 100000
        and 10 <= c["queue_mb"] <= 65536
        and 100 <= c["queue_records"] <= 10000000,
        "Нагрузка или лимит очереди",
    )
    check(
        5 <= c["session_minutes"] <= 480 and 1 <= c["max_lag"] and 0 <= c["clock_skew"] <= 3600,
        "Лимиты времени",
    )
    for f in ("admin", "zabbix_login"):
        check(
            re.fullmatch(r"[a-zA-Z0-9_.@-]{3,48}", c[f])
            and c[f].casefold() not in ("admin", "guest", "wazuh", "soc-reader", "zabbix"),
            "Выберите индивидуальное имя " + f,
        )
    check(c["auth"] in ("local", "ldap"), "Тип аутентификации")
    ldap = c["ldap"]
    check(
        isinstance(ldap, dict)
        and {"host", "domain", "port"} <= set(ldap) <= {"host", "domain", "port", "user_dn"},
        "Параметры LDAPS",
    )
    if "user_dn" in ldap:
        check(
            isinstance(ldap["user_dn"], str)
            and len(ldap["user_dn"]) <= 380
            and re.fullmatch(
                r"[a-zA-Z][a-zA-Z0-9-]*=\{login\}(?:,[a-zA-Z][a-zA-Z0-9-]*=[\w.-]+)+", ldap["user_dn"]
            ),
            "Форма DN. Пример uid={login},ou=people,dc=soc,dc=test",
        )
    check(
        all(
            type(c[k]) is int
            for k in (
                "raw_days",
                "retention_days",
                "queue_mb",
                "queue_records",
                "clock_skew",
                "expected_eps",
                "max_lag",
                "session_minutes",
            )
        ),
        "Целочисленные параметры",
    )
    check(
        all(isinstance(k, str) and re.fullmatch(r"[-_/A-Za-z0-9+]+", k) for k in [c["timezone"]]),
        "Часовой пояс",
    )
    if c["auth"] == "ldap":
        check(
            re.fullmatch(r"[A-Za-z0-9.-]+", c["ldap"]["host"])
            and (ldap.get("user_dn") or re.fullmatch(r"[A-Za-z0-9.-]+", ldap["domain"]))
            and type(ldap["port"]) is int
            and 0 < ldap["port"] < 65536,
            "Настройте LDAPS",
        )
    check(
        isinstance(c["xp_agents"], list)
        and all(isinstance(i, str) and re.fullmatch(r"[0-9]{3,8}", i) and int(i) > 0 for i in c["xp_agents"])
        and len(set(c["xp_agents"])) == len(c["xp_agents"]),
        "ID агента XP",
    )
    check(
        isinstance(c["tls_import"], dict)
        and set(c["tls_import"]) <= {"cert", "key", "ca", "ldap_ca", "syslog_ca"},
        "Параметры импорта",
    )
    check(
        not set(c["tls_import"]).intersection({"cert", "key", "ca"})
        or {"cert", "key", "ca"} <= set(c["tls_import"]),
        "Для внешнего TLS укажите cert, key и ca",
    )
    for k, v in c["tls_import"].items():
        check(
            isinstance(v, str)
            and Path(v).is_absolute()
            and not Path(v).is_relative_to(ROOT)
            and not Path(v).is_symlink(),
            "Путь импорта TLS",
        )
        if k == "key" and Path(v).exists():
            check(not (Path(v).stat().st_mode & 0o077), "Права закрытого ключа")
    check(len(c["sources"]) == len(set(c["sources"])), "Повтор источника")
    check(isinstance(c["syslog_routes"], list) and len(c["syslog_routes"]) <= 2048, "Список маршрутов")
    for idx, r in enumerate(c["syslog_routes"]):
        check(
            isinstance(r, dict)
            and {"network", "source", "transport", "asset"}
            <= set(r)
            <= {
                "network",
                "source",
                "transport",
                "encoding",
                "asset",
                "relay",
                "clock_correction_seconds",
                "synthetic",
            }
            and type(r.get("synthetic", False)) is bool,
            "Параметры маршрута",
        )
        check(re.fullmatch("[a-zA-Z0-9.:_-]{1,80}", r["asset"]), "ID актива")
        check(
            network(r["network"])
            and r["source"] in c["sources"]
            and r["transport"] in ("tcp", "udp", "tls")
            and r.get("encoding", "utf-8") in ("utf-8", "cp1251")
            and r.get("asset"),
            "Маршрут Syslog",
        )
        check(
            abs(int(r.get("clock_correction_seconds", 0))) <= 86400
            and type(r.get("clock_correction_seconds", 0)) is int,
            "Смещение часов",
        )
        check(
            any(network(r["network"]).subnet_of(network(n)) for n in c["source_networks"]),
            "Маршрут Syslog вне разрешённых сетей источников",
        )
        if "relay" in r:
            check(
                isinstance(r["relay"], str) and ipaddress.IPv4Address(r["relay"]) and r["transport"] == "tls",
                "Для ретранслятора нужен TLS",
            )
        for prev in c["syslog_routes"][:idx]:
            check(
                prev["transport"] != r["transport"]
                or not network(r["network"]).overlaps(network(prev["network"])),
                "Конфликт сетей Syslog",
            )
    for key in ("tls_clients", "online_feeds"):
        check(type(c[key]) is bool, "Неверный флаг")
    check(isinstance(c["notifications"], list) and len(c["notifications"]) <= 32, "Каналы оповещения")
    channels = set()
    for n in c["notifications"]:
        check(isinstance(n, dict) and set(n) == {"url", "priority", "type"}, "Параметры уведомления")
        m = (
            re.fullmatch(r"https://([A-Za-z0-9][A-Za-z0-9.-]*)(?::([0-9]{1,5}))?(/[\w/.-]*)", n["url"])
            if isinstance(n["url"], str)
            else None
        )
        check(
            n["type"] == "webhook"
            and m
            and 1 <= int(m[2] or 443) <= 65535
            and type(n["priority"]) is int
            and 1 <= n["priority"] <= 4,
            "Укажите HTTPS без секретов",
        )
        dest = (m[1].lower().rstrip("."), int(m[2] or 443), m[3])
        check(dest not in channels, "Повтор канала уведомления")
        channels.add(dest)
    if host:
        cpu, mem = resources()
        cpus, ram, disk, *_ = PROFILES[c["profile"]]
        check(cpu >= cpus and mem >= ram, "Недостаточно ресурсов для профиля")
        path = Path(c["data"])
        while not path.exists():
            path = path.parent
        free = shutil.disk_usage(path).free / 2**30
        estimate = c["expected_eps"] * 86400 * (c["raw_days"] * 1024 + c["retention_days"] * 4096) / 2**30
        print(f"Свободно {free:.1f} ГиБ. Оценка под события {estimate:.1f} ГиБ без резерва и бэкапов.")
        check(free >= 10 and ((CFG / "site.json").exists() or free >= disk), "Недостаточно свободного места")
        if free < estimate * 1.35:
            print("Внимание. Проверьте расчёт ёмкости на реальном потоке.")
    return c


def ask(name, dflt=""):
    return input(name + (" [" + str(dflt) + "]" if dflt != "" else "") + " > ").strip() or dflt


def password(label):
    a = getpass.getpass(label + " > ")
    check(a == getpass.getpass("Повторите пароль > "), "Значения различаются")
    return a


def wizard(old=None):
    c = old or template()
    ips = list(interfaces())
    c["profile"] = ask("Профиль minimal, standard, expanded", c["profile"])
    check(c["profile"] in PROFILES, "Неизвестный профиль")
    if not old:
        c["expected_eps"] = PROFILES[c["profile"]][-1]
    c["admin_ip"] = ask("IPv4 управления", c["admin_ip"] if old else ips[0])
    c["source_ip"] = ask("IPv4 приёма", c["source_ip"] if old else c["admin_ip"])
    c["fqdn"] = ask("FQDN или IP", c["fqdn"] if old else c["admin_ip"])
    for k in ("admin_networks", "source_networks"):
        c[k] = [s.strip() for s in ask(k + " CIDR через запятую", ",".join(c[k]) if old else "").split(",")]
    for k in ("syslog", "agents", "port_514"):
        answer = ask("Автоматическое подключение · " + k + " (да/нет)", "да" if c["onboarding"][k] else "нет")
        check(answer.lower() in ("да", "нет"), "Ответьте да или нет")
        c["onboarding"][k] = answer.lower() == "да"
    for k, v in c["ports"].items():
        c["ports"][k] = int(ask("Порт " + k, v))
    if not old:
        c["data"] = ask("Путь хранения", c["data"])
        c["admin"] = ask("Администратор SOC", c["admin"])
        c["zabbix_login"] = ask("Администратор Zabbix", c["zabbix_login"])
    c["timezone"] = ask("Часовой пояс", c["timezone"])
    for k in (
        "retention_days",
        "raw_days",
        "expected_eps",
        "queue_mb",
        "queue_records",
        "max_lag",
        "session_minutes",
    ):
        c[k] = int(ask(k, c[k]))
    c["auth"] = ask("Аутентификация local или ldap", c["auth"])
    if c["auth"] == "ldap":
        for f in ("host", "domain"):
            c["ldap"][f] = ask("LDAPS " + f, c["ldap"][f])
        c["ldap"]["port"] = int(ask("Порт LDAPS", c["ldap"]["port"]))
        dn = ask("Шаблон DN с {login} либо знак - для входа по имени и домену", c["ldap"].get("user_dn", "-"))
        if dn and dn != "-":
            c["ldap"]["user_dn"] = dn
        else:
            c["ldap"].pop("user_dn", None)
    c["sources"] = ask("Источники через запятую", ",".join(c["sources"])).replace(" ", "").split(",")
    sites = {}
    for sid in ask("ID площадок через запятую", ",".join(c["sites"])).split(","):
        v = c["sites"].get(sid, {})
        sites[sid] = {
            "label": ask("Название " + sid, v.get("label", sid)),
            "password_days": int(ask("Порог пароля в днях " + sid, v.get("password_days", 60))),
        }
    c["sites"] = sites
    for key in ("cert", "key", "ca", "ldap_ca", "syslog_ca"):
        path = ask(
            "Импорт TLS " + key + " (пусто для встроенной УЦ или сохранения)", c["tls_import"].get(key, "")
        )
        if path:
            c["tls_import"][key] = path
    return c
