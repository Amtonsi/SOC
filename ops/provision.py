"""Certificates, private material, host configuration and network enforcement."""

import ipaddress
import os
import re
import secrets
from pathlib import Path

from tools.windows import XP_GROUP, XP_GROUP_SHA256, XP_LIMIT, xp_files

from . import advisor
from .common import (
    CERT,
    CFG,
    HOME,
    KEYS,
    ROOT,
    check,
    dump,
    mkdir,
    obj,
    run,
    save,
    sha,
)
from .inputs import PROFILES, password, resources

SVC = {
    "pgmaint": (70, 70),
    "soc": (11000, 70),
    "zabbix": (1997, 70),
    "manager": (11000, 1000),
    "dashboard": (1000, 1000),
    "indexer": (11000, 0),
    "shipper": (11000, 0),
    "enrollment": (0, 999),
    "ingest": (0, 0),
    "agentreader": (11000, 0),
    "registrar": (11000, 0),
    "wadmin": (0, 0),
    "zreader": (11000, 0),
    "zadmin": (0, 0),
    "portal": (0, 0),
}


def gen():
    return "A9b!" + secrets.token_hex(20)


def strong(s):
    return (
        isinstance(s, str)
        and 14 <= len(s.encode()) <= 64
        and re.search("[A-ZА-Я]", s)
        and re.search("[a-zа-я]", s)
        and re.search("[0-9]", s)
        and re.search(r"[^\w]|_", s)
        and not re.search(r"[\x00-\x1f]", s)
    )


def validate_secrets(values):
    check(set(values) <= set(SVC), "Неизвестный ключ секрета")
    for k, v in values.items():
        check(
            strong(v) and v.strip() == v,
            "Недостаточная сложность " + k + " (14–64 байта, оба регистра, цифра, спецсимвол)",
        )
        if k not in ("portal", "zadmin"):
            check(re.fullmatch(r"[a-zA-Z0-9_@%!-]+", v), "Недопустимые символы служебного пароля " + k)
    check(len(set(values.values())) == len(values), "Повторное использование секрета")


def credentials(supplied, renew=()):
    validate_secrets(supplied)
    values = {}
    done = (HOME / "initialized").is_file()
    for k in SVC:
        path = KEYS / k
        if path.exists() and k not in renew:
            v = path.read_text().strip()
        elif k == "portal" and done:
            continue
        else:
            check(not done or k in renew, "Утрачен секрет " + k + " — восстановите копию")
            v = supplied.get(k)
            if v is None:
                v = password("Пароль " + k) if k in ("portal", "zadmin") else gen()
        values[k] = v
    validate_secrets(values)
    return values


def proxy_keys(c):
    from base64 import b64encode

    # Only the root master process of nginx reads these includes. The portal never receives the native passwords.
    for name, user, secret in [("wazuh", "admin", "indexer"), ("zabbix", c["zabbix_login"], "ingest")]:
        value = b64encode((user + ":" + (KEYS / secret).read_text().strip()).encode()).decode()
        save(KEYS / (name + "-auth.conf"), 'proxy_set_header Authorization "Basic ' + value + '";\n', 0o400)


def keys(values, image):
    for k, v in values.items():
        uid, gid = SVC[k]
        save(
            KEYS / k, v + "\n", 0o440 if k in ("soc", "zabbix", "manager", "enrollment") else 0o400, uid, gid
        )
    proxy_keys(obj(CFG / "site.json"))
    source = {k: values[k] for k in ("indexer", "dashboard", "shipper")}
    fp = __import__("hashlib").sha256(dump(source).encode()).hexdigest()
    if (
        not (KEYS / "internal_users.yml").is_file()
        or not (KEYS / "users.stamp").exists()
        or (KEYS / "users.stamp").read_text() != fp
    ):
        code = 'import sys,json,bcrypt;print(json.dumps({k:bcrypt.hashpw(v.encode(),bcrypt.gensalt(12,prefix=b"2a")).decode() for k,v in json.load(sys.stdin).items()}))'
        hashes = __import__("json").loads(
            run(
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                "-i",
                image,
                "python",
                "-c",
                code,
                stdin=dump(source),
                capture=True,
            )
        )
        content = '---\n_meta:\n  type: "internalusers"\n  config_version: 2\n'
        for name, secret, roles in [
            ("admin", "indexer", ["admin"]),
            ("kibanaserver", "dashboard", []),
            ("soc-ingest", "shipper", ["soc-shipper"]),
        ]:
            content += (
                name
                + ':\n  hash: "'
                + hashes[secret]
                + '"\n  reserved: true\n  backend_roles: '
                + str(roles)
                + "\n"
            )
        save(KEYS / "internal_users.yml", content, 0o400, 1000)
        save(KEYS / "users.stamp", fp)


def openssl(*args, **kw):
    return run("openssl", *args, quiet=True, **kw)


def ssl_pair(box, label, cn, alt, owner, force=False):
    key = box / (label + ".key")
    crt = box / (label + ".pem")
    if not crt.exists() or force:
        if not key.exists() or force:
            openssl("genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", key)
        subj = "/C=US/L=California/O=Wazuh/OU=Wazuh/CN=" + cn
        csr = box / (label + ".csr")
        ext = box / (label + ".ext")
        save(
            ext,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName="
            + ",".join(sorted(set(alt)))
            + "\n",
        )
        openssl("req", "-new", "-key", key, "-out", csr, "-subj", subj)
        openssl(
            "x509",
            "-req",
            "-days",
            "397",
            "-sha256",
            "-in",
            csr,
            "-CA",
            box / "ca.pem",
            "-CAkey",
            box / "ca.key",
            "-set_serial",
            "0x" + secrets.token_hex(16),
            "-extfile",
            ext,
            "-out",
            crt,
        )
        csr.unlink()
        ext.unlink()
    check(
        openssl("pkey", "-passin", "pass:", "-in", key, "-pubout", capture=True)
        == openssl("x509", "-in", crt, "-noout", "-pubkey", capture=True),
        "Несовпадение ключа TLS " + label,
    )
    openssl("x509", "-in", crt, "-checkend", "86400", "-noout")
    os.chown(key, *owner)
    key.chmod(0o440 if label == "manager" else 0o400)
    crt.chmod(0o444)


def imports(c):
    """An already provisioned file may remain after its delivery media was disconnected."""
    from .common import state

    applied = state().get("config", {}).get("tls_import", {})
    paths = {
        "cert": "edge.pem",
        "ca": "edge-ca.pem",
        "key": "edge.key",
        "ldap_ca": "ldap-ca.pem",
        "syslog_ca": "syslog-ca.pem",
    }
    selected = {}
    for k, raw in c["tls_import"].items():
        path = Path(raw)
        if not path.exists() and applied.get(k) == raw:
            path = CERT / paths[k]
        check(
            path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 2**20,
            "Нет файла импорта TLS " + k,
        )
        if k == "key":
            check(not path.stat().st_mode & 0o077, "Права закрытого ключа")
        selected[k] = path
    if "cert" in selected:
        import ssl

        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(selected["cert"], selected["key"], password="")
            name = c["fqdn"]
            try:
                ipaddress.ip_address(name)
                flag = "-verify_ip"
            except ValueError:
                flag = "-verify_hostname"
            openssl("x509", "-in", selected["cert"], "-checkend", "86400", "-noout")
            openssl(
                "verify",
                "-purpose",
                "sslserver",
                "-CAfile",
                selected["ca"],
                "-untrusted",
                selected["cert"],
                flag,
                name,
                selected["cert"],
            )
        except (ValueError, OSError, RuntimeError):
            raise ValueError(
                "Сверьте открытый сертификат и ключ, назначение, FQDN, срок и цепочку TLS"
            ) from None
    for k in ("ldap_ca", "syslog_ca"):
        if k in selected:
            try:
                import ssl

                ssl.create_default_context(cafile=str(selected[k]))
            except (ValueError, OSError):
                raise ValueError("Неверная цепочка TLS " + k) from None
    return selected


def certificates(c, renew=False):
    # Stage key pairs away from live bind mounts. Verify every pair before replacing the first file.
    from tempfile import TemporaryDirectory

    imp = imports(c)
    with TemporaryDirectory(prefix=".tls-", dir=HOME) as directory:
        box = Path(directory)
        for src in CERT.iterdir():
            if src.suffix not in (".key", ".pem"):
                continue
            check(not src.is_symlink() and src.is_file(), "Проверьте каталог сертификатов")
            st = src.stat()
            save(box / src.name, src.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)
        _issue(c, renew, box, imp)
        for src in box.iterdir():
            st = src.stat()
            save(CERT / src.name, src.read_bytes(), st.st_mode & 0o777, st.st_uid, st.st_gid)


def _issue(c, renew, box, imp):
    if not (box / "ca.pem").exists():
        check(not (HOME / "initialized").exists(), "Требуется восстановление УЦ")
        openssl(
            "req",
            "-x509",
            "-newkey",
            "rsa:4096",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-subj",
            "/CN=SOC Private CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            box / "ca.key",
            "-out",
            box / "ca.pem",
        )
    (box / "ca.key").chmod(0o400)
    (box / "ca.pem").chmod(0o444)
    if imp.get("cert") or imp.get("key"):
        check({"cert", "key", "ca"} <= set(imp), "Укажите сертификат, ключ и цепочку")
        for k, dst in [("cert", "edge.pem"), ("key", "edge.key"), ("ca", "edge-ca.pem")]:
            src = Path(imp[k])
            save(box / dst, src.read_bytes(), 0o400 if k == "key" else 0o444)
    else:
        save(box / "edge-ca.pem", (box / "ca.pem").read_bytes(), 0o444)
    for k, dst in [("ldap_ca", "ldap-ca.pem"), ("syslog_ca", "syslog-ca.pem")]:
        save(box / dst, Path(imp.get(k, box / "ca.pem")).read_bytes(), 0o444)
    for name in ("indexer", "dashboard", "manager", "admin"):
        ident = "admin" if name == "admin" else "wazuh." + name
        san = ["DNS:" + ident]
        if name == "manager":
            san.append("IP:" + c["source_ip"])
        ssl_pair(box, name, ident, san, (0, 999) if name == "manager" else (1000, 1000), renew)
    pub = c["fqdn"]
    san = ["IP:" + c["admin_ip"], "IP:" + c["source_ip"], "DNS:edge", "DNS:" + pub]
    ssl_pair(box, "edge", pub[:63], san, (11000, 0), renew and not imp.get("cert"))
    try:
        ipaddress.ip_address(pub)
        flag = "-verify_ip"
    except ValueError:
        flag = "-verify_hostname"
    openssl(
        "verify",
        "-purpose",
        "sslserver",
        "-CAfile",
        box / "edge-ca.pem",
        "-untrusted",
        box / "edge.pem",
        flag,
        pub,
        box / "edge.pem",
    )


def xp_group(c):
    """Publish one pinned, public vendor baseline. Never export an operator's own group."""
    source = Path(c["data"]) / "wetc/shared/default/merged.mg"
    target = HOME / "agent-media" / XP_GROUP
    check(not target.is_symlink(), "Ссылка вместо базовой группы XP")
    try:
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError()
        with source.open("rb") as stream:
            payload = stream.read(XP_LIMIT + 1)
        xp_files(payload)
    except (OSError, ValueError):
        # An operator can maintain a non-standard default group. Leave its contents on the manager.
        if target.is_file() and sha(target) == XP_GROUP_SHA256:
            target.unlink()
        print("Группа default отличается от эталона или недоступна. Для XP сверьте общие файлы отдельно.")
        return False
    save(target, payload, 0o444)
    return True


def agent_media(base):
    """Copy only pinned public installers. Keep them outside the application and stored secrets."""
    target = HOME / "agent-media"
    mkdir(target, 0o755)
    linux = obj(ROOT / "manifests/linux-agents.json")[0]
    windows = obj(ROOT / "manifests/windows-agents.json")
    wanted = {
        w["name"]: w["sha256"]
        for w in windows
        if w["name"] in ("wazuh-agent-4.13.1-1.msi", "wazuh-agent-4.14.12-1.msi")
    }
    wanted.update({linux["name"]: linux["sha256"], "GPG-KEY-WAZUH": linux["key_sha256"]})
    for name, digest in wanted.items():
        source = (Path(base) / "agents" / name) if base else target / name
        if not source.exists():
            continue
        check(
            not source.is_symlink() and source.is_file() and sha(source) == digest,
            "Неверный установочный пакет агента " + name,
        )
        save(target / name, source.read_bytes(), 0o444)


def initial(c):
    for path in (HOME, KEYS, CERT):
        mkdir(path)
    for part in ("config", "rules", "decoders", "dashboards"):
        mkdir(HOME / part, 0o755)
        for p in (ROOT / part).glob("*"):
            if (
                p.is_file()
                and p.suffix not in (".md", ".in")
                and "example" not in p.name
                and not (HOME / part / p.name).exists()
            ):
                save(HOME / part / p.name, p.read_bytes(), 0o755 if p.suffix == ".sh" else 0o644)
    if not (CFG / "site.json").exists() and c["online_feeds"]:
        p = CFG / "ossec.conf"
        save(
            p,
            p.read_text().replace(
                "<vulnerability-detection>\n    <enabled>no", "<vulnerability-detection>\n    <enabled>yes"
            ),
            0o644,
        )
    data = Path(c["data"])
    if not (HOME / "initialized").exists() and not (HOME / "pending.json").exists():
        check(
            not data.exists() or not any(data.iterdir()), "Необходимо пустое хранилище при первой установке"
        )
    mkdir(data)
    for d in ("index", "wdash", "wcustom"):
        mkdir(data / d, 0o750, 1000, 1000)
    for d in ("spool", "status"):
        mkdir(data / d, 0o750, 11000, 11000)
    if not (data / "pg").exists():
        mkdir(data / "pg", 0o700, 70, 70)
    mkdir(data / "spool" / "forward", 0o750, 11000, 999)
    import datetime

    for day in (0, 1):
        name = (datetime.datetime.now(datetime.UTC).date() + datetime.timedelta(days=day)).isoformat()
        stream = data / "spool" / "forward" / ("ingress-" + name + ".jsonl")
        if not stream.exists():
            save(stream, "", 0o640, 11000, 999)
    for d in ("wapi", "wetc", "wlogs", "wqueue", "wmulti", "wint", "war", "wal", "wmod", "fbetc", "fbdata"):
        if not (data / d).exists():
            mkdir(data / d, 0o750, 0, 999)


def endpoint(host, port):
    return host if port == 443 else f"{host}:{port}"


def render_compose(c, image, advisor_enabled, home):
    p = c["ports"]
    cpu, _ = resources()
    _, _, _, heap, idx, mgr, dash, pg, node, _ = PROFILES[c["profile"]]
    thread_count = max(2, min(cpu // 2, 8))
    env = {
        "SOC_HOME": HOME,
        "SOC_DATA": c["data"],
        "SOC_IMAGE": image,
        "TZ": c["timezone"],
        "ADMIN_IP": c["admin_ip"],
        "SOURCE_IP": c["source_ip"],
        "HEAP": heap,
        "IDX_RAM": idx,
        "IDX_CPU": thread_count,
        "JAVA_CPU": thread_count,
        "PG_RAM": pg,
        "PG_BUFFER": pg // 4,
        "MGR_RAM": mgr,
        "DASH_RAM": dash,
        "NODE_HEAP": node,
    }
    if advisor_enabled:
        env["COMPOSE_PROFILES"] = "advisor"
    env.update({k.upper() + ("_PORT" if k in ("https", "agent", "enroll") else ""): v for k, v in p.items()})
    save(home / "compose.env", "".join(f"{k}={v}\n" for k, v in env.items()))
    # External connections are opt-in and are not shared with the ingest API or database.
    services = {}
    if c["auth"] == "ldap":
        services["soc"] = {"networks": ["core", "directory"]}
    if c["notifications"]:
        services["worker"] = {"networks": ["core", "notifications"]}
    networks = {v["networks"][-1]: {} for v in services.values()}
    if advisor_enabled:
        services.setdefault("soc", {}).update(advisor.PORTAL)
    aliases = syslog_aliases(c)
    if aliases:
        services["receiver"] = {"ports": aliases}
    save(
        home / "networks.json",
        dump({"services": services, "networks": networks}),
    )


def render(c, image, *, advisor_enabled=False):
    render_compose(c, image, advisor_enabled, HOME)
    p = c["ports"]
    conf = (ROOT / "config/nginx.conf.in").read_text()
    hosts = list(dict.fromkeys([c["fqdn"].lower(), c["admin_ip"]]))
    for k, v in {
        "ORIGINS": " ".join('"https://' + endpoint(h, p["https"]) + '" 0;' for h in hosts),
        "NAMES": " ".join(hosts),
        "NETWORKS": "\n    ".join("allow " + a + ";" for a in c["admin_networks"]),
        "PUBLIC": endpoint(c["fqdn"], p["https"]),
        "BIND": endpoint(c["admin_ip"], p["https"]),
        "FQDN": c["fqdn"],
        "IP": c["admin_ip"],
    }.items():
        conf = conf.replace("@" + k + "@", v)
    save(CFG / "nginx.conf", conf, 0o644)
    if (KEYS / "ingest").exists():
        proxy_keys(c)
    xp = (
        (ROOT / "config/legacy-xp.js")
        .read_text()
        .replace(
            "var targetAgents = [];", "var targetAgents = " + __import__("json").dumps(c["xp_agents"]) + ";"
        )
    )
    xp = xp.replace("function register(params) { targetAgents = params.ids || []; }", "")
    save(CFG / "legacy-xp.js", xp, 0o644)
    save(CFG / "site.json", dump(c), 0o644)


def syslog_aliases(c):
    """Expose RFC default ports on the approved interface. Internal listeners stay unprivileged."""
    return [
        f"{c['source_ip']}:514:5514/{t}"
        for t in ("udp", "tcp")
        if c.get("onboarding", {}).get("port_514") and c["ports"]["syslog_" + t] != 514
    ]


def ingress_rules(c):
    """Filter addressed ports before Docker DNAT. Do not flush unrelated tables."""
    p = c["ports"]
    admin = c["admin_ip"]
    src = c["source_ip"]
    ports = ", ".join(str(p[k]) for k in ("agent", "enroll", "syslog_tcp", "syslog_tls"))
    udp = str(p["syslog_udp"])
    if c.get("onboarding", {}).get("port_514"):
        if p["syslog_tcp"] != 514:
            ports = "514, " + ports
        if p["syslog_udp"] != 514:
            udp = "{ 514, " + udp + " }"
    rules = "table inet soc_ingress\ndelete table inet soc_ingress\ntable inet soc_ingress {\n"
    for k in ("admin", "source"):
        rules += (
            " set "
            + k
            + " { type ipv4_addr; flags interval; auto-merge; elements = { "
            + ", ".join(c[k + "_networks"])
            + " } }\n"
        )
    rules += f""" chain inbound {{
  type filter hook prerouting priority -150; policy accept;
  ip daddr {admin} tcp dport {p["https"]} ip saddr != @admin counter drop
  ip daddr {src} tcp dport {{ {ports} }} ip saddr != @source counter drop
  ip daddr {src} udp dport {udp} ip saddr != @source counter drop
 }}
}}
"""
    return rules


def check_ingress(c):
    check((HOME / "ingress.nft").read_text() == ingress_rules(c), "Изменены правила SOC на диске")
    check(
        run("nft", "-s", "-nn", "list", "table", "inet", "soc_ingress", capture=True)
        == (HOME / "ingress.active").read_text().strip(),
        "Изменены действующие правила SOC",
    )
    dependencies = run(
        "systemctl", "show", "-p", "Requires", "--value", "docker.service", capture=True
    ).split()
    check(
        "soc-ingress.service" in dependencies, "Для Docker не задана зависимость от сетевых ограничений SOC"
    )


def tune_udp(live=Path("/proc/sys/net/core/rmem_max"), conf=Path("/etc/sysctl.d/91-soc-udp.conf")):
    """Raise only the ceiling for opt-in sockets. Never change the system default or lower a larger limit."""
    from soc.spool import UDP_BUFFER

    if int(live.read_text()) >= UDP_BUFFER:
        return
    line = f"net.core.rmem_max = {UDP_BUFFER}\n"
    check(
        not conf.is_symlink() and (not conf.exists() or (conf.is_file() and conf.read_text() == line)),
        "Проверьте существующий файл 91-soc-udp.conf и согласуйте лимит UDP",
    )
    save(conf, line, 0o644)
    run("sysctl", "-p", conf)
    check(int(live.read_text()) >= UDP_BUFFER, "Не применён лимит буфера UDP")


def firewall(c):
    f = HOME / "ingress.nft"
    save(f, ingress_rules(c))
    run("nft", "--check", "--file", f)
    run("nft", "--file", f)
    unit = Path("/etc/systemd/system/soc-ingress.service")
    text = f"""[Unit]
Description=SOC ingress ACL
After=firewalld.service
Before=docker.service
Wants=firewalld.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f {f}
ExecReload=/usr/sbin/nft -f {f}

[Install]
WantedBy=multi-user.target
"""
    # This installation targets a dedicated node. Docker must not publish ports if the ACL fails at boot.
    drop = Path("/etc/systemd/system/docker.service.d")
    check(not drop.is_symlink(), "Ссылка вместо каталога systemd")
    if not drop.exists():
        mkdir(drop, 0o755)
    part = drop / "90-soc-ingress.conf"
    requirement = "[Unit]\nRequires=soc-ingress.service\nAfter=soc-ingress.service\n"
    if (
        not unit.is_file()
        or unit.read_text() != text
        or not part.is_file()
        or part.read_text() != requirement
    ):
        save(unit, text, 0o644)
        save(part, requirement, 0o644)
        run("systemctl", "daemon-reload")
    run("systemctl", "enable", "--now", "soc-ingress.service")
    save(
        HOME / "ingress.active",
        run("nft", "-s", "-nn", "list", "table", "inet", "soc_ingress", capture=True) + "\n",
    )
    check_ingress(c)
    tune_udp()
    if int(Path("/proc/sys/vm/max_map_count").read_text()) < 262144:
        save(Path("/etc/sysctl.d/90-soc.conf"), "vm.max_map_count=262144\n", 0o644)
        run("sysctl", "-p", "/etc/sysctl.d/90-soc.conf")
