"""Preflight checks and active, authenticated acceptance of the installed stack."""

import json
import re
import socket
import ssl
import time
from datetime import datetime
from pathlib import Path
from xml.etree import ElementTree as ET

from . import advisor
from .common import (
    CERT,
    CFG,
    HOME,
    KEYS,
    ROOT,
    SERVICES,
    VERSION,
    check,
    dc,
    dump,
    now,
    obj,
    run,
    save,
    sha,
)
from .inputs import check_site
from .platform_image import verify_active


def setup(mode, first=False, *, previous_site=None):
    baseline = None
    if previous_site is not None:
        check(mode == "migrate", "Передача прежних настроек доступна только при миграции")
        fields = ("source_ip", "source_networks", "syslog_routes", "sources", "ports")
        baseline = dump({field: previous_site[field] for field in fields})
    dc(
        "run",
        "--rm",
        "-T",
        "--no-deps",
        "setup",
        "python",
        "-m",
        "soc.setup",
        mode,
        *(["--first"] if first else []),
        *(["--previous-intake"] if baseline else []),
        stdin=baseline,
    )


def files():
    for name in ("config", "rules", "decoders", "dashboards", "certs", "secrets", "agent-media"):
        if name == "agent-media" and not (HOME / name).exists():
            continue  # Installations before 0.1.6 did not have this directory.
        parent = HOME / name
        check(parent.is_dir() and not parent.is_symlink(), "Недопустимый каталог " + str(parent))
        for p in parent.iterdir():
            check(not p.is_symlink(), "Символическая ссылка " + p.name)
            if (
                p.is_file()
                and not p.name.startswith(".")
                and p.suffix not in (".tmp", ".prev", ".bak", ".new", ".csr", ".ext")
            ):
                yield p


def fingerprints():
    return {str(p.relative_to(HOME)): sha(p) for p in files()}


def changes(old, new):
    return sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))


def source_files():
    for folder in ("config", "rules", "decoders", "dashboards"):
        for p in (ROOT / folder).glob("*"):
            if p.is_file() and p.suffix not in (".md", ".in") and "example" not in p.name:
                yield p


def source_map():
    return {str(p.relative_to(ROOT)): sha(p) for p in source_files()}


def prepare_updates(prior, apply):
    # Three-way comparison. Preserve local changes, store a new vendor version alongside the edited file.
    base = prior.get("defaults", {})
    decisions = {}
    for src in source_files():
        rel = src.relative_to(ROOT).as_posix()
        active = HOME / rel
        check(not active.is_symlink(), "Недопустимая ссылка " + rel)
        current = sha(active) if active.is_file() else None
        incoming = sha(src)
        if rel == "config/legacy-xp.js":
            # render() substitutes xp_agents and strips the test-only registration callback.
            # Compare the installed output to its own known fingerprint, not to the vendor input.
            check(
                current and current == prior.get("files", {}).get(rel),
                "Сверьте изменения сгенерированного файла config/legacy-xp.js перед обновлением",
            )
            if base.get(rel) != incoming:
                decisions[rel] = "render"
            continue
        if current == incoming or base.get(rel) == incoming:
            continue
        if not current and rel not in base:
            decisions[rel] = "add"
        elif current and current == base.get(rel):
            decisions[rel] = "upgrade"
        else:
            decisions[rel] = "review .new"
            active = active.with_name(active.name + ".new")
        if apply:
            save(active, src.read_bytes(), 0o755 if src.suffix == ".sh" else 0o644)
    return decisions


def code_id():
    import hashlib

    h = hashlib.sha256()
    for item in (
        "compose.yaml",
        "Dockerfile",
        "VERSION",
        "requirements.lock",
        "manifests/images.json",
        "config/nginx.conf.in",
    ):
        h.update(bytes.fromhex(sha(ROOT / item)))
    return h.hexdigest()


def host_checks():
    info = json.loads(run("docker", "info", "--format", "{{json .SecurityOptions}}", capture=True))
    check("name=selinux" in info, "Включите интеграцию Docker с SELinux, см. bootstrap-host.sh")


def validate_wazuh():
    """Validate the mounted inputs with the pinned vendor executables, outside the live volumes."""
    # The official image populates internal_options.conf in 0-wazuh-init.
    # Do not start /init, connect to the network, mount client.keys or modify any production volume.
    from tools.images import image_id, tag

    meta = obj(ROOT / "manifests/images.json")["wazuh-manager"]
    digest = image_id(tag(meta))
    check(digest in {meta["config"], meta["digest"]}, "Не удалось проверить образ Wazuh Manager")
    script = """cd /var/ossec
cp -a data_tmp/exclusion/var/ossec/etc/. etc/
cp -R /validation/. etc/
chown -R wazuh:wazuh etc/lists
chown -R root:wazuh etc/rules etc/decoders etc/ossec.conf
chmod -R g+rX etc/rules etc/decoders etc/ossec.conf
for d in wazuh-analysisd wazuh-logcollector wazuh-remoted wazuh-modulesd wazuh-syscheckd; do
    if ! bin/"$d" -t >/tmp/result 2>&1 || grep -Eq ': (ERROR|CRITICAL|WARNING):' /tmp/result; then
        echo "SOC · $d -t"
        grep -E ': (ERROR|CRITICAL|WARNING):' /tmp/result | head -n 5
        exit 1
    fi
done"""
    run(
        "docker",
        "run",
        "--pull=never",
        "--rm",
        "--network",
        "none",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit=96",
        "--memory=512m",
        "--entrypoint",
        "/bin/bash",
        "-v",
        str(HOME / "rules") + ":/validation/rules:ro,z",
        "-v",
        str(HOME / "decoders") + ":/validation/decoders:ro,z",
        "-v",
        str(CFG / "ossec.conf") + ":/validation/ossec.conf:ro,z",
        digest,
        "-ec",
        script,
        timeout=120,
    )
    print("Wazuh · проверены правила, декодеры и конфигурация пяти служб")


def validate(c):
    check_site(c)
    import yaml

    check(
        (HOME.stat().st_mode & 0o077) == 0
        and (KEYS.stat().st_mode & 0o077) == 0
        and (CERT.stat().st_mode & 0o077) == 0,
        "Права служебных каталогов",
    )
    rule_ids = set()
    for p in files():
        if p.parent == KEYS or p.suffix == ".key":
            check(not (p.stat().st_mode & 0o037), "Недопустимые права секрета " + p.name)
        if p.parent in (CERT, KEYS):
            continue
        if p.suffix == ".json":
            obj(p)
        if p.suffix == ".sh":
            run("bash", "-n", p)
        if p.suffix in (".yml", ".yaml"):
            check(isinstance(yaml.safe_load(p.read_bytes()), dict), "Некорректный YAML " + p.name)
        if p.suffix in (".xml", ".conf") and p.name != "nginx.conf":
            data = p.read_text()
            check("<!DOCTYPE" not in data.upper(), "Недопустимый DTD")
            tree = ET.fromstring("<root>" + data + "</root>")
            if p.parent == HOME / "rules":
                for r in tree.iter("rule"):
                    n = r.get("id", "")
                    check(
                        n.isdigit() and n not in rule_ids and 100000 <= int(n) <= 999999,
                        "Ошибка или повтор ID правила " + n,
                    )
                    rule_ids.add(n)
            if p.name == "ossec.conf":
                check(
                    tree.find("ossec_config") is not None
                    and not tree.findall(".//active-response/command")
                    and tree.findtext(".//global/logall_json") == "yes",
                    "Для SOC обязателен пассивный режим с JSON-архивом",
                )
    check((HOME / "dashboards/soc.ndjson").stat().st_size > 0, "Нет дашбордов SOC")
    for part in ("rules", "decoders"):
        for f in (HOME / part).iterdir():
            check(
                f.is_file() and not f.is_symlink(), "В каталоге " + part + " допустимы только обычные файлы"
            )
            if f.name.endswith(".xml"):
                check(
                    re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.xml", f.name)
                    and f.name not in ("local_rules.xml", "local_decoder.xml"),
                    "Проверьте имя XML " + f.name,
                )
    dc("config", "--quiet")
    advisor.validate()
    validate_wazuh()
    setup("validate")
    dc("run", "--rm", "-T", "--no-deps", "--entrypoint", "nginx", "edge", "-t")


def components(old, c, modified, code_changed=False, image_changed=False):
    changed = set()
    if code_changed:
        changed.update(SERVICES)
    if image_changed:
        changed.update(("soc", "worker", "receiver"))
    for item in modified:
        folder, name = item.split("/", 1)
        if folder in ("rules", "decoders"):
            changed.add("wazuh.manager")
        if folder == "config":
            if name in ("ossec.conf", "manager-start.sh", "legacy-xp.js"):
                changed.add("wazuh.manager")
            elif name.startswith("dashboard"):
                changed.add("wazuh.dashboard")
            elif name == "indexer.yml":
                changed.add("wazuh.indexer")
            elif name == "init-db.sh":
                pass  # applies only to an empty database
            elif name == "nginx.conf":
                changed.add("edge")
            elif name == "rules.json":
                changed.update(("soc", "worker", "receiver"))
            elif name not in ("assets.json", "site.json"):
                changed.update(("soc", "worker", "receiver"))
        if folder == "certs":
            if name in ("manager.pem", "indexer.pem", "dashboard.pem", "admin.pem", "edge-ca.pem"):
                changed.add("worker")
            if name.startswith("edge."):
                changed.update(("edge", "receiver", "worker"))
            elif name.startswith("manager."):
                changed.add("wazuh.manager")
            elif name.startswith("indexer.") or name.startswith("admin."):
                changed.add("wazuh.indexer")
            elif name.startswith("dashboard."):
                changed.add("wazuh.dashboard")
            elif name == "ldap-ca.pem":
                changed.add("soc")
            elif name == "syslog-ca.pem":
                changed.add("receiver")
            elif name == "ca.pem":
                changed.update(SERVICES)
        if folder == "agent-media":
            changed.add("soc")
        if folder == "secrets" and name.endswith("-auth.conf"):
            changed.add("edge")
    diff = set(changes(old, c))
    if "ports" in diff:
        p = set(changes(old["ports"], c["ports"]))
        if "https" in p:
            changed.add("edge")
        if p.intersection({"agent", "enroll"}):
            changed.add("wazuh.manager")
        if any(k.startswith("syslog") for k in p):
            changed.add("receiver")
    if "profile" in diff:
        changed.update(("db", "wazuh.manager", "wazuh.indexer", "wazuh.dashboard"))
    if "timezone" in diff:
        changed.update(("soc", "worker", "receiver", "zabbix", "zabbix-web"))
    if diff.intersection({"fqdn", "admin_networks", "admin_ip"}):
        changed.add("edge")
    if diff.intersection({"source_ip", "online_feeds"}):
        changed.add("wazuh.manager")
    if diff.intersection({"xp_agents"}):
        changed.update(("wazuh.manager", "worker"))
    if diff.intersection({"queue_mb", "queue_records", "source_ip", "syslog_routes", "tls_clients"}):
        changed.add("receiver")
    if diff.intersection(
        {
            "sources",
            "sites",
            "max_lag",
            "clock_skew",
            "notifications",
            "onboarding",
            "source_networks",
            "source_ip",
        }
    ):
        changed.update(("soc", "worker", "receiver"))
    if diff.intersection({"session_minutes", "auth", "ldap", "fqdn", "admin_ip", "ports", "syslog_routes"}):
        changed.add("soc")
    if diff.intersection({"raw_days", "retention_days", "admin_ip", "expected_eps"}):
        changed.add("worker")
    return [s for s in SERVICES if s in changed]


def running():
    rows = dc("ps", "--all", "--format", "json", capture=True)
    parts = (
        json.loads(rows) if rows.startswith("[") else [json.loads(x) for x in rows.splitlines() if x.strip()]
    )
    return {
        p["Service"]: p
        for p in parts
        if not p.get("OneOff", False) and p["Service"] in SERVICES and "-run-" not in p.get("Name", "")
    }


def readiness(c, wait=180, fresh_after=None, *, worker_version=VERSION):
    limit = time.monotonic() + wait
    base = Path(c["data"]) / "status"
    required = {"watchdog", "indexer", "registry", "publication", "agents", "archives"}
    # An automatic pre-upgrade backup restarts the installed worker before migration.
    # Only known, earlier releases lack this task. Normal health checks always use VERSION.
    if worker_version not in {"0.1.0", "0.1.1", "0.1.2", "0.1.3", "0.1.4", "0.1.5"}:
        required.add("netbios")
    if "zabbix" in c["sources"]:
        required.add("zabbix")
    last = None
    while True:
        failed = []
        rows = running()
        for s in SERVICES:
            v = rows.get(s, {})
            if v.get("State") != "running" or v.get("Health") not in ("healthy", "", None):
                failed.append(s)
        for label in ("worker", "syslog"):
            try:
                doc = obj(base / (label + ".json"))
                ts = datetime.fromisoformat(doc["at"]).timestamp()
                if abs(time.time() - ts) > 45 or fresh_after and ts < fresh_after:
                    failed.append(label + " heartbeat")
                if label == "worker":
                    jobs = doc["checks"]
                    failed.extend(sorted(required - set(jobs)))
                    for k, v in jobs.items():
                        if not v.get("ok"):
                            failed.append(k)
                    if jobs.get("indexer", {}).get("result", {}).get("status") == "red":
                        failed.append("red")
                elif doc.get("error") or doc.get("mirror", {}).get("exhausted"):
                    failed.append("syslog.delivery")
            except (OSError, ValueError, KeyError, TypeError):
                failed.append(label + " status")
        if not failed:
            break
        if failed != last:
            print("Ожидание", ", ".join(failed), flush=True)
        last = failed
        if time.monotonic() >= limit:
            raise RuntimeError("Не готовы компоненты " + ", ".join(failed))
        time.sleep(4)
    return rows


def health(c, wait=180, fresh_after=None, check_defaults=False, *, require_advisor=False):
    host_checks()
    run("firewall-cmd", "--state")
    run("systemctl", "is-active", "--quiet", "soc-ingress.service")
    from .provision import check_ingress

    check_ingress(c)
    rows = readiness(c, wait, fresh_after)
    verify_active(ROOT, rows)
    dc("exec", "-T", "edge", "nginx", "-t")
    dc("exec", "-T", "wazuh.manager", "/var/ossec/bin/wazuh-analysisd", "-t")
    setup("verify", check_defaults)
    ctx = ssl.create_default_context(cafile=str(CERT / "edge-ca.pem"))
    with socket.create_connection((c["admin_ip"], c["ports"]["https"]), timeout=10) as s:
        with ctx.wrap_socket(s, server_hostname=c["fqdn"]) as tls:
            cert = tls.getpeercert()
            check(ssl.cert_time_to_seconds(cert["notAfter"]) > time.time() + 86400, "Скоро истечёт TLS")
            print("TLS", tls.version(), cert["notAfter"])
    count = len(rows)
    if advisor.enabled():
        if advisor.healthy(wait):
            print("Помощник SOC · проверены образ и каталог через сокет портала")
            count += 1
        else:
            warning = "Помощник SOC недоступен. Основные службы прошли проверку."
            check(not require_advisor, warning)
            print(warning)
    print("SOC", VERSION, "·", count, "компонентов · проверки завершены")


def complete(c, image, first=False):
    wapi = Path(c["data"]) / "wapi"
    check((wapi / "security/rbac.db").is_file(), "База ролей Wazuh не найдена")
    # Do not trigger initial password provisioning on subsequent starts.
    save(wapi / ".soc-managed", "1\n")
    if first:
        save(HOME / "initialized", now() + "\n")
        (KEYS / "portal").unlink(missing_ok=True)
    data = dict(
        ready=True,
        version=VERSION,
        applied=now(),
        config=c,
        image=image,
        advisor=advisor.enabled(),
        defaults=source_map(),
        files=fingerprints(),
        deployment=code_id(),
    )
    save(HOME / "installed.json", dump(data))
    (HOME / "pending.json").unlink(missing_ok=True)
    # Commit the accepted non-secret settings only after a successful functional check.
    for name in ("config", "rules", "decoders", "dashboards"):
        (HOME / "accepted" / name).mkdir(parents=True, exist_ok=True, mode=0o700)
        for p in (HOME / name).iterdir():
            if p.is_file() and str(p.relative_to(HOME)) in data["files"]:
                save(HOME / "accepted" / name / p.name, p.read_bytes(), 0o600)
