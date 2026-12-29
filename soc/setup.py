"""Privileged one-shot jobs. Secrets come from read-only mounts, never command arguments."""

import argparse
import json
import ssl
import sys
import time

import httpx
import psycopg

from . import indexer, wazuh, zabbix
from .db import Asset, bootstrap, connect, matches
from .rules import validate
from .settings import CA, KEYS, clean_error, json_file, key, site


def request(r):
    r.raise_for_status()
    body = r.json()
    if body.get("error") or body.get("data", {}).get("total_failed_items"):
        raise RuntimeError("Wazuh API declined request " + r.request.url.path)
    return body.get("data", {}).get("affected_items", [])


def manager(first=False, rotate=False):
    with wazuh.api("wazuh-wui", "manager") as c:
        users = {u["username"]: u for u in request(c.get("/security/users"))}
        if first or rotate:
            request(c.put("/security/users/" + str(users["wazuh"]["id"]), json={"password": key("wadmin")}))
        user = users.get("soc-reader")
        if user is None:
            request(
                c.post("/security/users", json={"username": "soc-reader", "password": key("agentreader")})
            )
            user = next(u for u in request(c.get("/security/users")) if u["username"] == "soc-reader")
        elif rotate:
            request(c.put("/security/users/" + str(user["id"]), json={"password": key("agentreader")}))
        roles = {r["name"]: r for r in request(c.get("/security/roles"))}
        policy = next(
            p
            for p in request(c.get("/security/policies", params={"limit": 500}))
            if p["name"] == "syscollector_read_syscollector"
        )
        if policy["policy"]["actions"] != ["syscollector:read"]:
            raise ValueError("Неверная политика инвентаризации")
        name = "soc_inventory_reader"
        if name not in roles:
            request(c.post("/security/roles", json={"name": name}))
            roles = {r["name"]: r for r in request(c.get("/security/roles"))}
        role = roles[name]
        if not role.get("policies"):
            request(
                c.post(
                    "/security/roles/" + str(role["id"]) + "/policies",
                    params={"policy_ids": str(policy["id"])},
                )
            )
        elif role["policies"] != [policy["id"]]:
            raise ValueError("Неверная роль инвентаризации")
        desired = {role["id"], roles["agents_readonly"]["id"]}
        actual = set(user.get("roles", []))
        if actual - desired:
            raise ValueError("Неверная роль Wazuh API soc-reader")
        if desired - actual:
            request(
                c.post(
                    "/security/users/" + str(user["id"]) + "/roles",
                    params={"role_ids": ",".join(map(str, sorted(desired - actual)))},
                )
            )

    def admin_check():
        with wazuh.api("wazuh", "wadmin") as c:
            request(c.get("/security/users/me"))

    ready("Manager roles", admin_check, 30)
    # The Manager can invalidate a token minted during the same second as an RBAC change.
    # Reauthenticate the reader only. Never replay a role or password write.
    for attempt in range(4):
        try:
            with wazuh.api() as c:
                request(c.get("/agents", params={"limit": 1}))
                request(c.get("/syscollector/000/packages", params={"limit": 1}))
                for path in ("/security/users?user_ids=1", "/manager/configuration"):
                    denied = c.get(path)
                    if denied.status_code != 403:
                        denied.raise_for_status()
                        raise ValueError("Ожидался запрет чтения параметров Wazuh API")
            break
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 401 or attempt == 3:
                raise
            print("Waiting for Manager reader after role update", flush=True)
            time.sleep(2)
    print("Wazuh API personal service passwords verified, read access scoped")


def registrar():
    """One create permission. No agent deletion, key retrieval or manager administration."""
    label = "soc_create_agent"
    login = "soc-registrar"
    policy = {"actions": ["agent:create"], "resources": ["*:*:*"], "effect": "allow"}
    with wazuh.api("wazuh-wui", "manager") as c:

        def lookup(path, name, field="name"):
            return next(
                (x for x in request(c.get("/security/" + path, params={"limit": 500})) if x[field] == name),
                None,
            )

        entry = lookup("policies", label)
        if entry is None:
            request(c.post("/security/policies", json={"name": label, "policy": policy}))
            entry = lookup("policies", label)
        if not entry or entry["policy"] != policy:
            raise ValueError("Неверная политика регистрации агента")
        role = lookup("roles", label)
        if not role:
            request(c.post("/security/roles", json={"name": label}))
            role = lookup("roles", label)
        if not role["policies"]:
            request(
                c.post(
                    "/security/roles/" + str(role["id"]) + "/policies",
                    params={"policy_ids": str(entry["id"])},
                )
            )
        elif role["policies"] != [entry["id"]]:
            raise ValueError("Неверная роль регистрации агента")
        user = lookup("users", login, "username")
        if not user:
            request(c.post("/security/users", json={"username": login, "password": key("registrar")}))
            user = lookup("users", login, "username")
        if not user["roles"]:
            request(
                c.post("/security/users/" + str(user["id"]) + "/roles", params={"role_ids": str(role["id"])})
            )
        elif user["roles"] != [role["id"]]:
            raise ValueError("Лишние полномочия регистрации")
        if user.get("allow_run_as"):
            raise ValueError("Запрещена смена контекста регистрации")

    def limited():
        with wazuh.api(login, "registrar") as c:
            for path in ("/agents?limit=1", "/manager/configuration"):
                denied = c.get(path)
                if denied.status_code == 403:
                    continue
                denied.raise_for_status()
                # Wazuh 4.x also represents a resource-scoped denial by an empty list.
                if path.startswith("/agents") and denied.status_code == 200:
                    document = denied.json()
                    data = document.get("data", {})
                    print("Registrar list HTTP 200, visible", data.get("total_affected_items"), flush=True)
                    if (
                        document.get("error") == 0
                        and data.get("affected_items") == []
                        and data.get("total_affected_items") == 0
                    ):
                        continue
                raise ValueError("Неверные полномочия регистрации")

    ready("Registrar", limited, 30)
    print("Wazuh agent creation role verified")


def validation():
    from .adapters import REGISTRY

    c = site()
    if not set(c["sources"]) <= set(REGISTRY) - {"agent", "soc", "wazuh"}:
        raise ValueError("Не загружен выбранный адаптер")
    validate(json_file("rules.json"))
    assets = [Asset(**x) for x in json_file("assets.json")]
    if len(assets) != len(set(a.id for a in assets)) or any(a.site not in c["sites"] for a in assets):
        raise ValueError("Проверьте ID активов и площадки")
    from pathlib import Path

    for f in Path("/dashboards").glob("*.ndjson"):
        for line in f.read_bytes().splitlines():
            if not line.strip():
                continue
            obj = json.loads(line)
            if obj["type"] not in ("dashboard", "search", "index-pattern", "visualization") or not obj["id"]:
                raise ValueError(f.name)
            for item in ("visState", "panelsJSON", "optionsJSON"):
                if item in obj["attributes"]:
                    json.loads(obj["attributes"][item])
    print("Configuration validated")


def verify(defaults=False):
    with connect() as db:
        admin = db.execute(
            "SELECT password,enabled,sites,role FROM app_user WHERE login=%s", (site()["admin"],)
        ).fetchone()
        if not admin or not admin["enabled"] or admin["role"] != "admin" or admin["sites"] != ["*"]:
            raise ValueError("Администратор платформы")
        if defaults and (KEYS / "portal").exists() and not matches(admin["password"], key("portal")):
            raise ValueError("Не подтверждён первый пароль администратора")
        for item in site()["syslog_routes"]:
            if not db.execute("SELECT 1 FROM asset WHERE id=%s AND enabled", (item["asset"],)).fetchone():
                raise ValueError("Неизвестный актив маршрута Syslog")
    for u, d in [("pgmaint", "postgres"), ("zabbix", "zabbix"), ("soc", "soc")]:
        with psycopg.connect(host="db", dbname=d, user=u, password=key(u), connect_timeout=5) as db:
            if db.execute("SELECT current_user").fetchone()[0] != u:
                raise ValueError("Подключение БД")
    print("Portal admin and three PostgreSQL roles verified")
    manager()
    registrar()
    with zabbix.Zabbix() as z:
        for u, p in [(site()["zabbix_login"], "zadmin"), ("soc-reader", "zreader")]:
            z.login(u, key(p))
            if not z.call("host.get", output=["hostid"], limit=1):
                raise ValueError("Zabbix host scope")
            z.logout()
    with indexer.client(admin=True) as c:
        for user, p in [("admin", "indexer"), ("kibanaserver", "dashboard"), ("soc-ingest", "shipper")]:
            response = indexer.expect(c.get("/_plugins/_security/authinfo", auth=(user, key(p))))
            if response["user_name"] != user:
                raise ValueError("Пользователь Indexer")
    with indexer.client() as c:
        if c.get("/_plugins/_security/api/internalusers").status_code != 403:
            raise ValueError("Проверка роли Indexer")
    if indexer.health()["status"] not in ("green", "yellow"):
        raise RuntimeError("Indexer is red")
    with indexer.client(admin=True, dash=True) as c:
        doc = indexer.expect(c.get("/api/status"))
        if doc["status"]["overall"]["state"] != "green":
            raise RuntimeError("Dashboard is not green")
    print("Zabbix, Indexer, Dashboard access and role boundaries verified")
    if defaults:
        # Explicit acceptance checks only on a new, local installation with replaced vendor credentials.
        zabbix.check_default()
        with indexer.client(admin=True) as c:
            for name, old in [("admin", "SecretPassword"), ("kibanaserver", "kibanaserver")]:
                if c.get("/_plugins/_security/authinfo", auth=(name, old)).status_code not in (401, 403):
                    raise RuntimeError("Indexer legacy login")
        with httpx.Client(verify=ssl.create_default_context(cafile=CA), timeout=10, trust_env=False) as c:
            for name, old in [("wazuh", "wazuh"), ("wazuh-wui", "wazuh-wui")]:
                if c.post(
                    "https://wazuh.manager:55000/security/user/authenticate?raw=true", auth=(name, old)
                ).status_code not in (401, 403):
                    raise RuntimeError("Manager legacy login")
        print("Default credentials rejected on initialized instance")


def ready(label, fn, timeout=360):
    limit = time.monotonic() + timeout
    while True:
        try:
            return fn()
        except Exception as exc:
            if time.monotonic() >= limit:
                raise
            print("Waiting for", label, clean_error(exc), flush=True)
            time.sleep(6)


def check_manager():
    with wazuh.api("wazuh-wui", "manager") as c:
        request(c.get("/security/users"))


def check_indexer():
    with indexer.client(admin=True) as c:
        if indexer.expect(c.get("/_cluster/health"))["status"] == "red":
            raise RuntimeError("Indexer warm-up")


def check_dash():
    with indexer.client(admin=True, dash=True) as c:
        if indexer.expect(c.get("/api/status"))["status"]["overall"]["state"] != "green":
            raise RuntimeError("Dashboard warm-up")


def check_zabbix():
    with zabbix.Zabbix() as z:
        if not z.call("apiinfo.version").startswith("7.0."):
            raise ValueError("Zabbix version")


def run(mode, first, previous_intake=None):
    if mode == "validate":
        return validation()
    if mode == "verify":
        # Containers without a healthcheck can be running before their HTTP listener is ready.
        ready("Indexer", check_indexer, 120)
        ready("Manager", check_manager, 120)
        ready("Dashboard", check_dash, 150)
        ready("Zabbix", check_zabbix, 120)
        return verify(first)
    if mode == "migrate":
        with connect() as db:
            bootstrap(db, previous_intake)
        return
    if mode == "agents":
        with wazuh.api() as c:
            print(
                json.dumps(
                    request(c.get("/agents", params={"select": "id,name,ip,status,version,os.name"})),
                    ensure_ascii=False,
                )
            )
        return
    if mode == "initialize":
        validation()
        with connect() as db:
            bootstrap(db)
        ready("Indexer", check_indexer)
        indexer.provision()
        ready("Manager", check_manager)
        manager(first)
        registrar()
        ready("Zabbix", check_zabbix)
        zabbix.initialize(first=first)
    if mode in ("initialize", "dashboards"):
        ready("Dashboard", check_dash)
        indexer.dashboards()
    if mode == "initialize":
        indexer.states()
        verify(first)


if __name__ == "__main__":
    arg = argparse.ArgumentParser()
    arg.add_argument(
        "mode",
        choices=["validate", "initialize", "verify", "migrate", "agents", "dashboards"],
        default="initialize",
        nargs="?",
    )
    arg.add_argument("--first", action="store_true")
    arg.add_argument("--previous-intake", action="store_true", help="read legacy routing settings from stdin")
    options = arg.parse_args()
    if options.previous_intake and options.mode != "migrate":
        arg.error("Previous routing is only valid for migration")
    try:
        run(options.mode, options.first, json.load(sys.stdin) if options.previous_intake else None)
    except Exception as exc:
        print("Setup failed:", clean_error(exc), file=sys.stderr)
        raise SystemExit(1) from None
