"""On-demand service credential changes. Restricted to the non-published setup container.

Input is a private pipe. Never print values, server responses or exception bodies.
The CLI snapshots before running this job. User-managed API keys are independent.
"""

import json
import ssl
import sys

import httpx
import psycopg

from . import indexer, wazuh, zabbix
from .settings import CA, clean_error, key, site
from .setup import request

DB = {"soc": "soc", "zabbix": "zabbix", "pgmaint": "postgres"}
INDEX = {"indexer": "admin", "dashboard": "kibanaserver", "shipper": "soc-ingest"}
WAZUH = {"wadmin": "wazuh", "agentreader": "soc-reader", "registrar": "soc-registrar", "manager": "wazuh-wui"}


def inspect_accounts():
    # securityadmin writes the managed internalusers document as a whole.
    # Abort if a local administrator has created or extended any unmanaged account.
    with indexer.client(admin=True) as c:
        data = indexer.expect(c.get("/_plugins/_security/api/internalusers"))
        wanted = {"soc-ingest": ["soc-shipper"], "admin": ["admin"], "kibanaserver": []}
        if set(data) != set(wanted):
            raise ValueError("Indexer account set")
        for name, roles in wanted.items():
            r = data[name]
            if (
                not r.get("reserved")
                or r.get("backend_roles") != roles
                or r.get("attributes")
                or r.get("opendistro_security_roles")
                or r.get("hidden")
                or r.get("description")
            ):
                raise ValueError("Indexer account drift")


def apply(values):
    if "indexer" in values:
        inspect_accounts()
    if "zadmin" in values:
        with zabbix.Zabbix() as z:
            z.login(site()["zabbix_login"], key("zadmin"))
            rows = z.call(
                "user.get",
                filter={"username": ["soc-reader", site()["zabbix_login"]]},
                output=["userid", "username"],
            )
            users = {r["username"]: r["userid"] for r in rows}
            z.call("user.update", userid=users["soc-reader"], passwd=values["zreader"])
            z.call(
                "user.update",
                userid=users[site()["zabbix_login"]],
                current_passwd=key("zadmin"),
                passwd=values["zadmin"],
            )
        print("Zabbix · 2", flush=True)
    if "manager" in values:
        with wazuh.api("wazuh-wui", "manager") as c:
            users = {u["username"]: str(u["id"]) for u in request(c.get("/security/users"))}
            # Change the identity used for this connection last.
            for name, login in WAZUH.items():
                request(c.put("/security/users/" + users[login], json={"password": values[name]}))
        print("Wazuh API · 4", flush=True)
    if "pgmaint" in values:
        with psycopg.connect(
            host="db", dbname="postgres", user="pgmaint", password=key("pgmaint"), connect_timeout=5
        ) as db:
            with db.transaction():
                db.execute("SET LOCAL password_encryption = 'scram-sha-256'")
                # Use libpq 18, which passes a SCRAM verifier to PostgreSQL.
                for role in DB:
                    db.pgconn.change_password(role.encode(), values[role].encode())
        print("PostgreSQL · 3", flush=True)


def retired(values):
    """Verify revocation once per changed local service identity, after positive tests."""
    checked = 0
    if "pgmaint" in values:
        for role, dbname in DB.items():
            try:
                with psycopg.connect(
                    host="db", dbname=dbname, user=role, password=values[role], connect_timeout=5
                ):
                    raise RuntimeError("Old PostgreSQL login accepted")
            except psycopg.OperationalError as exc:
                if exc.sqlstate != "28P01" and "password authentication failed" not in str(exc):
                    raise
            checked += 1
    if "indexer" in values:
        with indexer.client(admin=True) as c:
            for name, login in INDEX.items():
                if c.get("/_plugins/_security/authinfo", auth=(login, values[name])).status_code != 401:
                    raise RuntimeError("Indexer credential not rejected")
                checked += 1
    if "manager" in values:
        with httpx.Client(verify=ssl.create_default_context(cafile=CA), timeout=12, trust_env=False) as c:
            for name, login in WAZUH.items():
                r = c.post(
                    "https://wazuh.manager:55000/security/user/authenticate?raw=true",
                    auth=(login, values[name]),
                )
                if r.status_code != 401:
                    raise RuntimeError("Wazuh credential not rejected")
                checked += 1
    if "zadmin" in values:
        with zabbix.Zabbix() as z:
            for name, login in [("zreader", "soc-reader"), ("zadmin", site()["zabbix_login"])]:
                try:
                    z.login(login, values[name])
                except zabbix.RPCError as exc:
                    if (
                        not str(exc).startswith(("user.login -32602 ", "user.login -32500 "))
                        or "password" not in str(exc).lower()
                    ):
                        raise
                else:
                    raise RuntimeError("Zabbix legacy login")
                checked += 1
                z.login(login, key(name))
                z.logout()
    print("Отклонено прежних служебных паролей", checked)


if __name__ == "__main__":
    try:
        {"apply": apply, "retired": retired}[sys.argv[1]](json.load(sys.stdin))
    except Exception as exc:
        print("Ротация ·", clean_error(exc), file=sys.stderr)
        sys.exit(1)
