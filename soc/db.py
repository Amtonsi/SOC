"""PostgreSQL repository. Transactions include evidence, state and correlation results."""

import hashlib
import json
import os
import secrets
from datetime import date
from ipaddress import ip_address
from typing import Literal

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .settings import BASE, json_file, key, site

ROLES = ("admin", "analyst", "ot", "auditor", "operator")


def stream_subject(source):
    """Manager heartbeats and password snapshots are independent of the last event in those feeds."""
    return {"agent": "connection", "password": "snapshot"}.get(source, "last")


def connect():
    if os.getenv("SOC_TEST_DSN"):
        return psycopg.connect(os.environ["SOC_TEST_DSN"], row_factory=dict_row)
    return psycopg.connect(
        host=os.getenv("SOC_DB", "db"),
        dbname="soc",
        user="soc",
        password=key("soc"),
        row_factory=dict_row,
        connect_timeout=4,
        options="-c timezone=UTC -c statement_timeout=30000",
    )


def sha(s):
    return hashlib.sha256(s if isinstance(s, bytes) else s.encode()).hexdigest()


def canonical(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        default=lambda v: v.isoformat() if isinstance(v, date) else str(v),
        ensure_ascii=False,
        allow_nan=False,
    )


def audit(db, user, action, entity=None, fields=None, site_id=None):
    db.execute(
        "INSERT INTO audit(actor,action,site,object_id,fields) VALUES (%s,%s,%s,%s,%s)",
        (user, action, site_id, str(entity or ""), Jsonb(fields or {})),
    )


def count(db, k, n=1):
    db.execute(
        "INSERT INTO counters VALUES(%s,%s) ON CONFLICT(metric) DO UPDATE SET value=counters.value+excluded.value",
        (k, n),
    )


def mark(db, k, v):
    db.execute(
        "INSERT INTO checkpoint VALUES(%s,%s) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
        (k, Jsonb(v)),
    )


def previous(db, k, default=None):
    r = db.execute("SELECT value FROM checkpoint WHERE name=%s", (k,)).fetchone()
    return r["value"] if r else default


def password_hash(value):
    if not 14 <= len(value.encode()) <= 128 or not all(
        any(fn(ch) for ch in value)
        for fn in (str.isupper, str.islower, str.isdigit, lambda x: not x.isalnum())
    ):
        raise ValueError("Пароль от 14 до 128 байт. Нужны оба регистра, цифра и специальный символ.")
    salt = secrets.token_bytes(16)
    return "s1:" + salt.hex() + ":" + derive(value, salt)


def derive(value, salt):
    return hashlib.scrypt(value.encode(), salt=salt, n=2**15, r=8, p=3, dklen=32, maxmem=80 * 2**20).hex()


def matches(stored, value):
    if not stored:
        derive(value, b"\0" * 16)
        return False
    scheme, salt, known = stored.split(":")
    return scheme == "s1" and secrets.compare_digest(derive(value, bytes.fromhex(salt)), known)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, str_max_length=256)


class Asset(Strict):
    id: str = Field(pattern=r"^[0-9a-zA-Z_.:-]{1,80}$")
    site: str
    zone: Literal["IT", "OT", "DMZ"]
    segment: str = Field(min_length=1, max_length=96)
    name: str = Field(min_length=1, max_length=160)
    address: str | None = None
    agent: str | None = None
    zabbix: str | None = None
    kaspersky: str | None = None
    kind: str = "АРМ"
    os: str = "Не установлена"
    owner: str = ""
    criticality: int = Field(default=3, ge=1, le=4)
    expected: dict[str, int] = Field(default_factory=dict, max_length=48)
    vlan: int | None = Field(default=None, ge=1, le=4094)
    network: str = ""
    object: str = ""
    enabled: bool = True

    @field_validator("address")
    @classmethod
    def is_ip(cls, v):
        return str(ip_address(v)) if v else None

    @field_validator("agent", "kaspersky", "zabbix")
    @classmethod
    def nonempty(cls, v):
        return v or None


def pending_address(db, address):
    """Call under the same address lock used by automatic and manual registration."""
    return (
        db.execute(
            "SELECT 1 FROM package_request WHERE address=%s::inet AND stage IN ('creating','uncertain')",
            (address,),
        ).fetchone()
        is not None
    )


def put_asset(db, a, user, from_file=False, *, combined=False):
    c = site()
    if a.site not in c["sites"] or any(
        not 1 <= v <= 31536000 or s not in c["sources"] + ["agent", "soc"] for s, v in a.expected.items()
    ):
        raise ValueError("Площадка или интервал источника")
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (a.id,))
    old = db.execute("SELECT * FROM asset WHERE id=%s FOR UPDATE", (a.id,)).fetchone()
    if old and (old["site"] != a.site or old["zone"] != a.zone or old["agent"] and old["agent"] != a.agent):
        raise ValueError("Для переноса актива требуется новое удостоверение и архивирование прежнего")
    fp = sha(canonical(a.model_dump()))
    if from_file and previous(db, "asset:" + a.id) == fp and old:
        return
    if not combined:
        from .devices import binding, inventory, record

        b = binding(db, a.id)
        if b and b["family"] == "syslog" and (a.address != b["peer"] or a.agent):
            raise ValueError("Нельзя менять адрес или назначать агента привязанному источнику")
        if a.address and (not old or str(old["address"]) != a.address):
            db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,1))", (a.address,))
            if pending_address(db, a.address):
                raise ValueError("Адрес зарезервирован для пакета АРМ")
            if db.execute(
                "SELECT 1 FROM device_binding WHERE family='syslog' AND peer=%s AND asset<>%s",
                (a.address, a.id),
            ).fetchone():
                raise ValueError("Адрес уже используется автоматическим маршрутом")
    data = a.model_dump()
    extra = {k: data.pop(k) for k in ("vlan", "object", "network")}
    data.update(extra=Jsonb(extra), expected=Jsonb(a.expected))
    db.execute(
        """INSERT INTO asset(id,name,site,zone,segment,address,agent,zabbix,kaspersky,kind,os,owner,criticality,enabled,expected,extra)
        VALUES(%(id)s,%(name)s,%(site)s,%(zone)s,%(segment)s,%(address)s,%(agent)s,%(zabbix)s,%(kaspersky)s,
               %(kind)s,%(os)s,%(owner)s,%(criticality)s,%(enabled)s,%(expected)s,%(extra)s)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,segment=excluded.segment,address=excluded.address,agent=excluded.agent,
        zabbix=excluded.zabbix,kaspersky=excluded.kaspersky,kind=excluded.kind,os=excluded.os,owner=excluded.owner,
        criticality=excluded.criticality,enabled=excluded.enabled,expected=excluded.expected,extra=excluded.extra""",
        data,
    )
    audit(
        db,
        user,
        "asset.update" if old else "asset.create",
        a.id,
        a.model_dump(),
        a.site,
    )
    if not combined and user != "installer":
        record(
            db,
            user,
            "asset.update" if old else "asset.create",
            a,
            "assets.json" if from_file else "Портал",
            "Изменение реестра" if old else "Добавление в реестр",
            {"asset": inventory(old)} if old else {},
            {"asset": a.model_dump()},
        )
    if from_file:
        mark(db, "asset:" + a.id, fp)


def bootstrap(db, previous_intake=None):
    db.execute((BASE / "schema.sql").read_text())
    c = site()
    if not db.execute("SELECT 1 FROM app_user LIMIT 1").fetchone():
        db.execute(
            "INSERT INTO app_user(login,role,sites,password) VALUES (%s,'admin',%s,%s)",
            (c["admin"], ["*"], password_hash(key("portal"))),
        )
        audit(db, "installer", "admin.create", c["admin"])
    for a in json_file("assets.json"):
        put_asset(db, Asset(**a), "config", True)
    if not db.execute("SELECT 1 FROM asset WHERE id='soc-server'").fetchone():
        put_asset(
            db,
            Asset(
                id="soc-server",
                site=next(iter(c["sites"])),
                name="Сервер SIEM",
                zone="IT",
                segment="SOC",
                address=c["admin_ip"],
                kind="Сервер",
                os="CentOS Stream 10",
                agent="000",
                zabbix="10084",
                expected={"zabbix": 300} if "zabbix" in c["sources"] else {},
                criticality=1,
            ),
            "installer",
        )
    from .devices import publish_intake
    from .rules import policies

    publish_intake(db, previous_intake)
    p = policies()
    h = sha(canonical(p))
    if previous(db, "rules") != h:
        db.execute(
            "INSERT INTO policy_change(actor,digest,document) VALUES ('config',%s,%s)",
            (h, Jsonb(p)),
        )
        audit(db, "config", "rules.publish", h, {"previous": previous(db, "rules")})
        mark(db, "rules", h)
