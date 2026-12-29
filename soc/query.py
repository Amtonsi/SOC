"""The same scope is applied to overview counts, evidence, drill-down and exports."""

from datetime import datetime, timedelta
from typing import Literal

from fastapi import HTTPException
from pydantic import Field, model_validator

from .auth import Input
from .indexer import coverage
from .settings import site, utc

SECTIONS = {
    "overview": ("Обзор SOC", []),
    "ot": ("АСУ ТП", []),
    "incidents": ("Инциденты", []),
    "assets": ("Активы", []),
    "systems": ("Windows и Linux", ["windows", "linux", "agent"]),
    "accounts": ("Учётные записи", ["password", "policy"]),
    "usb": ("СНИ и USB", ["usb"]),
    "network": ("Cisco и сети", ["cisco", "syslog"]),
    "protection": ("Kaspersky", ["kaspersky"]),
    "integrity": ("Целостность и уязвимости", ["integrity"]),
    "zabbix": ("Zabbix", ["zabbix"]),
    "health": ("Состояние SIEM", ["soc"]),
    "reports": ("Отчётность", []),
}
STATES = {
    "accounts": ("password", "snapshot"),
    "usb": ("usb", "device:%"),
    "protection": ("kaspersky", "protection"),
    "zabbix": ("zabbix", "metrics"),
    "integrity": ("integrity", "finding:%"),
    "systems": ("agent", "connection"),
}
STATUS = ("new", "investigating", "waiting", "contained", "closed", "false_positive")


class Filters(Input):
    section: str = Field(default="overview", max_length=20)
    hours: int = Field(default=24, ge=1, le=87600)
    start: datetime | None = None
    end: datetime | None = None
    site: str = Field(default="", max_length=48)
    zone: Literal["", "IT", "OT", "DMZ"] = ""
    object: str = Field(default="", max_length=256)
    segment: str = Field(default="", max_length=96)
    asset: str = Field(default="", max_length=80)
    source: str = Field(default="", max_length=48)
    q: str = Field(default="", max_length=150)
    status: str = Field(default="", max_length=32)
    priority: int = Field(default=0, ge=0, le=4)
    kind: str = Field(default="", max_length=96)
    rule: str = Field(default="", max_length=96)
    quality: str = Field(default="", max_length=32)
    clock: Literal["event", "receipt"] = "event"
    synthetic: bool = False
    offset: int = Field(default=0, ge=0, le=1000000)
    limit: int = Field(default=50, ge=1, le=200)

    @model_validator(mode="after")
    def validate_time(self):
        if self.section not in SECTIONS:
            raise ValueError("Нет раздела")
        if any(t and t.tzinfo is None for t in (self.start, self.end)):
            raise ValueError("Укажите часовой пояс")
        if self.start and self.end and self.start >= self.end:
            raise ValueError("Некорректный период")
        if self.status and self.status not in (*STATUS, "open"):
            raise ValueError("Статус")
        return self


class Scope:
    def __init__(self, identity, f):
        self.f = f
        end = f.end or utc() + timedelta(seconds=1)
        start = f.start or end - timedelta(hours=f.hours)
        if start >= end or end - start > timedelta(days=3660):
            raise HTTPException(422, "Проверьте период")
        self.args = dict(
            f.model_dump(),
            start=start,
            end=end,
            rolesites=identity.sites,
            ot=identity.role == "ot",
            sources=SECTIONS[f.section][1],
            step=max(60, int((end - start).total_seconds() / 36)),
        )
        self.user = identity
        self.time = "received" if f.clock == "receipt" else "ts"

    def where(self, table, window=True):
        f = self.f
        clauses = []
        if "*" not in self.user.sites:
            clauses.append("site=ANY(%(rolesites)s::text[])")
        if self.user.role == "ot":
            clauses.append("zone='OT'")
        for k in ("site", "zone", "segment"):
            if getattr(f, k):
                clauses.append(k + "=%(" + k + ")s")
        if f.object:
            # Use current inventory ownership, keeping the historical site and zone restrictions above.
            membership = "extra->>'object'=%(object)s"
            clauses.append(
                membership if table == "asset" else "asset IN (SELECT id FROM asset WHERE " + membership + ")"
            )
        if f.asset:
            clauses.append(("id" if table == "asset" else "asset") + "=%(asset)s")
        if table == "asset":
            if not f.synthetic:
                clauses.append("id NOT IN (SELECT asset FROM device_binding WHERE synthetic)")
            if f.q:
                clauses.append(
                    "strpos(lower(concat_ws(' ',id,name,(SELECT netbios FROM asset_netbios n WHERE n.asset=asset.id),segment,owner,os,host(address),agent,extra::text)),lower(%(q)s))>0"
                )
        else:
            clauses.append("synthetic=%(synthetic)s")
            if f.priority:
                clauses.append("priority=%(priority)s")
            if table == "event":
                if window:
                    clauses.append(self.time + ">=%(start)s")
                clauses.append(self.time + "<%(end)s")
                if self.args["sources"]:
                    more = (
                        " OR kind='file.access'"
                        if f.section == "usb"
                        else " OR kind IN ('admin.policy','account.changed','auth.lock','admin.group')"
                        if f.section == "accounts"
                        else ""
                    )
                    clauses.append("(source=ANY(%(sources)s::text[])" + more + ")")
                for k in ("kind", "source", "quality"):
                    if getattr(f, k):
                        clauses.append(k + "=%(" + k + ")s")
                if f.q:
                    clauses.append(
                        "(strpos(lower(concat_ws(' ',id,asset,title,source,kind,subject,data::text)),lower(%(q)s))>0 "
                        "OR asset IN (SELECT asset FROM asset_netbios WHERE strpos(lower(netbios),lower(%(q)s))>0))"
                    )
                if f.rule:
                    clauses.append(
                        "EXISTS(SELECT 1 FROM evidence ev JOIN incident inc ON inc.id=ev.incident_id WHERE ev.event_id=event.id AND inc.rule=%(rule)s)"
                    )
            else:
                clauses.extend(["last_seen>=%(start)s", "first_seen<%(end)s"])
                if f.q:
                    clauses.append(
                        "(strpos(lower(concat_ws(' ',id,asset,title,rule,owner,mitre)),lower(%(q)s))>0 "
                        "OR asset IN (SELECT asset FROM asset_netbios WHERE strpos(lower(netbios),lower(%(q)s))>0))"
                    )
                if f.status == "open":
                    clauses.append("status NOT IN ('closed','false_positive')")
                elif f.status:
                    clauses.append("status=%(status)s")
                if f.rule:
                    clauses.append("rule=%(rule)s")
                if f.source or f.kind or self.args["sources"] or f.quality:
                    clauses.append(
                        "id IN (SELECT eventlink.incident_id FROM evidence eventlink JOIN (SELECT id FROM event WHERE "
                        + self.where("event")
                        + ") scoped ON eventlink.event_id=scoped.id)"
                    )
        return " AND ".join(clauses) or "true"

    def fetch(self, db, table, limit=None):
        where = self.where(table)
        select, order = {
            "incident": (
                "id,title,asset,site,zone,segment,rule,owner,status,priority,updated,version,first_seen,last_seen,occurrences,mitre,synthetic",
                "priority,last_seen DESC,id",
            ),
            "event": (
                "id,ts,received,asset,site,zone,segment,source,kind,subject,title,priority,quality,synthetic,indexed,data",
                self.time + " DESC,id",
            ),
            "asset": (
                "*,(SELECT netbios FROM asset_netbios n WHERE n.asset=asset.id) AS netbios",
                "enabled DESC,criticality,name,id",
            ),
        }[table]
        args = dict(self.args, limit=limit or self.f.limit, offset=0 if limit else self.f.offset)
        rows = db.execute(
            f"SELECT {select} FROM {table} WHERE {where} ORDER BY {order} LIMIT %(limit)s OFFSET %(offset)s",
            args,
        ).fetchall()
        if table == "asset":
            return coverage(db, rows, self.f.synthetic)
        if table == "event":
            for row in rows:
                blob = row.pop("data")
                if limit and row["source"] == "policy":
                    row["comparison"] = blob
                row["fields"] = {
                    k: blob[k]
                    for k in (
                        "user",
                        "path",
                        "event_id",
                        "src",
                        "dst",
                        "dport",
                        "protocol",
                        "acl",
                        "model",
                        "serial",
                        "device_id",
                        "code",
                        "severity",
                        "action",
                        "protection",
                        "available",
                        "lastclock",
                        "status",
                        "device",
                    )
                    if k in blob
                }
        return rows

    def metrics(self, db):
        e = self.where("event")
        i = self.where("incident")
        a = self.where("asset")
        args = self.args
        stat = db.execute(
            f"""SELECT count(*) AS events,count(*) FILTER(WHERE quality NOT IN ('ok','receipt_time')) AS degraded,
            count(DISTINCT asset) AS reporting,count(*) FILTER(WHERE priority<=2) AS high,
            count(*) FILTER(WHERE indexed IS NULL) AS pending,max(received) AS latest FROM event WHERE {e}""",
            args,
        ).fetchone()
        stat.update(
            db.execute(
                f"""SELECT count(*) AS incidents,count(*) FILTER(WHERE status NOT IN ('closed','false_positive')) AS active,
            count(*) FILTER(WHERE priority=1 AND status NOT IN ('closed','false_positive')) AS critical,
            count(*) FILTER(WHERE status='new') AS unclaimed FROM incident WHERE {i}""",
                args,
            ).fetchone()
        )
        stat.update(
            db.execute(
                f"SELECT count(*) AS assets,count(*) FILTER(WHERE zone='OT') AS ot FROM asset WHERE {a}", args
            ).fetchone()
        )
        return dict(
            counts=stat,
            trend=db.execute(
                f"""SELECT date_bin(%(step)s*interval '1 second',{self.time},%(start)s) AS at,count(*) AS n,
             count(*) FILTER(WHERE priority<=2) AS high FROM event WHERE {e} GROUP BY 1 ORDER BY 1""",
                args,
            ).fetchall(),
            sources=db.execute(
                f"SELECT source,count(*) AS n,max(received) AS last FROM event WHERE {e} GROUP BY 1 ORDER BY n DESC",
                args,
            ).fetchall(),
            kinds=db.execute(
                f"SELECT kind,count(*) AS n FROM event WHERE {e} GROUP BY 1 ORDER BY n DESC LIMIT 12", args
            ).fetchall(),
            priorities=db.execute(
                f"SELECT priority,count(*) AS n FROM incident WHERE {i} GROUP BY 1 ORDER BY 1", args
            ).fetchall(),
            zones=db.execute(
                f"""SELECT site,zone,segment,count(*) AS n,count(*) FILTER(WHERE criticality=1) AS critical
                   FROM asset WHERE {a} GROUP BY 1,2,3 ORDER BY 1,2,3 LIMIT 500""",
                args,
            ).fetchall(),
            start=args["start"],
            end=args["end"],
            step=args["step"],
            asof=utc(),
        )

    def sessions(self, db, limit=None):
        """The start can precede the period. Stop at loss of continuity or at its upper bound."""
        f = self.f
        if f.section != "usb" or f.source not in ("", "usb") or f.kind and not f.kind.startswith("usb."):
            return []
        from .usb import PRESENCE, TRANSITIONS

        first = Scope(self.user, f.model_copy(update={"kind": ""}))
        args = dict(
            self.args,
            begins=sorted(PRESENCE),
            edges=TRANSITIONS,
            limit=limit or f.limit,
            offset=0 if limit else f.offset,
        )
        rows = db.execute(
            f"""SELECT b.asset,b.site,b.zone,b.segment,b.subject AS device,b.data->>'serial' AS serial,
              b.data->>'model' AS model,b.id AS start_id,b.ts AS started,b.kind AS origin,
              x.id AS end_id,x.ts AS ended,x.kind AS last_kind
          FROM (SELECT * FROM event WHERE {first.where("event", False)}
            AND kind=ANY(%(begins)s::text[]) AND quality<>'future') b
          LEFT JOIN LATERAL (
            SELECT id,ts,received,kind FROM event
            WHERE asset=b.asset AND site=b.site AND zone=b.zone AND synthetic=b.synthetic AND source='usb'
              AND kind=ANY(%(edges)s::text[]) AND quality<>'future'
              AND (subject=b.subject OR kind IN ('usb.collector_gap','usb.collector_ready'))
              AND (ts,received,id)>(b.ts,b.received,b.id) AND {self.time}<%(end)s
            ORDER BY ts,received,id LIMIT 1
          ) x ON true
          WHERE (b.{self.time}>=%(start)s OR x.id IS NULL OR x.{self.time}>=%(start)s)
            AND (%(kind)s='' OR b.kind=%(kind)s OR x.kind=%(kind)s)
          ORDER BY b.{self.time} DESC,b.id LIMIT %(limit)s OFFSET %(offset)s""",
            args,
        ).fetchall()
        for row in rows:
            end = row.pop("last_kind")
            row["origin"] = row["origin"].split(".", 1)[1]
            row["status"] = "open" if not end else "detached" if end == "usb.disconnected" else "interrupted"
            row["seconds"] = (
                int((row["ended"] - row["started"]).total_seconds())
                if row["origin"] == "connected" and row["status"] == "detached"
                else None
            )
        return rows

    def states(self, db, limit=None):
        f = self.f
        if f.section not in STATES:
            return []
        src, sub = STATES[f.section]
        if f.source and f.source != src:
            return []
        # State always refers to the latest observation, never a silently filtered reconstruction of the past.
        where = (
            Scope(self.user, f.model_copy(update={"q": ""})).where("asset") if f.q else self.where("asset")
        )
        match = (
            " AND strpos(lower(concat_ws(' ',a.id,a.name,a.netbios,a.owner,a.segment,a.os,host(a.address),a.extra::text,a.agent,s.subject,s.data::text)),lower(%(q)s))>0"
            if f.q
            else ""
        )
        params = dict(
            self.args, state_source=src, pattern=sub, limit=limit or f.limit, offset=0 if limit else f.offset
        )
        rows = db.execute(
            f"""SELECT s.asset,s.source,s.subject,s.ts,s.received,s.event_id,s.quality,s.data,
            a.name,a.netbios,a.zone,a.segment,a.site,a.expected FROM state s JOIN (SELECT *,(SELECT netbios FROM asset_netbios n WHERE n.asset=asset.id) AS netbios FROM asset WHERE {where}) a ON s.asset=a.id
            WHERE s.synthetic=%(synthetic)s AND s.source=%(state_source)s AND s.subject LIKE %(pattern)s{match}
            ORDER BY s.ts DESC,s.asset,s.subject LIMIT %(limit)s OFFSET %(offset)s""",
            params,
        ).fetchall()
        for row in rows:
            limit = row.pop("expected").get(row["source"], site()["max_lag"])
            if (utc() - row["ts"]).total_seconds() > limit:
                row["quality"] = "stale"
        return rows


def bound_asset(db, user, asset_id):
    asset = db.execute(
        "SELECT a.*,n.netbios FROM asset a LEFT JOIN asset_netbios n ON n.asset=a.id WHERE a.id=%s",
        (asset_id,),
    ).fetchone()
    if not asset or not user.permitted(asset["site"], asset["zone"]):
        raise HTTPException(404, "Актив не найден")
    return asset


def bound_event(db, user, event_id):
    row = db.execute("SELECT * FROM event WHERE id=%s", (event_id,)).fetchone()
    if not row or not user.permitted(row["site"], row["zone"]):
        raise HTTPException(404, "Событие не найдено")
    if user.role != "operator":
        row["original"] = db.execute(
            "SELECT transport,sender,received,digest,payload FROM raw_event WHERE event_id=%s", (event_id,)
        ).fetchone()
    row["cases"] = db.execute(
        """SELECT i.id,i.title,i.rule FROM incident i JOIN evidence v ON v.incident_id=i.id
            WHERE v.event_id=%s AND i.asset=%s AND i.site=%s AND i.zone=%s ORDER BY i.last_seen DESC""",
        (event_id, row["asset"], row["site"], row["zone"]),
    ).fetchall()
    return row


def bound_incident(db, user, case_id, lock=False):
    case = db.execute(
        "SELECT * FROM incident WHERE id=%s" + (" FOR UPDATE" if lock else ""), (case_id,)
    ).fetchone()
    if not case or not user.permitted(case["site"], case["zone"]):
        raise HTTPException(404, "Инцидент не найден")
    if not lock:
        case["evidence"] = db.execute(
            """SELECT e.id,e.asset,e.source,e.kind,e.title,e.ts,e.received,e.quality,r.digest
            FROM event e JOIN evidence v ON v.event_id=e.id LEFT JOIN raw_event r ON r.event_id=e.id
            WHERE v.incident_id=%s AND e.asset=%s AND e.site=%s AND e.zone=%s ORDER BY e.ts,e.received,e.id""",
            (case_id, case["asset"], case["site"], case["zone"]),
        ).fetchall()
        case["timeline"] = db.execute(
            "SELECT ts,actor,action,info FROM timeline WHERE incident_id=%s ORDER BY ts,id", (case_id,)
        ).fetchall()
    return case
