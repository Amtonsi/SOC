"""Official REST and saved objects APIs. Stable document IDs allow replay after a crash."""

import datetime as dt
import json
import re
import ssl
from pathlib import Path

import httpx

from .db import canonical, connect, stream_subject
from .settings import CA, key, site, utc

INDEX = "https://wazuh.indexer:9200"
DASH = "https://wazuh.dashboard:5601/wazuh"


def client(admin=False, dash=False):
    return httpx.Client(
        base_url=DASH if dash else INDEX,
        trust_env=False,
        timeout=40,
        auth=("admin", key("indexer")) if admin else ("soc-ingest", key("shipper")),
        verify=ssl.create_default_context(cafile=CA),
        headers={"osd-xsrf": "true"} if dash else {},
    )


def expect(response):
    if not response.is_success:
        try:
            e = response.json().get("error", {})
            label = e.get("type", "") if isinstance(e, dict) else ""
        except ValueError:
            label = ""
        raise RuntimeError(
            "OpenSearch " + str(response.status_code) + " " + label + " " + response.request.url.path
        )
    return response.json()


KEYWORDS = "id site zone segment asset name netbios source kind subject quality rule status owner mitre os address agent object device protocol src dst action code".split()
PROPERTIES = {k: {"type": "keyword", "ignore_above": 512} for k in KEYWORDS}
PROPERTIES.update({k: {"type": "date"} for k in ("ts", "received", "first_seen", "updated", "indexed_at")})
PROPERTIES.update(
    {
        k: {"type": "long"}
        for k in (
            "priority",
            "occurrences",
            "lag_ms",
            "dport",
            "users",
            "exceeded",
            "never_expires",
            "missing",
            "age_days",
        )
    }
)
PROPERTIES.update(
    synthetic={"type": "boolean"},
    title={"type": "text", "fields": {"raw": {"type": "keyword", "ignore_above": 512}}},
    data={"type": "object", "enabled": False},
)


def provision():
    with client(admin=True) as a:
        security = "/_plugins/_security/api/"
        role = {
            "cluster_permissions": [
                "cluster_composite_ops",
                "cluster:monitor/health",
                "cluster:monitor/stats",
                "cluster:monitor/state",
                "cluster:monitor/nodes/stats",
            ],
            "index_permissions": [
                {
                    "index_patterns": ["soc-events-*", "soc-incidents-v1", "soc-state-v1"],
                    "allowed_actions": ["crud", "create_index", "manage", "indices_monitor"],
                },
                {
                    "index_patterns": [
                        "wazuh-archives-*",
                        "wazuh-alerts-*",
                        "wazuh-states-vulnerabilities-*",
                    ],
                    "allowed_actions": [
                        "read",
                        "indices_monitor",
                        "indices:admin/delete",
                        "indices:admin/get",
                    ],
                },
            ],
        }
        # Never grant deletion of security, inventory or system indices.
        role["index_permissions"][1]["index_patterns"].remove("wazuh-states-vulnerabilities-*")
        role["index_permissions"].append(
            {"index_patterns": ["wazuh-states-vulnerabilities-*"], "allowed_actions": ["read"]}
        )
        expect(a.put(security + "roles/soc_shipper", json=role))
        expect(
            a.put(
                security + "rolesmapping/soc_shipper",
                json={"backend_roles": ["soc-shipper"], "users": ["soc-ingest"]},
            )
        )
        expect(
            a.put(
                "/_index_template/soc-v1",
                json={
                    "index_patterns": ["soc-events-*", "soc-incidents-v1", "soc-state-v1"],
                    "priority": 300,
                    "template": {
                        "settings": {
                            "number_of_replicas": 0,
                            "number_of_shards": 1,
                            "refresh_interval": "2s",
                        },
                        "mappings": {"dynamic": False, "properties": PROPERTIES},
                    },
                },
            )
        )
        for name in ["soc-state-v1", "soc-incidents-v1", "soc-events-" + utc().strftime("%Y.%m.%d")]:
            if a.head("/" + name).status_code == 404:
                expect(a.put("/" + name, json={}))
            elif name == "soc-state-v1":
                # A template does not change an existing registry index during an upgrade.
                expect(
                    a.put("/" + name + "/_mapping", json={"properties": {"netbios": PROPERTIES["netbios"]}})
                )
    with client() as writer:
        if expect(writer.get("/_cluster/health")).get("status") not in ["yellow", "green"]:
            raise RuntimeError("Состояние Indexer")
    print("OpenSearch role, mappings and scoped user verified")


def dashboards(folder=Path("/dashboards")):
    with client(admin=True, dash=True) as c:
        for f in sorted(folder.glob("*.ndjson")):
            content = f.read_bytes()
            objects = [json.loads(line) for line in content.splitlines() if line.strip()]
            response = expect(
                c.post(
                    "/api/saved_objects/_import?overwrite=true",
                    files={"file": (f.name, content, "application/ndjson")},
                )
            )
            if not response.get("success") or response.get("successCount") != len(objects):
                raise RuntimeError(
                    "Импорт Dashboard "
                    + f.name
                    + " "
                    + str(response.get("successCount"))
                    + " ошибочных "
                    + str(len(response.get("errors", [])))
                )
            for d in objects:
                if d["type"] == "dashboard":
                    x = expect(c.get("/api/saved_objects/dashboard/" + d["id"]))
                    if x["attributes"]["title"] != d["attributes"]["title"]:
                        raise RuntimeError("Название Dashboard")
            print("Dashboard", f.name, len(objects), "objects imported and dashboard titles verified")


def multi(c, entries):
    if not entries:
        return
    lines = []
    for index, i, doc in entries:
        lines.extend([canonical({"index": {"_index": index, "_id": str(i)}}), canonical(doc)])
    response = expect(
        c.post(
            "/_bulk",
            content=("\n".join(lines) + "\n").encode(),
            headers={"Content-Type": "application/x-ndjson"},
        )
    )
    if response.get("errors") or len(response["items"]) != len(entries):
        raise RuntimeError(
            "Ошибка пакета "
            + str(
                [
                    o["index"].get("error", {}).get("type")
                    for o in response["items"]
                    if o["index"].get("error")
                ][:2]
            )
        )


def publish(batch=300):
    t = utc()
    with connect() as db, client() as c:
        events = db.execute(
            """SELECT id,ts,received,site,zone,segment,asset,source,kind,subject,title,priority,quality,data,synthetic
            FROM event WHERE indexed IS NULL ORDER BY received,id LIMIT %s FOR UPDATE SKIP LOCKED""",
            (batch,),
        ).fetchall()
        incidents = db.execute(
            """SELECT * FROM incident WHERE indexed IS NULL ORDER BY updated LIMIT 100 FOR UPDATE SKIP LOCKED"""
        ).fetchall()
        # Object names come only from the trusted inventory, not arbitrary sender data.
        pending = events + incidents
        if pending:
            inventory = {
                a["id"]: a["object"]
                for a in db.execute(
                    "SELECT id,extra->>'object' AS object FROM asset WHERE id=ANY(%s::text[])",
                    (list({item["asset"] for item in pending}),),
                ).fetchall()
            }
            for item in pending:
                item["object"] = inventory.get(item["asset"]) or ""
        docs = []
        for e in events:
            e["lag_ms"] = int((e["received"] - e["ts"]).total_seconds() * 1000)
            e["indexed_at"] = t
            for k in ("device", "code", "src", "dst", "dport", "protocol", "action", "age_days"):
                if e["data"].get(k) is not None and type(e["data"][k]) in (str, int):
                    value = e["data"][k]
                    if k in ("dport", "age_days"):
                        # Preserve opaque data but never poison a bulk request with an invalid numeric projection.
                        digits = str(value)
                        if len(digits) > 19 or not digits.isascii() or not digits.isdecimal():
                            continue
                        value = int(digits)
                        if value > (65535 if k == "dport" else 3652500):
                            continue
                    e[k] = value
            docs.append(("soc-events-" + e["received"].strftime("%Y.%m.%d"), e["id"], e))
        for i in incidents:
            docs.append(
                (
                    "soc-incidents-v1",
                    i["id"],
                    dict(i, ts=i["last_seen"], indexed_at=t, source="soc", kind="incident"),
                )
            )
        multi(c, docs)
        if events:
            db.execute(
                "UPDATE event SET indexed=clock_timestamp() WHERE id=ANY(%s)", ([e["id"] for e in events],)
            )
        if incidents:
            db.execute(
                "UPDATE incident SET indexed=clock_timestamp() WHERE id=ANY(%s)",
                ([i["id"] for i in incidents],),
            )
        return len(docs)


def coverage(db, assets, synthetic=False):
    ids = [a["id"] for a in assets]
    if not ids:
        return assets
    vals = db.execute(
        """SELECT asset,source,subject,ts,received,quality,event_id,
           CASE WHEN subject='connection' THEN data->>'status' END AS connection
           FROM state WHERE asset=ANY(%s::text[]) AND subject IN ('snapshot','last','connection')
           AND synthetic=%s""",
        (ids, synthetic),
    ).fetchall()
    streams = {(x["asset"], x["source"]): x for x in vals if x["subject"] == stream_subject(x["source"])}
    pending = set()
    if not synthetic and any("agent" in a["expected"] for a in assets):
        pending = {
            row["asset"]
            for row in db.execute(
                """SELECT asset FROM package_request WHERE asset=ANY(%s::text[])
                   AND stage='issued' AND confirmed_at IS NULL""",
                (ids,),
            )
        }
    pending_states = ("pending", "never_connected")
    now = utc()
    for a in assets:
        availability = []
        for src, limit in a["expected"].items():
            x = streams.get((a["id"], src))
            if not x:
                waiting = (
                    src == "agent" and a["id"] in pending and (now - a["created"]).total_seconds() <= limit
                )
                state = "pending" if waiting else "missing"
            elif (now - x["ts"]).total_seconds() > limit:
                state = "stale"
            elif src == "agent" and x["connection"] != "active":
                state = x["connection"] or "missing"
            else:
                state = x["quality"]
            availability.append(
                dict(
                    source=src,
                    status=state,
                    ts=x["ts"] if x else None,
                    limit=limit,
                    event_id=x["event_id"] if x else None,
                )
            )
        a["streams"] = availability
        a["missing"] = sum(x["status"] not in ("ok", "receipt_time", *pending_states) for x in availability)
        a["status"] = (
            "disabled"
            if not a["enabled"]
            else "unknown"
            if not availability
            else "gap"
            if a["missing"]
            else "pending"
            if any(x["status"] in pending_states for x in availability)
            else "current"
        )
    return assets


def states():
    with connect() as db, client() as c:
        assets = db.execute(
            "SELECT a.*,n.netbios FROM asset a LEFT JOIN asset_netbios n ON n.asset=a.id"
        ).fetchall()
        simulated = {r["asset"] for r in db.execute("SELECT asset FROM device_binding WHERE synthetic")}
        for mode in (False, True):
            coverage(db, [a for a in assets if (a["id"] in simulated) == mode], mode)
        snaps = {
            x["asset"]: x
            for x in db.execute(
                "SELECT * FROM state WHERE NOT synthetic AND source='password' AND subject='snapshot'"
            )
        }
        now = utc()
        docs = []
        for a in assets:
            item = dict(
                a,
                ts=now,
                source="registry",
                object=a["extra"].get("object") or "",
                asset=a["id"],
                kind="asset",
                priority=a["criticality"],
                title=a.get("netbios") or a["name"],
                synthetic=a["id"] in simulated,
            )
            snap = snaps.get(a["id"])
            if snap:
                limit = a["expected"].get("password", site()["max_lag"])
                item["quality"] = "stale" if (now - snap["ts"]).total_seconds() > limit else snap["quality"]
                if item["quality"] == "ok":
                    item.update(
                        users=len(snap["data"]["users"]),
                        exceeded=snap["data"]["exceeded"],
                        never_expires=snap["data"]["never_expires"],
                    )
            docs.append(("soc-state-v1", a["id"], item))
            if len(docs) >= 200:
                multi(c, docs)
                docs = []
        multi(c, docs)
        return len(assets)


def health():
    with client() as c:
        h = expect(c.get("/_cluster/health"))
        return {
            k: h[k]
            for k in (
                "status",
                "number_of_nodes",
                "active_shards",
                "unassigned_shards",
                "number_of_pending_tasks",
            )
        }


def prune_indices(c, cutoff, rawcut, *, only=None):
    """Restrict deletion to complete daily SOC and Wazuh data indices. Both dates must expire."""
    patterns = "soc-events-*,wazuh-alerts-4.x-*,wazuh-archives-4.x-*"
    resp = expect(
        c.get(
            "/" + patterns + "/_settings/index.creation_date",
            params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        )
    )
    deleted = 0
    for name, meta in resp.items():
        if only is not None and name not in only:
            continue
        m = re.fullmatch(r"(soc-events|wazuh-(?:alerts|archives)-4\.x)-(\d{4}\.\d\d\.\d\d)", name)
        if not m:
            continue
        boundary = rawcut if "archives" in name else cutoff
        created = dt.datetime.fromtimestamp(
            int(meta["settings"]["index"]["creation_date"]) / 1000, dt.timezone.utc
        )
        try:
            day = dt.datetime.strptime(m[2], "%Y.%m.%d").date()
        except ValueError:
            continue
        if day < boundary.date() and created < boundary:
            expect(c.delete("/" + name))
            deleted += 1
    return deleted


def retention():
    now = utc()
    policy = site()
    with connect() as db, client() as c:
        cutoff = now - dt.timedelta(days=policy["retention_days"])
        rawcut = now - dt.timedelta(days=policy["raw_days"])
        # Raw evidence under investigation has a legal hold until case retention expires.
        db.execute(
            "DELETE FROM incident WHERE updated<%s AND status IN ('closed','false_positive') AND indexed IS NOT NULL",
            (cutoff,),
        )
        db.execute(
            "DELETE FROM raw_event r WHERE r.received<%s AND NOT EXISTS (SELECT 1 FROM evidence v WHERE v.event_id=r.event_id)",
            (rawcut,),
        )
        db.execute(
            "DELETE FROM event e WHERE e.received<%s AND e.indexed IS NOT NULL AND NOT EXISTS (SELECT 1 FROM evidence v WHERE v.event_id=e.id)",
            (cutoff,),
        )
        # Retire stale projections together with their final event. Otherwise a device or a SID can
        # remain on a card with no evidence behind it after the event retention window has elapsed.
        retired = db.execute(
            """DELETE FROM state s WHERE s.received<%s AND NOT EXISTS
            (SELECT 1 FROM event e WHERE e.id=s.event_id)""",
            (cutoff,),
        ).rowcount
        dead = db.execute("DELETE FROM mirror_pending WHERE created<%s", (rawcut,)).rowcount
        if dead:
            from .db import count

            count(db, "mirror_expired", dead)
        db.execute("DELETE FROM quarantine WHERE received<%s", (rawcut,))
        db.execute("DELETE FROM web_session WHERE expires<now()")
        db.execute("DELETE FROM attempts WHERE since<now()-interval '1 day'")
        deleted = prune_indices(c, cutoff, rawcut)
        expect(
            c.post(
                "/soc-incidents-v1/_delete_by_query?conflicts=proceed",
                json={
                    "query": {
                        "bool": {
                            "filter": [
                                {"terms": {"status": ["closed", "false_positive"]}},
                                {"range": {"updated": {"lt": cutoff.isoformat()}}},
                            ]
                        }
                    }
                },
            )
        )
        return {"removed_indices": deleted, "removed_projections": retired, "at": now.isoformat()}
