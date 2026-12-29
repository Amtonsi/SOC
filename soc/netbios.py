"""Read the active Windows computer name from Wazuh Syscollector, never from a DNS suffix or a log."""

import re
from datetime import datetime, timedelta
from time import monotonic

from . import wazuh
from .db import Asset, connect
from .devices import confirmed_agent, inventory, record
from .settings import utc

BATCH = 16


def normalize(raw):
    # Windows supplies the short name. Never silently trim a DNS name, truncate a label or use the enrolled alias.
    if (
        not isinstance(raw, str)
        or len(raw) > 15
        or not raw
        or raw.casefold() in {"unknown", "localhost", "none", "null"}
    ):
        return None
    text = raw.upper()
    if len(text) > 15 or text.isdecimal() or not all(c.isalnum() or c in "-_" for c in text):
        return None
    return text


def assign(db, aid, peer, raw, when):
    name = normalize(raw)
    if not name or not isinstance(when, str):
        return False
    try:
        observed = datetime.fromisoformat(when)
    except ValueError:
        return False
    if observed.tzinfo is None or observed.year < 1970 or observed > utc() + timedelta(minutes=10):
        return False
    # Use the same advisory lock as the card editor. A late response cannot override a stop, a new
    # binding or a newer sample. The name is not a unique identifier across sites or workgroups.
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
    row = db.execute(
        """SELECT a.* FROM asset a
        LEFT JOIN device_binding b ON b.asset=a.id
        LEFT JOIN package_request p ON p.asset=a.id
        WHERE a.id=%s AND a.agent=%s AND a.enabled
          AND (b.asset IS NULL OR (b.family='wazuh' AND NOT b.synthetic AND b.peer=a.agent))
          AND (p.asset IS NULL OR (p.agent=a.agent AND p.stage='issued' AND p.confirmed_at IS NOT NULL))""",
        (aid, peer),
    ).fetchone()
    if not row:
        return False
    last = db.execute("SELECT netbios,scan_at FROM asset_netbios WHERE asset=%s", (aid,)).fetchone()
    if last and last["scan_at"] >= observed:
        return False
    db.execute(
        """INSERT INTO asset_netbios(asset,netbios,scan_at) VALUES (%s,%s,%s)
                  ON CONFLICT(asset) DO UPDATE SET netbios=excluded.netbios,scan_at=excluded.scan_at""",
        (aid, name, observed),
    )
    before = last["netbios"] if last else None
    if before == name:
        return False
    record(
        db,
        "SOC",
        "wazuh.netbios",
        Asset(**inventory(row)),
        "Wazuh № " + peer + " · Syscollector",
        "Изменилось NetBIOS-имя узла" if before else "Получено NetBIOS-имя узла",
        {"asset": {"netbios": before}},
        {"asset": {"netbios": name}},
    )
    return True


def candidates(db):
    return db.execute("""SELECT a.id,a.agent,b.reported,p.stage IS NOT NULL AND p.confirmed_at IS NULL AS pending,
            i.netbios,
            EXISTS(SELECT 1 FROM state s WHERE s.asset=a.id AND NOT s.synthetic
                AND s.received>now()-interval '2 minutes' AND s.source IN ('windows','usb','password','integrity')) AS recent
        FROM asset a LEFT JOIN device_binding b ON b.asset=a.id
        LEFT JOIN package_request p ON p.asset=a.id
        LEFT JOIN asset_netbios i ON i.asset=a.id
        WHERE a.enabled AND a.agent ~ '^[0-9]{3,8}$' AND a.agent !~ '^0+$'
          AND (b.asset IS NULL OR (b.family='wazuh' AND NOT b.synthetic AND b.peer=a.agent))
          AND (a.os ILIKE '%windows%' OR lower(b.platform) IN ('xp','win7','modern','windows')
               OR EXISTS(SELECT 1 FROM state s WHERE s.asset=a.id AND NOT s.synthetic AND s.source='agent'
                        AND s.subject='connection' AND lower(s.data#>>'{os,platform}')='windows'))
        ORDER BY a.id""").fetchall()


def windows(info):
    return isinstance(info, dict) and (
        str(info.get("platform", "")).lower() == "windows"
        or (
            not info.get("platform")
            and re.match(r"^(?:Microsoft )?Windows(?:\s|$)", str(info.get("name", "")), re.I) is not None
        )
    )


def poll(cache):
    """Bound the request rate, keep the archive reader independent and recheck a new source promptly."""
    with connect() as db:
        rows = candidates(db)
    now = monotonic()
    members = {r["agent"] for r in rows}
    for key in cache.keys() - members:
        cache.pop(key)
    due = []
    for r in rows:
        at, recent, _ = cache.get(r["agent"], (0, False, now))
        if now >= at or r["recent"] and not recent and not r["netbios"]:
            due.append((at, r))
    batch = [r for _, r in sorted(due, key=lambda x: x[0])[:BATCH]]
    result = {"checked": len(batch), "changed": 0, "deferred": len(due) - len(batch)}
    if not batch:
        return result
    # The same read-only identity already retrieves installed packages. Only request the OS snapshot.
    with wazuh.api() as client:
        response = client.get(
            "/agents",
            params={
                "agents_list": ",".join(r["agent"] for r in batch),
                "limit": BATCH,
                "select": wazuh.SELECT_FIELDS,
            },
        )
        response.raise_for_status()
        active = {
            x["id"]: x
            for x in response.json()["data"]["affected_items"]
            if x.get("status") == "active" and windows(x.get("os"))
        }
        for r in batch:
            peer = r["agent"]
            # A new event wakes a missing name even if the endpoint was temporarily offline.
            _, was_recent, started = cache.get(peer, (0, False, now))
            if r["recent"] and not was_recent:
                started = now
            early = not r["netbios"] and now - started < 120
            cache[peer] = (now + (3 if early else 60), r["recent"], started)
            a = active.get(peer)
            if not a or r["reported"] and r["reported"].casefold() != str(a.get("name", "")).casefold():
                continue
            if r["pending"]:
                with connect() as db:
                    confirmed_agent(db, r["id"], a)
            # Windows inventory omits os.platform and returns 400 for that selector.
            # The active agent has already reported its platform. Check the inventory OS name too.
            obj = client.get("/syscollector/" + peer + "/os", params={"select": "hostname,os.name,scan.time"})
            if obj.status_code == 404:
                continue
            obj.raise_for_status()
            items = obj.json()["data"]["affected_items"]
            if len(items) != 1:
                continue
            item = items[0]
            if (
                item.get("agent_id") != peer
                or not windows(item.get("os"))
                or not isinstance(item.get("scan"), dict)
            ):
                continue
            with connect() as db:
                if assign(db, r["id"], peer, item.get("hostname"), item["scan"].get("time")):
                    result["changed"] += 1
                    cache[peer] = (now + 60, r["recent"], started)
    return result
