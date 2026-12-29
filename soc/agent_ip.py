"""Fill a missing address on confirmed packages. Identity and access never depend on this hint."""

from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from time import monotonic

from . import wazuh
from .db import Asset, connect, pending_address, put_asset
from .devices import conflict, inventory, profile_for, record
from .settings import utc

BATCH = 8
# An empty address after a manual edit is intentional. Recheck under the asset lock before writing.
MISSING = """SELECT a.*, b.reported, p.created AS issued
    FROM asset a JOIN device_binding b ON b.asset=a.id
    JOIN package_request p ON p.asset=a.id AND p.agent=a.agent
    WHERE a.enabled AND a.address IS NULL AND a.agent ~ '^[0-9]{3,8}$' AND a.agent !~ '^0+$'
      AND p.stage='issued' AND p.confirmed_at IS NOT NULL AND p.address IS NULL
      AND p.site=a.site AND p.zone=a.zone
      AND b.family='wazuh' AND b.peer=a.agent AND NOT b.synthetic AND b.first_transport='package'
      AND NOT EXISTS(SELECT 1 FROM device_change d WHERE d.asset=a.id AND d.action='asset.update'
        AND d.diff @> '[{"path":"/asset/address"}]'::jsonb)"""


def allowed(row, address):
    if not isinstance(address, str):
        return False
    profile = profile_for(address, "agents")
    if not profile or (profile["site"], profile["zone"]) != (row["site"], row["zone"]):
        return False
    ip = IPv4Address(address)
    net = IPv4Network(profile["network"])
    if ip.is_link_local or ip.is_reserved or ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return False
    return net.prefixlen >= 31 or ip not in (net.network_address, net.broadcast_address)


def table(client, peer, part, fields):
    # A truncated response cannot establish uniqueness. Never mix data from other agent IDs.
    response = client.get("/syscollector/" + peer + "/" + part, params={"limit": 100, "select": fields})
    if response.status_code == 404:
        return []
    response.raise_for_status()
    data = response.json()["data"]
    items = data["affected_items"]
    if len(items) != data["total_affected_items"] or any(x.get("agent_id") != peer for x in items):
        return []
    return items


def choose(client, row, agent):
    addr = agent.get("ip")
    if addr not in (None, "", "any"):
        return (addr, "Wazuh") if allowed(row, addr) else None
    # "any" is the manager registration wildcard. It must never be displayed as an address.
    peer = row["agent"]
    nics = table(client, peer, "netiface", "name,type,state,scan.time")
    active = set()
    now = utc()
    for n in nics:
        if n.get("state") != "up" or n.get("type") not in ("ethernet", "wireless") or not n.get("name"):
            continue
        try:
            when = datetime.fromisoformat(n["scan"]["time"])
        except (KeyError, TypeError, ValueError):
            return None
        if when.tzinfo is None or not max(
            row["issued"] - timedelta(minutes=5), now - timedelta(hours=2)
        ) <= when <= now + timedelta(minutes=5):
            return None
        if n["name"] in active:
            return None
        active.add(n["name"])
    if not active:
        return None
    items = table(client, peer, "netaddr", "iface,address,proto")
    ips = {
        r["address"]
        for r in items
        if r.get("proto") == "ipv4" and r.get("iface") in active and allowed(row, r.get("address"))
    }
    if len(ips) == 1:
        return ips.pop(), "Wazuh Syscollector"
    return None


def assign(old, addr, source):
    with connect() as db:
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (old["id"],))
        row = db.execute(MISSING + " AND a.id=%s", (old["id"],)).fetchone()
        if (
            not row
            or any(row[k] != old[k] for k in ("reported", "agent", "issued"))
            or not allowed(row, addr)
        ):
            return False
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,1))", (addr,))
        if (
            pending_address(db, addr)
            or db.execute("SELECT 1 FROM asset WHERE address=%s::inet", (addr,)).fetchone()
        ):
            conflict(
                db,
                "wazuh",
                row["agent"],
                row,
                row["id"],
                "Адрес подключения уже занят. Карточки не объединены",
            )
            return False
        prior = inventory(row)
        new = Asset(**dict(prior, address=addr))
        put_asset(db, new, "SOC", combined=True)
        record(
            db,
            "SOC",
            "wazuh.address",
            new,
            source + " № " + row["agent"],
            "Получен IPv4-адрес АРМ",
            {"asset": prior},
            {"asset": new.model_dump()},
        )
    return True


def poll(cache):
    """Independent retries keep address lookup off the NetBIOS and log ingestion paths."""
    with connect() as db:
        rows = db.execute(MISSING + " ORDER BY p.confirmed_at DESC").fetchall()
    tick = monotonic()
    for key in set(cache) - {r["agent"] for r in rows}:
        del cache[key]
    due = sorted(
        (r for r in rows if cache.get(r["agent"], 0) <= tick), key=lambda r: cache.get(r["agent"], 0)
    )
    batch = due[:BATCH]
    result = {"checked": len(batch), "changed": 0}
    if not batch:
        return result
    with wazuh.api() as client:
        response = client.get(
            "/agents",
            params={
                "limit": BATCH,
                "select": wazuh.SELECT_FIELDS,
                "agents_list": ",".join(r["agent"] for r in batch),
            },
        )
        response.raise_for_status()
        agents = {
            a["id"]: a for a in response.json()["data"]["affected_items"] if a.get("status") == "active"
        }
        for row in batch:
            peer = row["agent"]
            cache[peer] = tick + 60
            a = agents.get(peer)
            if (
                not a
                or not row["reported"]
                or row["reported"].casefold() != str(a.get("name", "")).casefold()
            ):
                continue
            candidate = choose(client, row, a)
            if candidate and assign(row, *candidate):
                result["changed"] += 1
    return result
