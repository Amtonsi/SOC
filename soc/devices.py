"""Effective device configuration. Only the server can bind a socket peer or a manager ID."""

import ipaddress
import re
from types import SimpleNamespace

from .adapters import Invalid, parse
from .adapters.network import GENERIC, identify
from .db import Asset, Jsonb, audit, canonical, pending_address, put_asset, sha
from .ingest import screen
from .settings import site, stamp


def profile_for(peer, channel):
    c = site()
    policy = c.get("onboarding", {})
    if not policy.get(channel):
        return None
    try:
        addr = ipaddress.IPv4Address(peer)
    except ValueError:
        return None
    if (
        addr.is_multicast
        or addr.is_unspecified
        or addr.is_loopback
        or peer in (c["source_ip"], c["admin_ip"])
    ):
        return None
    allowed = [ipaddress.IPv4Network(n) for n in c["source_networks"]]
    if not any(addr in net for net in allowed):
        return None
    explicit = policy["profiles"]
    if not explicit and len(c["sites"]) == 1:
        explicit = [
            dict(
                network=str(n),
                site=next(iter(c["sites"])),
                zone="IT",
                segment="Сеть " + str(n),
            )
            for n in allowed
        ]
    matches = [p for p in explicit if addr in ipaddress.IPv4Network(p["network"])]
    if not matches:
        return None
    selected = max(matches, key=lambda p: ipaddress.IPv4Network(p["network"]).prefixlen)
    return None if channel != "syslog" and selected.get("synthetic") else selected


def direct_route(addr, transport):
    """A peer assigned to an explicit transport cannot fall through to automatic intake."""
    ip = ipaddress.ip_address(addr)
    assigned = [r for r in site()["syslog_routes"] if ip in ipaddress.ip_network(r["network"])]
    if assigned:
        return next((r for r in assigned if transport == r["transport"]), None)
    p = profile_for(addr, "syslog")
    if p and transport in ("udp", "tcp", "tls"):
        return dict(
            asset="net-" + addr,
            source="syslog",
            automatic=True,
            encoding="cp1251",
            profile=p,
            synthetic=p.get("synthetic", False),
        )
    return None


def inventory(row):
    fields = {k: row[k] for k in Asset.model_fields if k in row}
    if fields.get("address"):
        fields["address"] = str(fields["address"])
    return Asset(**fields, **row.get("extra", {})).model_dump()


def binding(db, aid):
    return db.execute(
        """SELECT b.family,b.peer,b.adapter,b.reported,b.model,b.platform,b.profile,b.first_transport,b.synthetic,
           p.confirmed_at FROM device_binding b LEFT JOIN package_request p ON p.asset=b.asset
           WHERE b.asset=%s""",
        (aid,),
    ).fetchone()


def changes(before, after, path=""):
    rows = []
    if isinstance(before, dict) and isinstance(after, dict):
        for key in sorted(before.keys() | after.keys()):
            pointer = path + "/" + key.replace("~", "~0").replace("/", "~1")
            a, b = before.get(key), after.get(key)
            if isinstance(a, dict) or isinstance(b, dict):
                rows.extend(changes({} if a is None else a, {} if b is None else b, pointer))
            elif a != b and not (a is None and b == ""):
                rows.append(dict(path=pointer, before=a, after=b))
    elif before != after:
        rows.append(dict(path=path, before=before, after=after))
    return rows


def record(db, actor, action, a, origin, reason, before, after):
    diff = changes(before, after)
    if not diff and not action.endswith((".conflict", ".failed")):
        return
    db.execute(
        """INSERT INTO device_change(actor,action,site,zone,asset,name,origin,reason,diff)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (actor, action, a.site, a.zone, a.id, a.name, origin, reason, Jsonb(diff)),
    )
    audit(
        db,
        actor,
        "devices." + action,
        a.id,
        {
            "origin": origin,
            "paths": [r["path"] for r in diff],
            "sha256": sha(canonical(diff)),
        },
        a.site,
    )


def intake_settings(c):
    """Use the same allowlist for the legacy and current site settings."""
    safe = {
        "source_ip": c["source_ip"],
        "source_networks": {str(net): True for net in c["source_networks"]},
        "ports": {
            k: v
            for k, v in c["ports"].items()
            if k in ("syslog_udp", "syslog_tcp", "syslog_tls", "agent", "enroll")
        },
        "sources": {k: True for k in c["sources"]},
        "syslog_routes": {
            r["network"] + "@" + r["transport"]: {
                k: r[k]
                for k in ("source", "asset", "encoding", "relay", "clock_correction_seconds", "synthetic")
                if k in r
            }
            for r in c["syslog_routes"]
        },
    }
    if "onboarding" in c:
        policy = c["onboarding"]
        safe["onboarding"] = {
            **{k: policy[k] for k in ("syslog", "agents", "port_514", "limit")},
            "profiles": {
                p["network"]: {k: p[k] for k in ("site", "zone", "segment", "synthetic") if k in p}
                for p in policy["profiles"]
            },
        }
    return safe


def publish_intake(db, previous_intake=None):
    """Key routes by identity so reordering an unchanged configuration is silent."""
    from .db import mark, previous

    safe = intake_settings(site())
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended('soc-intake',5))")
    before = previous(db, "intake")
    if before == safe:
        return
    fresh = before is None
    if fresh and previous_intake is not None:
        before = intake_settings(previous_intake)
    elif fresh and previous(db, "rules") is not None:
        # An explicit migration baseline is unavailable on a restored older database.
        before = {k: v for k, v in safe.items() if k != "onboarding"}
    if before is not None:
        a = SimpleNamespace(id="", name="Приём и регистрация устройств", site="*", zone="*")
        record(
            db,
            "config",
            "intake.update",
            a,
            "site.json",
            "Добавлены параметры автоматической регистрации"
            if fresh
            else "Изменены настройки приёма устройств",
            {"site.json": before},
            {"site.json": safe},
        )
    mark(db, "intake", safe)


def conflict(db, family, peer, profile, aid, reason):
    # Keep a burst of repeated datagrams from flooding the review queue.
    if db.execute(
        """INSERT INTO device_issue VALUES (%s,%s,%s,clock_timestamp())
        ON CONFLICT(family,peer,reason) DO UPDATE SET last_at=excluded.last_at
        WHERE device_issue.last_at < now()-interval '24 hours' RETURNING peer""",
        (family, peer, reason),
    ).fetchone():
        a = SimpleNamespace(site=profile["site"], zone=profile["zone"], id=aid, name=peer)
        record(db, "SOC", family + ".conflict", a, peer, reason, {}, {})
    return reason


def claim(db, a, b, actor, action, origin, reason):
    put_asset(db, a, actor, combined=True)
    db.execute(
        """INSERT INTO device_binding(asset,family,peer,adapter,reported,model,platform,profile,first_transport,synthetic)
          VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
        (
            a.id,
            b["family"],
            b["peer"],
            b["adapter"],
            b["reported"],
            b["model"],
            b["platform"],
            b["profile"],
            b["first_transport"],
            b.get("synthetic", False),
        ),
    )
    record(db, actor, action, a, origin, reason, {}, dict(asset=a.model_dump(), binding=b))


def quota(db, family):
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,3))", (family,))
    n = db.execute("SELECT count(*) AS n FROM device_binding WHERE family=%s", (family,)).fetchone()["n"]
    if family == "wazuh":
        n += db.execute(
            "SELECT count(*) AS n FROM package_request WHERE stage IN ('creating','uncertain')"
        ).fetchone()["n"]
    return n < site()["onboarding"]["limit"]


def bind_frame(db, item):
    """Return a safe reason on refusal. The caller commits the record together with its first event."""
    peer, transport = item["addr"], item["transport"]
    rule = direct_route(peer, transport)
    if (
        not rule
        or not rule.get("automatic")
        or rule["asset"] != item["asset"]
        or item["peer"] != peer
        or item.get("profile") != rule["profile"]
        or item.get("synthetic") is not rule["synthetic"]
    ):
        return "Изменились правила приёма Syslog"
    p, aid = rule["profile"], rule["asset"]
    try:
        raw = item["raw"]
        label = identify(raw)
        source = label["adapter"]
        if source not in site()["sources"]:
            return "Адаптер отключён"
        event = parse(source, raw, stamp(item["at"]))
        screen(event.data)
        if event.at.year < 1970 or event.at.year > 9998:
            raise Invalid("Дата")
    except (
        ValueError,
        KeyError,
        TypeError,
        AttributeError,
        OverflowError,
        OSError,
        RecursionError,
    ):
        return "Не распознано сообщение Syslog"
    item["source"] = source
    origin = peer + " · " + transport.upper()
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
    prev = db.execute("SELECT * FROM asset WHERE id=%s", (aid,)).fetchone()
    b = binding(db, aid)
    host = label["reported"]
    if not b:
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,1))", (peer,))
        if pending_address(db, peer):
            return conflict(db, "syslog", peer, p, aid, "Адрес зарезервирован для пакета АРМ")
        if prev or db.execute("SELECT 1 FROM asset WHERE address=%s::inet", (peer,)).fetchone():
            return conflict(
                db,
                "syslog",
                peer,
                p,
                aid,
                "Адрес или идентификатор занят. Настройте явный маршрут",
            )
        if not quota(db, "syslog"):
            return conflict(db, "syslog", peer, p, aid, "Лимит автоматических маршрутов Syslog")
        a = Asset(
            id=aid,
            name=(host + " · " if host and host != peer else "") + peer,
            address=peer,
            kind=label["kind"],
            os=label["model"] if source == "cisco" else "Не установлена",
            segment=p["segment"],
            site=p["site"],
            zone=p["zone"],
            network=p["network"],
            expected={} if rule["synthetic"] else {source: 86400},
        )
        b = dict(
            family="syslog",
            peer=peer,
            adapter=source,
            reported=host,
            model=label["model"],
            platform="",
            profile=p["network"],
            first_transport=transport,
            synthetic=rule["synthetic"],
        )
        claim(
            db,
            a,
            b,
            "SOC",
            "syslog.create",
            origin,
            "Первое тестовое сообщение из выделенной сети"
            if rule["synthetic"]
            else "Первое корректное сообщение с разрешённого адреса",
        )
        return None
    if b["synthetic"] is not rule["synthetic"]:
        return conflict(
            db, "syslog", peer, p, aid, "Изменилось назначение сети. Рабочие и тестовые потоки разделены"
        )
    if not prev["enabled"]:
        return "Автоматический источник отключён"
    if (prev["site"], prev["zone"]) != (p["site"], p["zone"]) or b["family"] != "syslog" or b["peer"] != peer:
        return conflict(db, "syslog", peer, p, aid, "Привязка или зона не совпала с действующей")
    if host and b["reported"] and host.lower() != b["reported"].lower():
        return conflict(db, "syslog", peer, p, aid, "Изменилось имя отправителя. Карточка сохранена")
    if source == b["adapter"] == "cisco" and label["model"] != b["model"]:
        return conflict(db, "syslog", peer, p, aid, "Изменилась платформа Cisco. Карточка сохранена")
    more_specific = prev["kind"] == GENERIC and label["kind"] != GENERIC
    if more_specific or (source == "cisco" and b["adapter"] == "syslog") or (not b["reported"] and host):
        old = inventory(prev)
        row = dict(old)
        new = dict(b, reported=b["reported"] or host)
        if source == "cisco" and b["adapter"] == "syslog":
            new.update(adapter=source, model=label["model"])
            if row["expected"] == {"syslog": 86400}:
                row["expected"] = {"cisco": 86400}
            if row["os"] == "Не установлена":
                row["os"] = label["model"]
        if more_specific:
            row["kind"] = label["kind"]
        if new != b or row != old:
            a = Asset(**row)
            put_asset(db, a, "SOC", combined=True)
            db.execute(
                "UPDATE device_binding SET adapter=%s,model=%s,reported=%s WHERE asset=%s",
                (new["adapter"], new["model"], new["reported"], aid),
            )
            record(
                db,
                "SOC",
                "syslog.identify",
                a,
                origin,
                "Уточнены признаки источника",
                dict(asset=old, binding=b),
                dict(asset=row, binding=new),
            )
    return None


def enrolled_agent(db, meta):
    """Only accept manager inventory, never an agent identity provided in a log line."""
    peer = str(meta.get("id", ""))
    name = str(meta.get("name", ""))
    if (
        meta.get("status") != "active"
        or not re.fullmatch(r"[0-9]{3,8}", peer)
        or not int(peer)
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", name)
    ):
        return None
    try:
        address = str(ipaddress.IPv4Address(meta.get("ip", "")))
    except ValueError:
        return None
    profile = profile_for(address, "agents")
    if not profile:
        return None
    os_meta = meta.get("os", {}) or {}
    version = " ".join(str(os_meta.get(k, "")) for k in ("name", "version")).strip()[:150]
    if not version or not version.isprintable():
        version = "Не установлена"
    platform = "xp" if "windows xp" in version.lower() else str(os_meta.get("platform", ""))[:32]
    if not re.fullmatch(r"[a-zA-Z0-9._-]{1,32}", platform):
        platform = "other"
    aid = "arm-" + peer
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
    prev = db.execute("SELECT * FROM asset WHERE agent=%s", (peer,)).fetchone()
    if prev:
        return prev["id"] if prev["enabled"] else None
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,1))", (address,))
    if (
        pending_address(db, address)
        or db.execute(
            "SELECT 1 FROM asset WHERE id=%s OR (site=%s AND address=%s::inet)",
            (aid, profile["site"], address),
        ).fetchone()
    ):
        conflict(
            db,
            "wazuh",
            peer,
            profile,
            aid,
            "Адрес либо ID уже используется. Автоматическое объединение исключено",
        )
        return None
    if not quota(db, "wazuh"):
        conflict(db, "wazuh", peer, profile, aid, "Лимит автоматической регистрации АРМ")
        return None
    a = Asset(
        id=aid,
        name=name,
        address=address,
        agent=peer,
        site=profile["site"],
        zone=profile["zone"],
        segment=profile["segment"],
        network=profile["network"],
        os=version,
        expected={"agent": 300},
    )
    b = dict(
        family="wazuh",
        peer=peer,
        adapter="agent",
        reported=name,
        model="Wazuh Agent",
        platform=platform,
        profile=profile["network"],
        first_transport="wazuh-api",
    )
    claim(
        db,
        a,
        b,
        "SOC",
        "wazuh.create",
        "Wazuh № " + peer + " · " + address,
        "Менеджер подтвердил активного агента",
    )
    return aid


def confirmed_agent(db, aid, meta):
    """Record a package's first confirmed management channel, not every keepalive or DHCP change."""
    if meta.get("status") != "active":
        return
    peer = meta["id"]
    request = db.execute(
        """SELECT name FROM package_request WHERE asset=%s AND agent=%s AND stage='issued'
        AND confirmed_at IS NULL""",
        (aid, peer),
    ).fetchone()
    if not request:
        return
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
    row = db.execute("SELECT * FROM asset WHERE id=%s AND agent=%s AND enabled", (aid, peer)).fetchone()
    if not row:
        return
    b = binding(db, aid)
    if not b or b["confirmed_at"]:
        return
    if b["reported"].lower() != str(meta.get("name", "")).lower():
        conflict(db, "wazuh", peer, row, aid, "Имя агента расходится с выданным пакетом")
        return
    old = inventory(row)
    values = dict(old)
    try:
        addr = ipaddress.IPv4Address(meta.get("ip", ""))
    except ValueError:
        addr = None
    if (
        addr
        and not values["address"]
        and any(addr in ipaddress.IPv4Network(n) for n in site()["source_networks"])
    ):
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,1))", (str(addr),))
        if (
            not pending_address(db, str(addr))
            and not db.execute(
                "SELECT 1 FROM asset WHERE address=%s::inet AND id<>%s", (str(addr), aid)
            ).fetchone()
        ):
            values["address"] = str(addr)
        else:
            conflict(db, "wazuh", peer, row, aid, "Адрес подключения уже занят. Карточки не объединены")
    os_meta = meta.get("os", {}) or {}
    version = " ".join(str(os_meta.get(k, "")) for k in ("name", "version")).strip()[:150]
    if (
        version
        and version.isprintable()
        and values["os"] in {"Windows XP", "Windows 7", "Windows 10/11 или Server", "Linux", "Не установлена"}
    ):
        values["os"] = version
    a = Asset(**values)
    if values != old:
        put_asset(db, a, "SOC", combined=True)
    when = db.execute(
        "UPDATE package_request SET confirmed_at=clock_timestamp() WHERE asset=%s RETURNING confirmed_at",
        (aid,),
    ).fetchone()["confirmed_at"]
    record(
        db,
        "SOC",
        "wazuh.connect",
        a,
        "Wazuh № " + peer,
        "Менеджер подтвердил подключение выданного пакета",
        {"asset": old},
        {"asset": values, "binding": {"confirmed_at": when.isoformat()}},
    )


def linked_monitor(db, sample):
    """Associate only a Zabbix LLD host with a reserved technical name."""
    host = sample.get("host", "")
    prefix = "SOC.Stream."
    if sample.get("flags") != "4" or not host.startswith(prefix):
        return None
    aid = host[len(prefix) :]
    if not re.fullmatch(r"(?:net-[0-9.]{7,15}|arm-[0-9]{3,8})", aid):
        return None
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
    row = db.execute("SELECT * FROM asset WHERE id=%s AND enabled", (aid,)).fetchone()
    b = binding(db, aid)
    if not row or row["zabbix"] or not b or b["synthetic"]:
        return None
    hid = str(sample["hostid"])
    if db.execute("SELECT 1 FROM asset WHERE zabbix=%s", (hid,)).fetchone():
        return None
    old = inventory(row)
    a = Asset(**dict(old, zabbix=hid))
    put_asset(db, a, "SOC", combined=True)
    record(
        db,
        "SOC",
        "zabbix.link",
        a,
        "Zabbix № " + hid,
        "Создан узел для контроля поступления данных",
        {"asset": old},
        {"asset": a.model_dump()},
    )
    return aid
