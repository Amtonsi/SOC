"""Ingest with a stable transport binding, separate evidence, and event-time state."""

import json
import math
import re
from datetime import timedelta
from uuid import uuid4

from .adapters import Invalid, parse
from .db import Jsonb, canonical, count, sha, stream_subject
from .rules import correlate
from .settings import site, utc

SENSITIVE = re.compile(
    r"^(?:password|passwd|pwd|passphrase|password_hash|ntlm(?:_hash)?|lm_hash|hash_password|credential|secret|token|authorization|private_key|пароль)$",
    re.I,
)
INLINE = re.compile(
    r"""(?i)(?:\b(?:password|passwd|pwd|authorization|NTLM_hash|пароль|password_hash|secret|token)\b["']?\s*[:=]\s*["']?)[^"'\s,;]{1,}"""
)


def screen(obj, depth=0):
    if depth > 24:
        raise Invalid("Лимит вложенности")
    if isinstance(obj, dict):
        if any(not isinstance(k, str) or SENSITIVE.fullmatch(k) for k in obj):
            raise Invalid("Недопустимые поля секрета")
        for k, v in obj.items():
            if "\x00" in k:
                raise Invalid("Недопустимый ключ")
            screen(v, depth + 1)
    elif isinstance(obj, list):
        for v in obj:
            screen(v, depth + 1)
    elif isinstance(obj, float) and not math.isfinite(obj):
        raise Invalid("Недопустимое число")
    elif isinstance(obj, str) and (INLINE.search(obj) or "\x00" in obj):
        raise Invalid("Секрет или NUL в сообщении")


def quarantine(db, source, reason, payload, asset=None):
    # Store only a digest of malformed lines, never potentially sensitive fragments.
    if not isinstance(payload, bytes):
        payload = (payload if isinstance(payload, str) else repr(payload)).encode("utf8", "backslashreplace")
    return reject_digest(db, source, reason, sha(payload), asset)


def reject_digest(db, source, reason, digest, asset=None):
    db.execute(
        "INSERT INTO quarantine(source,reason,digest,asset) VALUES (%s,%s,%s,%s)",
        (source, reason[:180], digest, asset),
    )
    count(db, "rejected")
    return {"status": "rejected", "reason": reason}


def mapping(db, aid, e, *, attribute_flow=True):
    asset = db.execute("SELECT * FROM asset WHERE id=%s AND enabled", (aid,)).fetchone()
    if not asset:
        raise Invalid("Неучтённый или отключённый актив")
    if e.source == "kaspersky":
        device = e.data.get("device")
        if device:
            matched = db.execute(
                "SELECT * FROM asset WHERE site=%s AND kaspersky=%s AND enabled", (asset["site"], device)
            ).fetchone()
            if matched:
                e.data["observed_by"] = aid
                asset = matched
            else:
                e.quality = "partial"
        elif not asset["kaspersky"]:
            e.quality = "partial"
    if attribute_flow and e.source == "cisco" and e.data.get("src"):
        # Use the initiator in the message, scoped to a single registered address, never the relay IP.
        options = db.execute(
            """SELECT * FROM asset WHERE enabled AND site=%s AND address=%s::inet
            AND id NOT IN (SELECT asset FROM device_binding WHERE family='syslog')""",
            (asset["site"], e.data["src"]),
        ).fetchall()
        if len(options) == 1:
            e.data["observed_by"] = aid
            asset = options[0]
        elif len(options) > 1:
            e.quality = "partial"
    return asset


def password_snapshot(db, e):
    aid = e["asset"]
    d = e["data"]
    run = d["run_id"]
    synth = e["synthetic"]
    old = db.execute(
        "SELECT * FROM state WHERE asset=%s AND source='password' AND subject='snapshot' AND synthetic=%s",
        (aid, synth),
    ).fetchone()
    if old and (
        old["ts"] > e["ts"]
        or (old["ts"] == e["ts"] and old["data"]["run_id"] != run and old["received"] > e["received"])
    ):
        return
    rec = db.execute(
        """SELECT id,ts,data,quality FROM event WHERE asset=%s AND source='password' AND data->>'run_id'=%s
                 AND synthetic=%s ORDER BY received,id LIMIT 10002""",
        (aid, run, synth),
    ).fetchall()
    summaries = [r for r in rec if r["data"]["kind"] == "summary"]
    users = [r for r in rec if r["data"]["kind"] == "user"]
    summary = summaries[-1]["data"] if summaries else {}
    days = site()["sites"][e["site"]]["password_days"]
    faults = []
    if len(rec) > 10001:
        faults.append("truncated")
    if len(summaries) != 1:
        faults.append("summary")
    if any(x["ts"] != e["ts"] for x in rec):
        faults.append("time")
    for k in ("enumeration_complete", "identity_complete"):
        if summary.get(k) is not True:
            faults.append(k)
    for k in ("expected_user_count", "emitted_user_count"):
        if summary.get(k) != len(users):
            faults.append(k)
    if summary.get("collection_status") != "ok" or summary.get("unknown_count") != 0:
        faults.append("collection_status")
    for key, n in (
        ("known_enabled_count", sum(r["data"].get("enabled") is True for r in users)),
        ("excluded_count", sum(r["data"].get("collection_status") == "excluded" for r in users)),
    ):
        if key in summary and summary[key] != n:
            faults.append(key)
    unlimited = summary.get("policy_max_age_unlimited")
    maximum = summary.get("policy_max_age_seconds")
    policy_known = summary.get("policy_read_status") == "ok" and (
        unlimited is True or unlimited is False and maximum is not None
    )
    if not policy_known:
        faults.append("policy")
    sids = set()
    rows = []
    for r in users:
        p = r["data"].copy()
        sid = p.get("sid")
        if not sid or sid in sids or r["quality"] not in ("ok", "delayed"):
            faults.append("identity_or_unknown")
        sids.add(sid)
        age = p.get("age_seconds")
        known = p.get("collection_status") == "ok" and not p.get("internet_identity") and age is not None
        p.update(
            event_id=str(r["id"]),
            threshold_days=days,
            threshold_exceeded=age > days * 86400 if known else None,
            assessed=known and p.get("enabled") is True,
            age_days=age // 86400 if known else None,
        )
        # Only derive expiry from a policy confirmed by this run.
        p["policy_expired_calculated"] = None
        if known and (p.get("never_expires") is None or p.get("locked") is None):
            faults.append("account_flags")
        if known and p.get("never_expires") is not None and policy_known:
            p["policy_expired_calculated"] = False if p["never_expires"] or unlimited else age >= maximum
        rows.append(p)
    quality = "partial" if faults else "delayed" if any(x["quality"] == "delayed" for x in rec) else "ok"
    data = {
        "run_id": run,
        "threshold_days": days,
        "summary": summary,
        "users": sorted(rows, key=lambda x: str(x.get("sid"))),
        "faults": sorted(set(faults)),
        "exceeded": sum(x["assessed"] and x["threshold_exceeded"] is True for x in rows),
        "assessed": sum(bool(x["assessed"]) for x in rows),
        "disabled": sum(x.get("enabled") is False for x in rows),
        "never_expires": sum(x.get("never_expires") is True and x["assessed"] for x in rows),
    }
    update_state(
        db,
        e,
        "snapshot",
        data,
        quality,
        source="password",
        event_id=summaries[-1]["id"] if summaries else e["id"],
    )


def update_state(db, e, subject, data, quality=None, source=None, event_id=None, aid=None):
    db.execute(
        """INSERT INTO state(asset,source,subject,ts,received,event_id,quality,data,synthetic) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
        ON CONFLICT(asset,source,subject,synthetic) DO UPDATE SET ts=excluded.ts,received=excluded.received,event_id=excluded.event_id,
            quality=excluded.quality,data=excluded.data WHERE state.ts<=excluded.ts""",
        (
            aid or e["asset"],
            source or e["source"],
            subject,
            e["ts"],
            e["received"],
            event_id or e["id"],
            quality or e["quality"],
            Jsonb(data),
            e["synthetic"],
        ),
    )


def project(db, e):
    if e["quality"] == "future":
        return
    sc = e["source"]
    d = e["data"]
    update_state(db, e, "last", {"kind": e["kind"], "title": e["title"]})
    if d.get("observed_by") and sc in ("cisco", "kaspersky") and d["observed_by"] != e["asset"]:
        update_state(db, e, "last", {"kind": e["kind"]}, aid=d["observed_by"])
    if sc == "password":
        password_snapshot(db, e)
    elif sc == "usb":
        if e["kind"] == "usb.collector_gap":
            db.execute(
                """UPDATE state SET quality='gap' WHERE asset=%s AND source='usb' AND subject LIKE 'device:%%'
                AND ts<=%s AND synthetic=%s""",
                (e["asset"], e["ts"], e["synthetic"]),
            )
        if d.get("device_id"):
            update_state(db, e, "device:" + e["subject"], d)
    elif sc == "kaspersky" and d.get("protection"):
        update_state(db, e, "protection", d)
    elif sc == "integrity" and e["kind"] != "sca.check":
        update_state(db, e, "finding:" + e["subject"], dict(d, kind=e["kind"]))
    elif sc == "zabbix":
        update_state(db, e, "metrics", d)
    elif sc == "agent":
        update_state(db, e, "inventory" if e["kind"] == "agent.inventory" else "connection", d)


def ingest(
    db,
    source,
    asset,
    raw,
    *,
    transport="api",
    sender="",
    received=None,
    synthetic=False,
    uid=None,
    original=None,
    correction=0,
    attribute_flow=True,
):
    when = received or utc()
    if source not in site()["sources"] and source not in ("agent", "soc"):
        count(db, "disabled")
        return {"status": "disabled"}
    try:
        screen(raw)
        if original is not None:
            screen(original)
        encoded = canonical(original if original is not None else raw)
        if len(encoded.encode()) > 1048576:
            raise Invalid("Лимит сообщения")
        # A producer cannot switch a credential between production and fixture streams.
        if source == "policy":
            body = json.loads(raw) if isinstance(raw, str) else raw
            body = body.get("password_policy", body)
            if "synthetic" in body and body["synthetic"] is not synthetic:
                raise Invalid("Признак тестового отчёта расходится с назначением ключа")
            if not synthetic and str(body.get("computer", "")).upper().startswith("DEMO-"):
                raise Invalid("Недопустим пример в рабочем потоке")
        body = json.loads(raw) if isinstance(raw, str) and raw.lstrip().startswith("{") else raw
        if body is not raw:
            screen(body)
        if (
            (transport == "api" or transport.startswith("syslog-"))
            and isinstance(body, dict)
            and "synthetic" in body
            and body["synthetic"] is not synthetic
        ):
            raise Invalid("Признак тестовых данных расходится с назначением ключа")
        event = parse(source, raw, when)
        screen(event.data)
        if event.at.year < 1970 or event.at.year > 9998:
            raise Invalid("Дата вне диапазона")
        if correction and event.quality != "receipt_time":
            event.data["device_timestamp"] = event.at.isoformat()
            event.data["clock_correction_seconds"] = correction
            event.at += timedelta(seconds=correction)
        bound = mapping(db, asset, event, attribute_flow=attribute_flow)
        if event.at > when + timedelta(seconds=site()["clock_skew"]):
            event.quality = "future"
        if (when - event.at).total_seconds() > site()["max_lag"] and event.quality == "ok":
            event.quality = "delayed"
        raw_digest = sha(encoded)
        legacy_archive = None
        # An archive replay can assign a fresh manager ID to the same collector row.
        if event.kind.startswith("password.") or (
            event.kind.startswith("usb.") and event.data.get("observed_at")
        ):
            uid = sha(canonical(event.data))
        elif transport == "wazuh" and original is not None:
            # Manager IDs can repeat even at the same timestamp. Include the canonical row
            # so a logind message cannot mask a distinct SSH event from this batch.
            if uid:
                legacy_archive = sha(canonical([asset, source, str(uid), synthetic]))
            uid = "wazuh:" + raw_digest
        elif not uid:
            uid = event.uid or sha(canonical([raw, event.at.isoformat()]))
        dedup = sha(canonical([asset, source, str(uid), synthetic]))
        payload = canonical(event.data)
        if len(payload.encode()) > 1048576:
            raise Invalid("Размер нормализованной записи")
    except (
        Invalid,
        KeyError,
        AttributeError,
        ValueError,
        TypeError,
        OverflowError,
        OSError,
        RecursionError,
    ) as err:
        return quarantine(
            db, source, str(err) if isinstance(err, Invalid) else "Неверная структура или время", raw, asset
        )
    # Order concurrent workers for a device. Rollback leaves no partial state or evidence.
    db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (bound["id"],))
    # A replay after an upgrade can still match the pre-0.1.6 index. Require
    # matching evidence there too. Another row with that ID must still be admitted.
    if (
        legacy_archive
        and db.execute(
            """SELECT 1 FROM event e JOIN raw_event r ON r.event_id=e.id
           WHERE e.fingerprint=%s AND r.transport='wazuh' AND r.digest=%s""",
            (legacy_archive, raw_digest),
        ).fetchone()
    ):
        count(db, "duplicates")
        return {"status": "duplicate"}
    rid = uuid4()
    e = db.execute(
        """INSERT INTO event(id,fingerprint,ts,received,site,zone,segment,asset,source,kind,subject,title,priority,quality,data,synthetic)
             VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(fingerprint) DO NOTHING RETURNING *""",
        (
            rid,
            dedup,
            event.at,
            when,
            bound["site"],
            bound["zone"],
            bound["segment"],
            bound["id"],
            source,
            event.kind,
            event.subject,
            event.title[:512],
            event.priority,
            event.quality,
            Jsonb(event.data),
            synthetic,
        ),
    ).fetchone()
    if not e:
        count(db, "duplicates")
        return {"status": "duplicate"}
    db.execute(
        "INSERT INTO raw_event VALUES(%s,%s,%s,%s,%s,%s)",
        (rid, transport, sender, when, Jsonb(original if original is not None else raw), raw_digest),
    )
    project(db, e)
    correlate(db, e)
    return {"status": "accepted", "id": str(rid), "kind": e["kind"], "quality": e["quality"]}


def silence(db, now=None):
    now = now or utc()
    for a in db.execute(
        "SELECT id,created,expected FROM asset WHERE enabled AND id NOT IN (SELECT asset FROM device_binding WHERE synthetic)"
    ).fetchall():
        for source, limit in a["expected"].items():
            last = db.execute(
                """SELECT ts,received,quality FROM state WHERE asset=%s AND source=%s AND subject=%s AND NOT synthetic""",
                (a["id"], source, stream_subject(source)),
            ).fetchone()
            base = last["ts"] if last else a["created"]
            late = (now - base).total_seconds() > limit
            prior = db.execute(
                "SELECT kind FROM event WHERE asset=%s AND source='soc' AND subject=%s AND NOT synthetic ORDER BY ts DESC LIMIT 1",
                (a["id"], source),
            ).fetchone()
            if late == bool(prior and prior["kind"] == "soc.silence"):
                continue
            kind = "silence" if late else "recovered"
            ingest(
                db,
                "soc",
                a["id"],
                {
                    "kind": kind,
                    "ts": now.isoformat(),
                    "title": ("Пропуск потока · " if late else "Поток восстановлен · ") + source,
                    "source": source,
                    "limit": limit,
                    "last": base.isoformat() if last else None,
                },
                transport="watchdog",
                received=now,
            )
