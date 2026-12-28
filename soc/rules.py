"""Event-time rules. An asset is resolved before this module is called.
Windows are checked around both the newly received record and late arrivals.
"""

import re
from datetime import timedelta
from functools import lru_cache
from ipaddress import ip_address, ip_network
from uuid import uuid4

from .db import Jsonb, canonical, sha
from .settings import json_file, site

IDS = {
    "auth-chain",
    "admin-change",
    "usb-access",
    "protection-chain",
    "malware",
    "log-cleared",
    "silence",
    "agent-down",
    "segmentation",
    "drift",
    "vulnerability",
    "asa-deny",
    "availability",
    "ot-alert",
}


def validate(document):
    def text(value, limit=600):
        return isinstance(value, str) and 0 < len(value.strip()) <= len(value) <= limit and value.isprintable()

    def strings(values):
        return isinstance(values, list) and all(text(v) for v in values) and len(values) == len(set(values))

    names = {"rules", "trusted_usb", "approved_changes", "networks", "matrix", "baseline"}
    if (
        not isinstance(document, dict)
        or set(document) != names | {"version"}
        or type(document["version"]) is not int
        or document["version"] != 1
        or any(not isinstance(document[k], list) for k in names)
        or not strings(document["trusted_usb"])
        or not strings(document["approved_changes"])
    ):
        raise ValueError("Структура политики или список исключений")
    rules = document["rules"]
    if (
        len(rules) != len(IDS)
        or not all(isinstance(x, dict) and text(x.get("id")) for x in rules)
        or {x["id"] for x in rules} != IDS
    ):
        raise ValueError("Неверный набор правил")
    required = {"id", "title", "priority", "suppress", "window", "exclude", "mitre", "enabled", "threshold"}
    for r in rules:
        allowed = required | ({"problem_title"} if r["id"] == "availability" else set())
        if not (
            required <= set(r) <= allowed
            and text(r["title"], 220)
            and text(r.get("problem_title", "z"), 100)
            and all(type(r[k]) is int for k in ("priority", "window", "threshold", "suppress"))
            and 0 < r["priority"] < 5
            and 0 < r["window"] <= 604800
            and 1 <= r["threshold"] <= 1000
            and (r["threshold"] == 1 or r["id"] in ("auth-chain", "asa-deny"))
            and 0 <= r["suppress"] <= 604800
            and type(r["enabled"]) is bool
            and strings(r["exclude"])
            and isinstance(r["mitre"], str)
            and re.fullmatch(r"(?:T\d{4}(?:\.\d{3})?)?", r["mitre"])
        ):
            raise ValueError("Параметры правила " + r["id"])
    nets = []
    zones = set()
    for n in document["networks"]:
        if (
            not isinstance(n, dict)
            or set(n) != {"zone", "site", "cidr"}
            or not all(text(x, 96) for x in n.values())
            or n["site"] not in site()["sites"]
        ):
            raise ValueError("Площадка и сеть в матрице")
        network = ip_network(n["cidr"])
        if any(network.overlaps(x) and s == n["site"] for x, s in nets):
            raise ValueError("Пересечение сети в матрице")
        nets.append((network, n["site"]))
        zones.add((n["site"], n["zone"]))
    for m in document["matrix"]:
        if not (
            isinstance(m, dict)
            and set(m) == {"site", "from", "to", "protocol", "ports"}
            and all(text(m[k], 96) and (m["site"], m[k]) in zones for k in ("from", "to"))
            and m["protocol"] in ("*", "ip", "tcp", "udp", "icmp", "icmp6", "esp", "gre")
            and isinstance(m["ports"], list)
            and m["ports"]
            and (
                m["ports"] == ["*"]
                or m["protocol"] in ("tcp", "udp")
                and all(type(p) is int and 1 <= p <= 65535 for p in m["ports"])
            )
        ):
            raise ValueError("Неверная матрица")
    seen = set()
    for b in document["baseline"]:
        if not (
            isinstance(b, dict)
            and set(b) == {"asset", "path", "sha256"}
            and text(b["asset"], 80)
            and text(b["path"], 4096)
            and text(b["sha256"])
            and re.fullmatch("[a-fA-F0-9]{64}", b["sha256"])
            and (b["asset"], b["path"]) not in seen
        ):
            raise ValueError("Эталон ФИМ")
        seen.add((b["asset"], b["path"]))
    return document


@lru_cache
def policies():
    return validate(json_file("rules.json"))


def violation(e, doc):
    if e["kind"] != "network.allow":
        return False
    d = e["data"]

    def resolve(key):
        if d.get(key):
            return next(
                (
                    n["zone"]
                    for n in doc["networks"]
                    if n["site"] == e["site"] and ip_address(d[key]) in ip_network(n["cidr"])
                ),
                None,
            )

    a, b = resolve("src"), resolve("dst")
    if not a or not b or a == b or not d.get("protocol"):
        return False
    if d["protocol"] in ("tcp", "udp") and not d.get("dport"):
        return False
    return not any(
        m["site"] == e["site"]
        and m["from"] == a
        and m["to"] == b
        and m["protocol"] in ("*", d["protocol"])
        and ("*" in m["ports"] or d.get("dport") in m["ports"])
        for m in doc["matrix"]
    )


def drift(e, doc):
    return any(
        b["asset"] == e["asset"]
        and b["path"] == e["data"].get("path")
        and (
            e["data"].get("event") == "deleted"
            or e["data"].get("sha256_after")
            and b["sha256"].lower() != e["data"]["sha256_after"].lower()
        )
        for b in doc["baseline"]
    )


def authentication(db, e, rule):
    """Anchor on a real success, stop at the previous success, accept late failed rows."""
    span = timedelta(seconds=rule["window"])
    params = (e["asset"], e["source"], e["subject"], e["synthetic"])
    base = """SELECT id,ts FROM event WHERE asset=%s AND source=%s AND subject=%s AND synthetic=%s
              AND quality NOT IN ('partial','unknown','bad_time','future') """
    target = e
    if e["kind"] == "auth.failure":
        target = db.execute(
            base + """AND kind='auth.success' AND ts>%s AND ts<=%s ORDER BY ts,received,id LIMIT 1""",
            (*params, e["ts"], e["ts"] + span),
        ).fetchone()
        if not target:
            return
    end = target["ts"]
    start = end - span
    prev = db.execute(
        base + """AND kind='auth.success' AND ts>=%s AND ts<%s ORDER BY ts DESC LIMIT 1""",
        (*params, start, end),
    ).fetchone()
    if prev:
        start = prev["ts"] + timedelta(microseconds=1)
    if e["ts"] < start:
        return
    failures = db.execute(
        base
        + """AND kind='auth.failure' AND ts>=%s AND ts<%s
        ORDER BY ts DESC,received DESC,id LIMIT %s""",
        (*params, start, end, rule["threshold"]),
    ).fetchall()
    if len(failures) < rule["threshold"]:
        return
    if e["kind"] == "auth.failure" and not any(x["id"] == e["id"] for x in failures):
        failures.append(e)
    return [*failures, target]


CHAIN = {
    "kaspersky": ["protection.detection"],
    "windows": [
        "auth.success",
        "auth.failure",
        "service.changed",
        "task.changed",
        "file.access",
        "admin.group",
    ],
    "cisco": ["network.allow", "network.deny"],
}


def protection_chain(db, e, r):
    """The nearest candidate on either side suffices because e must be part of the chain."""
    if e["kind"] not in CHAIN.get(e["source"], ()):
        return
    if e["source"] == "cisco" and not e["data"].get("observed_by"):
        return
    span = timedelta(seconds=r["window"])
    groups = []
    for source, kinds in CHAIN.items():
        if source == e["source"]:
            continue
        base = """SELECT id,ts FROM event WHERE asset=%s AND synthetic=%s AND source=%s AND kind=ANY(%s)
            AND quality NOT IN ('partial','unknown','bad_time','future')
            AND NOT (asset || '/' || subject=ANY(%s::text[])) """
        if source == "cisco":
            base += "AND data->>'observed_by' IS NOT NULL "
        args = (e["asset"], e["synthetic"], source, kinds, r["exclude"])
        p = db.execute(
            base + "AND ts BETWEEN %s AND %s ORDER BY ts DESC,id LIMIT 1", (*args, e["ts"] - span, e["ts"])
        ).fetchone()
        n = db.execute(
            base + "AND ts>%s AND ts<=%s ORDER BY ts,id LIMIT 1", (*args, e["ts"], e["ts"] + span)
        ).fetchone()
        if not (p or n):
            return
        groups.append([x for x in (p, n) if x])

    def duration(rows):
        times = [x["ts"] for x in rows]
        return max(times) - min(times)

    evidence = min(([e, a, b] for a in groups[0] for b in groups[1]), key=duration)
    if duration(evidence) <= span:
        return evidence


def denials(db, e, r):
    """A window containing this event needs at most threshold-1 neighbours per side."""
    if r["threshold"] == 1:
        return [e]
    span = timedelta(seconds=r["window"])
    n = r["threshold"] - 1
    base = """SELECT id,ts FROM event WHERE asset=%s AND synthetic=%s AND source='cisco'
        AND subject=%s AND kind='network.deny' AND id<>%s
        AND quality NOT IN ('future','partial','unknown','bad_time')
        AND coalesce(data->>'observed_by',asset)=%s """
    args = (e["asset"], e["synthetic"], e["subject"], e["id"], e["data"].get("observed_by") or e["asset"])
    left = db.execute(
        base + "AND ts BETWEEN %s AND %s ORDER BY ts DESC LIMIT %s", (*args, e["ts"] - span, e["ts"], n)
    ).fetchall()
    if len(left) == n:
        return [*left, e]
    right = db.execute(
        base + "AND ts>%s AND ts<=%s ORDER BY ts LIMIT %s", (*args, e["ts"], e["ts"] + span, n)
    ).fetchall()
    rows = [*reversed(left), e, *right]
    for i in range(len(rows) - n):
        if rows[i + n]["ts"] - rows[i]["ts"] <= span:
            return rows[i : i + n + 1]


def findings(db, e):
    doc = policies()
    k = e["kind"]
    subject = e["subject"]
    if e["quality"] in ("future", "unknown", "partial", "bad_time"):
        return
    singles = {
        "log.cleared": "log-cleared",
        "agent.disconnected": "agent-down",
        "agent.missing": "agent-down",
        "soc.silence": "silence",
        "vulnerability.detected": "vulnerability",
        "zabbix.down": "availability",
        "zabbix.problem": "availability",
        "ot.alert": "ot-alert",
        "protection.detection": "malware",
    }

    def nearby(rule, kinds, match=""):
        span = timedelta(seconds=rule["window"])
        return db.execute(
            """SELECT id,ts,kind,source,subject,data FROM event WHERE asset=%s AND synthetic=%s
            AND ts BETWEEN %s AND %s AND kind=ANY(%s) AND quality NOT IN ('future','unknown','partial','bad_time')
            AND (%s='' OR subject=%s) ORDER BY ts,received,id LIMIT 10001""",
            (e["asset"], e["synthetic"], e["ts"] - span, e["ts"] + span, kinds, match, match),
        ).fetchall()

    for r in doc["rules"]:
        name = r["id"]
        if not r["enabled"] or e["asset"] in r["exclude"] or (e["asset"] + "/" + subject) in r["exclude"]:
            continue
        if name == "availability" and k == "zabbix.problem":
            # A restart or disk alarm does not establish that the host is unreachable.
            data = e["data"]
            for trigger in data.get("problems", []):
                label = str(trigger.get("description") or trigger.get("name") or "Триггер без названия")
                label = label.replace("{HOST.NAME}", str(data.get("name") or e["asset"]))
                group = subject + "/trigger/" + str(trigger.get("triggerid") or label)
                title = r.get("problem_title", "Срабатывание Zabbix") + " · " + label[:180]
                yield dict(r, title=title), group, [e]
        elif name == singles.get(k):
            yield r, subject, [e]
        elif name == "admin-change" and (
            k.startswith("admin.")
            or k in ("policy.applied", "policy.rollback")
            and subject not in doc["approved_changes"]
            and any(v["after"] != v["before"] for v in e["data"]["values"])
        ):
            yield r, subject, [e]
        elif name == "segmentation" and violation(e, doc):
            yield r, str((subject, e["data"].get("dst"), e["data"].get("dport"))), [e]
        elif name == "drift" and k == "file.integrity" and drift(e, doc):
            yield r, subject, [e]
        elif (
            name == "auth-chain"
            and k in ("auth.failure", "auth.success")
            and subject
            and subject not in ("-", "(null)")
        ):
            series = authentication(db, e, r)
            if series:
                yield r, e["source"] + "/" + subject, series
        elif name == "asa-deny" and k == "network.deny" and subject:
            window = denials(db, e, r)
            if window:
                yield r, subject + "/" + str(e["data"].get("observed_by") or e["asset"]), window
        elif name == "usb-access" and k in ("usb.connected", "usb.metadata", "file.access"):
            from .usb import TRANSITIONS, links

            rows = nearby(r, TRANSITIONS + ["usb.metadata", "file.access"])
            for group in links(rows, r["window"], doc["trusted_usb"]):
                if any(x["id"] == e["id"] for x in group):
                    yield r, group[0]["subject"], group
        elif name == "protection-chain":
            group = protection_chain(db, e, r)
            if group:
                yield r, "cross", group


def correlate(db, e):
    for r, subject, rows in findings(db, e):
        fingerprint = sha(canonical((e["site"], e["asset"], r["id"], subject, e["synthetic"])))
        start = min(x["ts"] for x in rows)
        end = max(x["ts"] for x in rows)
        delta = timedelta(seconds=r["suppress"])
        last = (
            db.execute(
                """SELECT id,last_seen FROM incident WHERE group_key=%s AND last_seen>=%s AND first_seen<=%s
                    AND status NOT IN ('closed','false_positive') ORDER BY last_seen DESC LIMIT 1 FOR UPDATE""",
                (fingerprint, start - delta, end + delta),
            ).fetchone()
            if r["suppress"]
            else None
        )
        if last:
            incident_id = last["id"]
            if db.execute(
                "SELECT 1 FROM evidence WHERE incident_id=%s AND event_id=%s", (incident_id, e["id"])
            ).fetchone():
                continue
            db.execute(
                """UPDATE incident SET first_seen=least(first_seen,%s),last_seen=greatest(last_seen,%s),
                updated=clock_timestamp(),indexed=NULL,version=version+1,occurrences=occurrences+1 WHERE id=%s""",
                (start, end, incident_id),
            )
        else:
            incident_id = uuid4()
            db.execute(
                """INSERT INTO incident(id,rule,group_key,title,priority,status,asset,site,zone,segment,first_seen,last_seen,mitre,synthetic)
                VALUES(%s,%s,%s,%s,%s,'new',%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    incident_id,
                    r["id"],
                    fingerprint,
                    r["title"],
                    r["priority"],
                    e["asset"],
                    e["site"],
                    e["zone"],
                    e["segment"],
                    start,
                    end,
                    r["mitre"],
                    e["synthetic"],
                ),
            )
            if not e["synthetic"]:
                for channel in site()["notifications"]:
                    if r["priority"] <= channel["priority"]:
                        db.execute(
                            "INSERT INTO notice(incident_id,channel) VALUES(%s,%s)",
                            (incident_id, channel["url"]),
                        )
        db.execute(
            "INSERT INTO evidence SELECT %s,unnest(%s::uuid[]) ON CONFLICT DO NOTHING",
            (incident_id, [x["id"] for x in rows]),
        )
        db.execute(
            "INSERT INTO timeline(incident_id,actor,action,info) VALUES(%s,%s,%s,%s)",
            (
                incident_id,
                "SOC",
                "group" if last else "open",
                Jsonb(
                    {
                        "rule": r["id"],
                        "event": str(e["id"]),
                        "evidence": len(rows),
                        "policy": sha(canonical(policies())),
                    }
                ),
            ),
        )
