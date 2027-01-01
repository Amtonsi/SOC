"""Check evidence pairs for the 0.1.6 tests/live.py sources fixture, read-only.

Run in the SOC worker with the fixture's JSON report on stdin. The result contains
zero-based event positions, never the full log, installation details or identifiers.
The separate tests/verify_index.py check compares document IDs in Wazuh Indexer.
"""

from collections import Counter
import json
import re
import sys
from uuid import UUID


# The order below refers to event_ids in the acceptance fixture, not database ordering.
EXPECTED = {
    "auth-chain": [0, 1, 2, 3, 4, 5],
    "admin-change": [6],
    "usb-access": [7, 10],
    "log-cleared": [8],
    "malware": [15],
    "protection-chain": [5, 12, 15],
    "vulnerability": [19],
    "availability": [21],
    "ot-alert": [23],
}

EVENTS = {
    **{i: ("windows", "auth.failure") for i in range(5)},
    5: ("windows", "auth.success"),
    6: ("windows", "admin.group"),
    7: ("windows", "file.access"),
    8: ("windows", "log.cleared"),
    10: ("usb", "usb.connected"),
    12: ("cisco", "network.deny"),
    15: ("kaspersky", "protection.detection"),
    19: ("integrity", "vulnerability.detected"),
    21: ("zabbix", "zabbix.down"),
    23: ("ot", "ot.alert"),
}

QUERY = """
SELECT i.id::text AS incident, i.rule, e.id::text AS event, e.source, e.kind,
       e.data->>'protocol' AS protocol, e.quality, i.asset,
       (i.asset, i.site, i.zone, i.segment) = (e.asset, e.site, e.zone, e.segment) AS context,
       i.synthetic AND e.synthetic AS synthetic,
       i.indexed IS NOT NULL AND e.indexed IS NOT NULL AS indexed
FROM incident AS i
JOIN evidence AS p ON i.id = p.incident_id
JOIN event AS e ON e.id = p.event_id
WHERE i.id = ANY(%s::uuid[]) AND i.synthetic AND i.asset = %s
"""


def require(value, message):
    if not value:
        raise ValueError(message)


def validate(summary):
    require(type(summary) is dict, "Expected one sources summary")
    require(isinstance(summary.get("asset"), str) and
            re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", summary["asset"]), "Fixture asset")
    rules = summary.get("rules")
    events = summary.get("event_ids")
    require(type(rules) is dict and rules.keys() == EXPECTED.keys(), "Rule set")
    require(type(events) is list and len(events) == 29, "Expected 29 event IDs")
    ids = [*events, *rules.values()]
    require(all(isinstance(v, str) and len(v) == 36 and str(UUID(v)) == v
                and UUID(v).version == 4 for v in ids), "Canonical UUIDs required")
    require(len(set(ids)) == len(ids), "Duplicate fixture ID")


def check(summary, rows):
    """Compare every evidence pair, preserving legitimate overlaps across rules."""
    validate(summary)
    require(type(rows) is list and len(rows) == 17, "Expected 17 evidence links")
    positions = {key: i for i, key in enumerate(summary["event_ids"])}
    matched = {rule: [] for rule in EXPECTED}
    for row in rows:
        require(type(row) is dict, "Evidence record")
        rule = row.get("rule")
        require(isinstance(rule, str) and rule in EXPECTED and
                row.get("incident") == summary["rules"][rule], "Incident ID or rule")
        event = row.get("event")
        require(isinstance(event, str) and event in positions, "Unrelated event")
        index = positions[event]
        require(index in EXPECTED[rule] and (row.get("source"), row.get("kind")) == EVENTS[index],
                "Evidence source, class or position")
        require(row.get("asset") == summary["asset"] and row.get("quality") == "ok"
                and all(row.get(k) is True for k in ("context", "synthetic", "indexed")),
                "Asset, scope, quality, indexing or origin")
        if rule == "ot-alert":
            require(row.get("protocol") == "Modbus/TCP", "OT protocol")
        matched[rule].append(index)
    for items in matched.values():
        items.sort()
    require(matched == EXPECTED, "Missing or repeated evidence")
    counts = Counter(i for items in matched.values() for i in items)
    return dict(incidents=len(matched), events=len(counts), links=len(rows),
                reused=sorted(i for i, n in counts.items() if n > 1), checks=matched)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def main():
    from soc.db import connect

    raw = sys.stdin.buffer.read(2**20 + 1)
    require(len(raw) <= 2**20, "Report too large")
    doc = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(doc, list) and all(isinstance(item, dict) for item in doc), "Expected report list")
    summary, = [item for item in doc if item.get("test") == "sources"]
    validate(summary)
    require(summary.get("version") == "0.1.6" and
            re.fullmatch(r"qa-fixture-[0-9a-f]{10}", summary["asset"]), "Expected SOC 0.1.6 test run")
    with connect() as db:
        db.execute("SET TRANSACTION READ ONLY")
        rows = db.execute(QUERY, (list(summary["rules"].values()), summary["asset"])).fetchall()
    print(json.dumps(check(summary, rows), sort_keys=True))


if __name__ == "__main__":
    main()
