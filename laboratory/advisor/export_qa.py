"""Round-trip synthetic SOC exports through the operator client. Requires the full source tree."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import UUID

BASE = Path(__file__).resolve().parent
TOP = BASE.parent.parent
MARKER = "SYNTHETICPRIVATE"
FIXTURES = {
    "auth-chain": [("windows", "auth.failure")] * 5 + [("windows", "auth.success")],
    "usb-access": [("usb", "usb.connected"), ("windows", "file.access")],
    "admin-change": [("policy", "policy.applied")],
    "protection-chain": [
        ("windows", "task.changed"),
        ("kaspersky", "protection.detection"),
        ("cisco", "network.deny"),
    ],
    "asa-deny": [("cisco", "network.deny")] * 10,
    "segmentation": [("cisco", "network.allow")],
    "silence": [("soc", "soc.silence")],
    "agent-down": [("agent", "agent.missing")],
    "availability": [("zabbix", "zabbix.problem")],
    "ot-alert": [("ot", "ot.alert")],
    "log-cleared": [("windows", "log.cleared")],
    "malware": [("kaspersky", "protection.detection")],
    "drift": [("integrity", "file.integrity")],
    "vulnerability": [("integrity", "vulnerability.detected")],
}

# This script is constant. CSV text is data on stdin and never becomes JavaScript.
CHECK = r"""
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const book = require("./casebook.js");
const input = JSON.parse(fs.readFileSync(0,"utf8"));
const catalog = Object.fromEntries(input.config.rules.map(x=>[x.id,{}]));
const policy = JSON.stringify(input.config);
assert.equal(input.rows.length,28);
for(const row of input.rows){
    const origin = row.marked?"training":"csv";
    const complete = book.open([row.events,row.card],catalog,policy);
    const partial = book.open([row.card,row.partial],catalog,policy);
    assert.deepEqual(complete.records,partial.records);
    assert.deepEqual(complete.records,[{kind:"incident",origin,rule:row.rule,priority:row.priority,occurrences:1}]);
    assert.equal(complete.review.matched,row.n);
    assert.equal(complete.review.unrelated,1);
    assert.equal(complete.review.digests,row.n-1);
    assert.equal(complete.review.finding.state,"observed",row.rule);
    assert.equal(partial.review.matched,row.n-1);
    assert.equal(partial.review.finding.state,"insufficient",row.rule);
    const msg=book.enrich({intent:"check",sections:[],diffs:[]},complete.records[0],
                         complete.review,"Что передать второй линии SOC?");
    assert.ok(msg.sections[0].heading.includes("передачи"));
    for(const v of [complete,partial,msg]){
        assert.doesNotMatch(JSON.stringify(v),/SYNTHETICPRIVATE|00000000-|2026|<unsafe>/u);
    }
}
for(const table of input.lists){
    const {records,queue}=book.open([table.csv],catalog);
    assert.equal(records.length,14);
    assert.equal(queue.training,table.marked);
    assert.equal(queue.active,10);
    assert.equal(queue.unassigned,5);
    assert.equal(queue.closed,2);
    assert.equal(queue.falsePositive,2);
    assert.doesNotMatch(JSON.stringify({records,queue}),/SYNTHETICPRIVATE|00000000-|2026|<unsafe>/u);
}
process.stdout.write("PASS 14 rules x 2 layouts x 2 completeness levels, 2 incident lists, synthetic fixtures only\n");
"""


def make(reports, config, marked):
    # All rows are generated here. Marked=False exercises the ordinary header, with no real data.
    start = datetime(2026, 1, 12, 2, 0, tzinfo=timezone.utc)
    user = SimpleNamespace(login=MARKER)
    ctx = SimpleNamespace(
        user=user,
        args=dict(start=start - timedelta(hours=1), end=start + timedelta(hours=1)),
        f=SimpleNamespace(
            section="reports", synthetic=marked, clock="event", site="main", object="", zone="", segment="",
            asset="", source="", rule="", kind="", q="",
        ),
    )

    def export(table, rows):
        return reports.bundle("csv", table, rows, ctx).body.decode("utf-8-sig")

    def event(index, source, kind):
        ts = start + timedelta(seconds=index * 3)
        return dict(
            id=UUID(int=index + 1), ts=ts, received=ts + timedelta(seconds=1), asset=MARKER,
            site="main", zone="IT", segment=MARKER, source=source, kind=kind,
            title='=SYNTHETICPRIVATE;"произвольное поле"\n<unsafe>',
            digest=hashlib.sha256(str(index).encode()).hexdigest() if index else None,
            quality="ok", priority=2,
        )

    states = ["new", "investigating", "waiting", "contained", "closed", "false_positive"]
    results, cards = [], []
    for i, rule in enumerate(config["rules"]):
        name = rule["id"]
        rows = [event(j, *pair) for j, pair in enumerate(FIXTURES[name])]
        if name == "admin-change":
            rows[0]["comparison"] = dict(
                action="applied", operator=MARKER, computer=MARKER, approver=MARKER, change=MARKER,
                report_sha256=MARKER, values=[dict(name=MARKER, before=4, selected=7, after=7, result=MARKER)],
            )
        card = dict(
            first_seen=rows[0]["ts"], last_seen=rows[-1]["ts"], asset=MARKER, rule=name,
            title=MARKER, status=states[i % 6], owner=MARKER if i % 2 else None, priority=rule["priority"],
            occurrences=1, id=UUID(int=i + 200), synthetic=marked, mitre=rule["mitre"], evidence=rows,
            timeline=[dict(ts=start + timedelta(minutes=2), actor=MARKER, action="open", info=dict(rule=MARKER))],
        )
        cards.append(card)
        unrelated = event(80, "windows", "task.changed")
        results.append(dict(
            marked=marked, rule=name, priority=card["priority"], n=len(rows),
            card=reports.case_report("csv", card, user).body.decode("utf-8-sig"),
            events=export("event", [unrelated, *reversed(rows)]),
            partial=export("event", [unrelated, *rows[:-1]]),
        ))
    return results, dict(marked=marked, csv=export("incident", cards))


def main():
    if not (TOP / "soc/reports.py").is_file() or (TOP / "VERSION").read_text().strip() != "0.1.6":
        raise SystemExit("Use the complete SOC 0.1.6 source tree")
    node = shutil.which("node")
    if not node:
        raise SystemExit("Node.js is required")
    sys.path.insert(0, str(TOP))
    from soc import reports, rules

    config = json.loads((TOP / "config/rules.json").read_bytes())
    site = json.loads((BASE / "examples/site.json").read_bytes())
    if {r["id"] for r in config["rules"]} != set(FIXTURES):
        raise RuntimeError("Rule inventory changed")
    data = dict(config=config, rows=[], lists=[])
    with patch.object(reports, "site", lambda: site), patch.object(rules, "site", lambda: site):
        rules.validate(config)
        for marked in (True, False):
            rows, table = make(reports, config, marked)
            data["rows"].extend(rows)
            data["lists"].append(table)
    payload = json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("NODE_OPTIONS", "NODE_PATH", "NODE_DEBUG")}
    subprocess.run([node, "-e", CHECK], cwd=BASE, input=payload, timeout=30, env=env, check=True)
    print("Synthetic payload SHA-256", hashlib.sha256(payload).hexdigest())


if __name__ == "__main__":
    main()
