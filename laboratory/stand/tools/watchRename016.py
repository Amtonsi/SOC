"""Record a single name transition on the isolated Windows 10 copy without recording any host names."""

import datetime as dt
import hashlib
import json
import re
import sys
import time
from pathlib import Path

from qahelpers16 import evidence, execute, limit, now, qa, report
from soc52portal import client, login

assert __debug__
mark = sys.argv[1]
assert mark in ("checklab", "checkold")
lab = "SOC-QA-NB-10"
stamp = evidence / ("52-w10-" + mark + ".json")
assert not stamp.exists()
base = Path("F:/SOC-QA-016/windows/private/w10")
assert base.resolve() == base
before = (base / "identity.txt").read_bytes()
initial = json.loads((evidence / "52-w10-identity.json").read_bytes())
assert initial["identity_sha256"] == hashlib.sha256(before).hexdigest()
aid = initial["asset"]
assert aid == "arm-005" and initial["alias"] == "SOC-W10-QA"
(original,) = re.findall(
    r"^\s*SOC_ACTIVE_NAME=([^\r\n]+)\r?$", before.decode("cp866").replace("\0", ""), re.M | re.I
)
original = original.upper().strip()
assert original != lab
pairs = [(None, original), (original, lab)]
if mark == "checkold":
    pairs.append((lab, original))
observed = (base / ("qa-" + mark + ".txt")).read_text("ascii").strip().upper()
assert observed == pairs[-1][1]


def read(c, u, **opts):
    r = c.get("/api/" + u, params=opts)
    r.raise_for_status()
    return r.json()


start = now()
with client() as c:
    login(c)
    try:
        for i in range(85):
            row = read(c, "assets/" + aid)
            if row.get("netbios") == observed:
                break
            if i in [0, 12, 36]:
                print("Waiting for new OS snapshot", i, flush=True)
            time.sleep(3)
        assert row.get("netbios") == observed
        assert row["agent"] == "005" and row["name"] == initial["alias"]
        assert dt.datetime.fromisoformat(row["binding"]["confirmed_at"]) == dt.datetime.fromisoformat(
            initial["first_binding"]
        )
        v = read(c, "devices/" + aid + "/configuration")["asset"]
        assert v["netbios"] == observed and v["agent"] == "005"
        changes = read(c, "changes", asset=aid)["items"]
        records = [x for x in changes if x["action"] == "wazuh.netbios"][::-1]
        assert len(records) == len(pairs)
        for rec, (a, b) in zip(records, pairs, strict=True):
            assert rec["diff"] == [dict(path="/asset/netbios", before=a, after=b)]
        for action in ("wazuh.connect", "zabbix.link", "package.create"):
            assert len([x for x in changes if x["action"] == action]) == 1
        opts = read(c, "options")["assets"]
        assert len([r for r in opts if r["id"] == aid and r["netbios"] == observed]) == 1
        for value, needed in [(observed, True), (pairs[-1][0], False)]:
            items = read(c, "dashboard", section="assets", q=value, synthetic="false", limit=200)["assets"]
            assert bool([r for r in items if r["id"] == aid]) == needed
    finally:
        c.post("/api/logout").raise_for_status()
cmd = """cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

dc exec -T worker python -B - <<'PY'
from soc.db import connect
from soc.netbios import normalize
from soc.wazuh import api
from soc.indexer import client,expect
import hashlib,json,time
with api() as c:
    r=c.get('/syscollector/005/os',params={'select':'hostname,os.name,scan.time'})
    r.raise_for_status()
    item,=r.json()['data']['affected_items']
    actual=normalize(item["hostname"])
with connect()as db:
    row=db.execute("SELECT netbios,scan_at FROM asset_netbios WHERE asset='arm-005'").fetchone()
    assert row["netbios"]==actual
    assert db.execute("SELECT count(*) AS n FROM asset WHERE agent='005'").fetchone()["n"]==1
with client() as c:
    for _ in range(30):
        doc=expect(c.get('/soc-state-v1/_doc/arm-005'))['_source']
        if doc.get('netbios')==actual and doc.get('title')==actual:break
        time.sleep(3)
    assert doc["netbios"]==doc["title"]==actual and doc["agent"]=="005"
print(json.dumps({"check":hashlib.sha256(actual.encode()).hexdigest(),"scan_at":row["scan_at"].isoformat()}))
PY
"""
with qa("52") as c:
    limit(c, "soc52")
    state = json.loads(execute(c, cmd, root=True, timeout=135))
assert state.pop("check") == hashlib.sha256(observed.encode()).hexdigest()
previous = initial if mark == "checklab" else json.loads((evidence / "52-w10-checklab.json").read_bytes())
assert dt.datetime.fromisoformat(state["scan_at"]) > dt.datetime.fromisoformat(
    previous.get("scan_at", previous.get("os_scan"))
)
report(
    stamp,
    dict(
        start=start,
        at=now(),
        asset=aid,
        agent="005",
        stage=mark,
        receipt=records[-1]["moment"],
        original_connection=initial["first_binding"],
        registry_matches=True,
        same_alias=True,
        same_connection=True,
        unique=True,
        active_search=True,
        old_search_absent=True,
        audit_path="/asset/netbios",
        changes=len(records),
        exact_diff=True,
        index=True,
        **state,
    ),
)
print("Name transition, comparison and registry index verified", mark, len(records))
