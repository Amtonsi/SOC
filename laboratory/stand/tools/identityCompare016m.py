"""Check a real Windows computer name against all server views; never print the name."""

import csv
import datetime as dt
import hashlib
import io
import json
import re
import sys
import time
from ipaddress import IPv4Address
from pathlib import Path

from qahelpers16 import evidence, execute, limit, now, qa, report
from soc52portal import client, login

if not __debug__:
    raise RuntimeError("Acceptance checks require Python assertions")

vm = sys.argv[1]
peer, alias = {"xp": ("003", "SOC-XP-QA"), "w7clone": ("004", "SOC-W7-QA"), "w10": ("005", "SOC-W10-QA")}[vm]
aid = "arm-" + peer
path = Path("F:/SOC-QA-016/windows/private") / vm / "identity.txt"
out = evidence / ("52-" + vm + "-identity.json")
assert not out.exists() and path.is_file() and path.resolve() == path
lines = path.read_bytes().decode("cp866").replace("\0", "")


def field(pattern):
    (result,) = re.findall(pattern, lines, re.M | re.I)
    return result.strip().upper()


actual = field(r"^\s*ComputerName\s+REG_SZ\s+([^\r\n]+)\r?$")
assert actual == field(r"^\s*SOC_ACTIVE_NAME=([^\r\n]+)\r?$")
assert re.fullmatch(r"[\w-]{1,15}", actual) and actual != alias


def digest(raw):
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


start = now()


def request(c, path, **params):
    r = c.get(path, params=params)
    assert r.status_code == 200, (path.split("?")[0], r.status_code)
    return r.json()


def check_exports(c, card):
    # Compare the live card, its configuration and both exports in memory.
    # Neither the full configuration nor the CSV belongs in the evidence.
    try:
        address = str(IPv4Address(card["address"]))
    except (TypeError, ValueError):
        raise AssertionError("Missing or invalid workstation IPv4") from None
    expected = dict(id=aid, agent=peer, name=alias, netbios=actual, address=address)
    assert all(card[k] == v for k, v in expected.items()), "Asset card identity"
    binding = card["binding"]
    reported = binding["reported"]
    if vm == "xp":
        # Only the manager's registration name is qualified on XP.
        assert re.fullmatch(r"socxp-[0-9a-f]{12}-" + re.escape(alias), reported), "XP registration name"
    else:
        assert reported == alias, "Registration name"
    assert binding["family"] == "wazuh" and binding["peer"] == peer and not binding["synthetic"]
    confirmed = dt.datetime.fromisoformat(binding["confirmed_at"])
    assert confirmed.tzinfo is not None, "Confirmation timestamp"

    detail = request(c, "/api/devices/" + aid + "/configuration")
    exported = request(c, "/api/onboarding/configuration")
    matches = [row for row in exported["dynamic"] if row["id"] == aid]
    assert len(matches) == 1, "Configuration export asset count"
    for doc in (detail, matches[0]):
        assert all(doc["asset"][k] == v for k, v in expected.items()), "Configuration asset mismatch"
        route = doc["binding"]
        assert all(route[k] == binding[k] for k in ("family", "peer", "reported", "synthetic")), "Binding mismatch"
        assert dt.datetime.fromisoformat(route["confirmed_at"]) == confirmed, "Confirmation mismatch"

    response = c.get(
        "/api/export/asset/csv", params={"section": "assets", "asset": aid, "synthetic": "false"}
    )
    assert response.status_code == 200, ("Asset CSV status", response.status_code)
    assert response.headers.get("content-type", "").partition(";")[0].strip().lower() == "text/csv"
    assert response.content.startswith(b"\xef\xbb\xbf"), "Asset CSV must have a UTF-8 BOM"
    data = io.StringIO(response.content.decode("utf-8-sig"), newline="")
    rows = csv.DictReader(data, delimiter=";", strict=True)
    headers = rows.fieldnames or []
    assert len(headers) == len(set(headers)), "Duplicate CSV columns"
    row = next(rows, None)
    assert row is not None and next(rows, None) is None, "Filtered asset CSV row count"
    assert None not in row and None not in row.values(), "Malformed CSV row"
    # reports.safe quotes potentially active spreadsheet cells, including a leading hyphen.
    csv_name = "'" + actual if actual.startswith("-") else actual
    fields = {"ID": aid, "Имя": alias, "Имя NetBIOS": csv_name, "IP": address, "Агент": peer}
    assert all(row.get(k) == v for k, v in fields.items()), "Asset CSV identity mismatch"


def check(c):
    for attempt in range(91):
        a = request(c, "/api/assets/" + aid)
        if a.get("netbios") and a.get("address"):
            break
        if attempt in [0, 10, 30, 60]:
            print("Waiting for Windows name and IPv4", attempt, flush=True)
        time.sleep(3)
    assert a.get("netbios") == actual, "NetBIOS card"
    assert a["agent"] == peer and a["name"] == alias and a["binding"]["confirmed_at"]
    check_exports(c, a)
    recent = request(c, "/api/changes/pulse", asset=aid)["recent"]
    assert recent["netbios"] == actual and recent["asset"] == aid
    changes = request(c, "/api/changes", asset=aid)["items"]
    (added,) = [r for r in changes if r["action"] == "wazuh.netbios"]
    assert added["diff"] == [dict(path="/asset/netbios", before=None, after=actual)]
    (link,) = [r for r in changes if r["action"] == "wazuh.connect"]
    between = (
        dt.datetime.fromisoformat(added["moment"]) - dt.datetime.fromisoformat(link["moment"])
    ).total_seconds()
    assert between >= 0
    result = request(c, "/api/dashboard", section="assets", q=actual.lower(), synthetic="false", limit=200)
    assert [r["netbios"] for r in result["assets"] if r["id"] == aid] == [actual]
    opts = request(c, "/api/options")["assets"]
    assert any(a["netbios"] == actual and a["id"] == aid for a in opts)
    return dict(
        connected=link["moment"],
        first_binding=a["binding"]["confirmed_at"],
        netbios_received=added["moment"],
        seconds=round(between, 3),
        portal_api=True,
        query=True,
        first_only=True,
        diff_path="/asset/netbios",
        export=True,
        configuration_export=True,
        csv_export=True,
        export_address_match=True,
        export_binding_match=True,
    )


with client() as c:
    login(c)
    try:
        ui = check(c)
    finally:
        c.post("/api/logout").raise_for_status()
print("Observed", aid, ui["seconds"], "s from confirmation, card and change match", flush=True)
cmd = r"""set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

dc exec -T worker python -B - <<'PY'
from soc.wazuh import api
from soc.indexer import client,expect
from soc.db import connect
from soc.netbios import normalize,windows
import hashlib,json,time
aid='@@ID@@'
peer='@@PEER@@'
with api() as manager:
    data=manager.get('/syscollector/'+peer+'/os',params={'select':'hostname,os.name,scan.time'})
    data.raise_for_status()
    info,=data.json()['data']['affected_items']
assert info['agent_id']==peer and windows(info['os'])
name=normalize(info['hostname'])
assert name is not None
with connect() as db:
    row=db.execute('SELECT * FROM asset_netbios WHERE asset=%s',(aid,)).fetchone()
    assert row['netbios']==name
    scan=row['scan_at'].isoformat()
with client()as c:
    for i in range(25):
        r=c.get('/soc-state-v1/_doc/'+aid)
        if r.status_code==200 and r.json()['_source'].get('netbios')==name:
            break
        time.sleep(4)
    doc=expect(r)['_source']
    assert doc['netbios']==doc['title']==name and doc['agent']==peer
    query=dict(query={"bool":{"filter":[{"term":{"netbios":name}},{"term":{"asset":aid}}]}},size=1)
    for j in range(5):
        hits=expect(c.post('/soc-state-v1/_search',json=query))['hits']['hits']
        if len(hits)==1:break
        time.sleep(2)
    assert len(hits)==1 and hits[0]['_id']==aid
print(json.dumps(dict(value=hashlib.sha256(name.encode()).hexdigest(),os_scan=scan,inventory=True,db=True,index=True,exact_search=True)))
PY
""".replace("@@PEER@@", peer).replace("@@ID@@", aid)
with qa("52") as c:
    limit(c, "soc52")
    inventory = json.loads(execute(c, cmd, root=True, timeout=145))
assert inventory.pop("value") == digest(actual)
summary = dict(
    start=start,
    at=now(),
    asset=aid,
    alias=alias,
    version="0.1.6",
    environment_agrees_with_registry=True,
    identity_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
    names_match=True,
    distinct_from_alias=True,
    **ui,
    **inventory,
)
report(out, summary)
print("Verified handshake, inventory, profile, audit, configuration, CSV and registry index for", aid)
