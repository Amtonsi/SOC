"""Check a real Windows computer name against all server views; never print the name."""

import datetime as dt
import hashlib
import json
import re
import sys
import time
from pathlib import Path

from qahelpers16 import evidence, execute, limit, now, qa, report
from soc52portal import client, login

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


def check(c):
    for attempt in range(91):
        a = request(c, "/api/assets/" + aid)
        if a.get("netbios"):
            break
        if attempt in [0, 10, 30, 60]:
            print("Waiting for first OS inventory", attempt, flush=True)
        time.sleep(3)
    assert a.get("netbios") == actual, "NetBIOS card"
    assert a["agent"] == peer and a["name"] == alias and a["binding"]["confirmed_at"]
    view = request(c, "/api/devices/" + aid + "/configuration")["asset"]
    assert view["netbios"] == actual and view["name"] == alias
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
print("Verified handshake, inventory, profile, audit and registry index for", aid)
