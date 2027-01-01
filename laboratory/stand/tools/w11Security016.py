"""Direct, authenticated submission of the selected records to soc52 only."""

import datetime
import hashlib
import json
import shlex
import sys
import time
import uuid
from pathlib import Path

from soc52portal import client, connect, login, p, url

sys.path.insert(0, str(Path.cwd()))
from tests.live import status
from tools.upload import read_records, send

assert Path("VERSION").read_text().strip() == "0.1.6" and url == "https://10.77.40.52"
base = Path(sys.argv[1])
assert (
    base.parent == p and base.name == "security-headers" and not base.is_symlink() and base.resolve() == base
)
evidence = base / "verification.json"
assert not evidence.exists()
dest = base
meta = json.loads((dest / "check.json").read_bytes())
assert (
    meta["count"] == 5 and meta["same_pid_and_state"] and meta["exit"] == 0 and meta["channel"] == "Security"
)
assert (base / "events.jsonl").stat().st_size < 12000
assert meta["sha256"] == hashlib.sha256((base / "events.jsonl").read_bytes()).hexdigest()


def run(c, cmd, body=b"", sudo=False, timeout=210):
    if sudo:
        cmd = "sudo -n bash -euo pipefail -c " + shlex.quote(cmd)
    ch = c.get_transport().open_session()
    ch.settimeout(timeout)
    ch.exec_command(cmd)
    if body:
        ch.sendall(body)
    ch.shutdown_write()
    with ch.makefile("rb") as f:
        out = f.read()
    err = ch.makefile_stderr("rb").read()
    rc = ch.recv_exit_status()
    if rc:
        raise RuntimeError("Guest operation exit %d, stderr %d bytes" % (rc, len(err)))
    return out


probe = """from soc.indexer import client,expect
import sys,json,time
ids=json.load(sys.stdin)
with client() as c:
    query={'query': {'ids': {'values': list(ids)}},'size':len(ids),'_source':['asset','source','synthetic']}
    until=time.monotonic()+90
    while True:
        items=expect(c.post('/soc-events-*/_search',json=query))['hits']['hits']
        if len(items)==len(ids):break
        assert time.monotonic()<until
        time.sleep(1)
    assert len(items)==len(ids)
    assert {h['_id']:h['_source']['source'] for h in items}==ids
    assert all(h['_source']['asset']=='qa-11' and not h['_source']['synthetic'] for h in items)
    print(len(items))
"""
lookup = "from soc.db import connect,canonical,sha\nimport sys,json\nrows=json.load(sys.stdin)\nwith connect() as db:\n    ids=db.execute(\"\"\"SELECT e.id,r.digest FROM event e JOIN raw_event r ON r.event_id=e.id\n      WHERE e.asset='qa-11' AND NOT e.synthetic AND e.source=%s AND r.digest=ANY(%s)\"\"\",(rows['source'],rows['digests'])).fetchall()\n    assert sorted(r['digest']for r in ids)==sorted(rows['digests'])\n    print(json.dumps({e['digest']:str(e['id'])for e in ids}))"
checks = {"sources": {}, "version": "0.1.6", "live": True}
ids = {}
where = 'cd /opt/soc;test "$(hostname)" = soc52;test "$(cat VERSION)" = 0.1.6;test -z "$(ip -4 route show default;ip -6 route show default)";test "$(getenforce)" = Enforcing; '
with connect() as ssh:
    assert run(ssh, where + "cat VERSION", sudo=True).strip() == b"0.1.6"
with client() as c:
    login(c)
    try:
        for src, pattern in (("windows", "events.jsonl"),):
            batch = [row for file in sorted(dest.glob(pattern)) for row in read_records(file)]
            assert 1 <= len(batch) <= 200
            if src == "windows":
                assert len(batch) == 5 and all(
                    r.get("metadata_only")
                    and set(r) == {"metadata_only", "win"}
                    and set(r["win"]) == {"system"}
                    and set(r["win"]["system"])
                    == {"channel", "systemTime", "eventID", "eventRecordID", "providerName"}
                    for r in batch
                )
                syslist = [r["win"]["system"] for r in batch]
                assert len({r["eventRecordID"] for r in syslist}) == 5
                assert all(
                    r["channel"] == "Security"
                    and type(r["eventID"]) is int
                    and type(r["eventRecordID"]) is int
                    and r["providerName"]
                    and r["systemTime"]
                    for r in syslist
                )
            label = "w11-" + uuid.uuid4().hex[:12]
            access = dict(asset="qa-11", source=src, days=1, label=label, synthetic=False)
            response = status(c.post("/api/admin/feeds", json=access)).json()
            try:

                def transmit(asset="qa-11", flag=False):
                    return send(url, p / "testca.pem", response["token"], src, asset, flag, batch)

                for args in (("qa-in", False), ("qa-11", True)):
                    try:
                        transmit(*args)
                    except ValueError as exc:
                        assert "не отправлены" in str(exc)
                    else:
                        raise RuntimeError("Incorrect binding accepted")
                first = transmit()
                assert len(first) == len(batch) and all(
                    r["status"] in ("accepted", "duplicate") for r in first
                )
                repeat = transmit()
                assert len(repeat) == len(first) and all(r["status"] == "duplicate" for r in repeat)
            finally:
                assert status(c.delete("/api/admin/feeds/" + label)).json()["ok"]
            try:
                transmit()
            except ValueError as exc:
                assert "HTTP 403" in str(exc)
            else:
                raise RuntimeError("Revocation failure")
            digests = [
                hashlib.sha256(
                    json.dumps(e, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
                ).hexdigest()
                for e in batch
            ]
            with connect() as ssh:
                found = json.loads(
                    run(
                        ssh,
                        where
                        + "docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json exec -T worker python -B -c "
                        + shlex.quote(lookup),
                        json.dumps(dict(source=src, digests=digests)).encode(),
                        True,
                    )
                )
            selected = [str(uuid.UUID(found[d])) for d in digests]
            assert all(
                r.get("id") == i if r["status"] == "accepted" else r["status"] == "duplicate"
                for i, r in zip(selected, first, strict=True)
            )
            assert len(set(selected)) == len(selected)
            ids.update({k: src for k in selected})
            for eid in selected:
                until = time.monotonic() + 90
                while True:
                    query = dict(
                        asset="qa-11",
                        section="reports",
                        q=eid,
                        clock="receipt",
                        source=src,
                        hours=24,
                        synthetic=False,
                    )
                    hits = status(c.get("/api/dashboard", params=query)).json()["events"]
                    if len(hits) == 1 and hits[0]["id"] == eid and hits[0]["indexed"]:
                        break
                    assert time.monotonic() < until
                    time.sleep(1)
            checks["sources"][src] = dict(
                input=len(batch),
                accepted=sum(x["status"] == "accepted" for x in first),
                already_accepted=sum(x["status"] == "duplicate" for x in first),
                duplicate=len(repeat),
                indexed_dashboard=len(selected),
                events=selected,
                revoked=403,
                scope_rejected=2,
                metadata_only=src == "windows",
            )
            print("Verified direct", src, len(selected), flush=True)
    finally:
        status(c.post("/api/logout"))
        assert c.get("/api/me").status_code == 401
        checks["logout"] = 401
with connect() as ssh:
    dc = "docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json exec -T worker python -B -c "
    count = int(run(ssh, where + dc + shlex.quote(probe), json.dumps(ids).encode(), True))
    assert count == len(ids) == sum(s["input"] for s in checks["sources"].values())
    checks["direct_opensearch"] = count
checks["at"] = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
with evidence.open("x", encoding="utf8") as f:
    json.dump(checks, f, indent=2)
print("Direct W11 verified", count, flush=True)
