"""Background tasks have independent retries. PostgreSQL holds durable offsets and outboxes."""

import json
import os
import shutil
import signal
import ssl
import threading
import time
from datetime import timedelta
from pathlib import Path

import httpx

from . import agent_ip, indexer, netbios, wazuh, zabbix
from .db import canonical, connect, mark, previous, sha
from .devices import linked_monitor
from .ingest import ingest, silence
from .settings import CA, STATUS, clean_error, report, site, utc

stop = threading.Event()
lock = threading.Lock()
health = {}


def metrics():
    with connect() as db:
        ids = {
            v["zabbix"]: v["id"]
            for v in db.execute("SELECT id,zabbix FROM asset WHERE enabled AND zabbix IS NOT NULL")
        }
        matched = 0
        seen = 0
        for sample in zabbix.samples():
            seen += 1
            aid = ids.get(sample["hostid"]) or linked_monitor(db, sample)
            if aid:
                matched += 1
                sample["ts"] = utc().isoformat()
                ingest(db, "zabbix", aid, sample, transport="zabbix-api")
        return dict(visible=seen, matched=matched, expected=len(ids))


def current_vulnerabilities():
    """A missing feed is not a fix. Only a positive statement can close a finding."""
    with indexer.client() as client, connect() as db:
        query = {
            "size": 500,
            "track_total_hits": True,
            "sort": ["_doc"],
            "_source": ["agent.id", "vulnerability", "package.name", "package.version"],
        }
        response = client.post(
            "/wazuh-states-vulnerabilities-*/_search?allow_no_indices=true&ignore_unavailable=true",
            json=query,
        )
        doc = indexer.expect(response)
        if not doc["_shards"]["total"]:
            return {"state": "absent"}
        ids = {
            v["agent"]: v["id"]
            for v in db.execute("SELECT id,agent FROM asset WHERE enabled AND agent IS NOT NULL")
        }
        total = doc["hits"]["total"]["value"]
        seen = matched = created = 0
        while seen < min(10000, total):
            hits = doc["hits"]["hits"]
            if not hits:
                break
            for hit in hits:
                data = hit["_source"]
                aid = ids.get(data.get("agent", {}).get("id"))
                v = data.get("vulnerability", {})
                if not aid or not v.get("id"):
                    continue
                matched += 1
                v.update(package=data.get("package"), status=v.get("status", "detected"))
                uid = sha(canonical([hit["_id"], v]))
                if previous(db, "vuln:" + hit["_id"]) == uid:
                    continue
                record = {"vulnerability": v, "ts": v.get("detected_at") or utc().isoformat()}
                result = ingest(db, "integrity", aid, record, uid=uid, transport="wazuh-indexer")
                if result["status"] in ("accepted", "duplicate"):
                    mark(db, "vuln:" + hit["_id"], uid)
                    created += int(result["status"] == "accepted")
            seen += len(hits)
            if seen >= min(10000, total):
                break
            query["from"] = seen
            doc = indexer.expect(client.post("/wazuh-states-vulnerabilities-*/_search", json=query))
        return dict(
            state="current" if seen == total else "partial", matched=matched, created=created, total=total
        )


def notices():
    """HTTPS to explicitly configured receivers. No redirects, credentials or raw payloads."""
    permitted = {v["url"]: v["priority"] for v in site()["notifications"]}
    if not permitted:
        return {"enabled": False}
    tls = ssl.create_default_context()
    tls.load_verify_locations(cafile=CA)
    with (
        connect() as db,
        httpx.Client(verify=tls, timeout=6, trust_env=False, follow_redirects=False) as client,
    ):
        batch = db.execute("""SELECT n.id,n.channel,n.tries,i.id AS incident,i.site,i.priority,i.rule,i.status
            FROM notice n JOIN incident i ON n.incident_id=i.id WHERE n.delivered IS NULL AND n.tries<8
            AND n.next_at<now() AND NOT i.synthetic ORDER BY n.id LIMIT 8 FOR UPDATE OF n SKIP LOCKED""").fetchall()
        delivered = 0
        for row in batch:
            ok = False
            if row["priority"] <= permitted.get(row["channel"], 0):
                try:
                    resp = client.post(
                        row["channel"],
                        json={k: str(row[k]) for k in ("incident", "priority", "rule", "site", "status")},
                        headers={"Idempotency-Key": str(row["incident"])},
                    )
                    ok = resp.is_success
                except httpx.HTTPError:
                    pass
            if ok:
                db.execute("UPDATE notice SET delivered=clock_timestamp() WHERE id=%s", (row["id"],))
                delivered += 1
            else:
                db.execute(
                    "UPDATE notice SET tries=tries+1,next_at=now()+%s WHERE id=%s",
                    (timedelta(seconds=30 * 2 ** row["tries"]), row["id"]),
                )
        return dict(
            enabled=True,
            sent=delivered,
            waiting=db.execute("SELECT count(*) AS n FROM notice WHERE delivered IS NULL").fetchone()["n"],
        )


def supervise():
    with connect() as db:
        silence(db)
        db.commit()
        if "zabbix" in site()["sources"]:
            zabbix.export_streams(db, STATUS)
            db.commit()
        backlog = db.execute("""SELECT count(*) AS pending,coalesce(round(extract(epoch FROM now()-min(received))),0)::bigint AS age
                                FROM event WHERE indexed IS NULL""").fetchone()
        stats = db.execute("""SELECT count(*) AS events_60s,round(avg(extract(epoch FROM indexed-received))::numeric,3)::float AS mean_lag_s
                              FROM event WHERE received>now()-interval '60 seconds' AND NOT synthetic""").fetchone()
        memory = {
            k: int(v.split()[0])
            for k, v in (line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
        }
        total, used, free = shutil.disk_usage("/status")
        expiry = {}
        for name in ("edge", "edge-ca", "ca", "manager", "indexer", "dashboard", "admin"):
            cert = ssl._ssl._test_decode_cert("/" + name + ".pem")
            expiry[name] = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
        stats.update(
            backlog,
            volume_bytes=total,
            free_bytes=free,
            load_1m=round(os.getloadavg()[0], 3),
            host_available_mib=memory["MemAvailable"] // 1024,
            host_total_mib=memory["MemTotal"] // 1024,
            certificate_days=expiry,
        )
        stats["eps_60s"] = round(stats["events_60s"] / 60, 2)
        return stats


def periodic(name, task, seconds, drain=False):
    failures = 0
    while not stop.is_set():
        start = time.monotonic()
        try:
            result = task()
            if isinstance(result, int):
                result = {"processed": result}
            status = {"ok": True, "result": result}
            failures = 0
            pause = 0.01 if drain and (result or {}).get("processed", 0) else seconds
        except Exception as err:
            failures += 1
            label = clean_error(err)
            if failures == 1 or failures % 30 == 0:
                print("task", name, label, flush=True)
            status = {"ok": False, "error": label, "failures": failures}
            pause = min(60, 2 ** min(6, failures))
        status.update(at=utc().isoformat(), elapsed_ms=round(1000 * (time.monotonic() - start)))
        with lock:
            health[name] = status
        stop.wait(pause)


def main():
    signal.signal(signal.SIGTERM, lambda *args: stop.set())
    signal.signal(signal.SIGINT, lambda *args: stop.set())
    names = {}
    addresses = {}
    activities = [
        ("archives", wazuh.archives, 1, True),
        ("publication", indexer.publish, 1, True),
        ("registry", indexer.states, 45),
        ("indexer", indexer.health, 25),
        ("agents", wazuh.agents, 60),
        ("netbios", lambda: netbios.poll(names), 3),
        ("agent_ip", lambda: agent_ip.poll(addresses), 10),
        ("inventory", lambda: wazuh.agents(True), 3600),
        ("watchdog", supervise, 20),
        ("retention", indexer.retention, 21600),
        ("notifications", notices, 15),
    ]
    if "zabbix" in site()["sources"]:
        activities.append(("zabbix", metrics, 60))
    if "integrity" in site()["sources"]:
        activities.append(("vulnerabilities", current_vulnerabilities, 1800))
    for item in activities:
        threading.Thread(name=item[0], target=periodic, args=item, daemon=True).start()
    while not stop.wait(3):
        with lock:
            data = dict(health)
        report("worker", {"checks": data})
        # Text files are also readable by the dedicated Zabbix Agent 2.
        summary = data.get("watchdog", {}).get("result", {})
        values = {"failures": sum(not item["ok"] for item in data.values())}
        if summary:
            values.update(
                pending=summary["pending"],
                disk=int(summary["free_bytes"] * 100 / summary["volume_bytes"]),
                certificate=max(0, min(summary["certificate_days"].values())),
            )
        try:
            stat = STATUS / "syslog.json"
            if time.time() - stat.stat().st_mtime < 30:
                values["syslog"] = json.loads(stat.read_bytes())["depth"]
            else:
                values["failures"] += 1
        except (ValueError, OSError, KeyError):
            values["failures"] += 1
        for name, value in values.items():
            path = STATUS / ("worker-" + name)
            tmp = path.with_suffix(".part")
            tmp.write_text(str(value) + "\n")
            tmp.replace(path)


if __name__ == "__main__":
    main()
