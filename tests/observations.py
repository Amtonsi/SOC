"""Exercise public evidence, case, timeline and export paths for existing lab observations."""

import argparse
import json
import time
from getpass import getpass
from hashlib import sha256
from pathlib import Path
from uuid import UUID

from tests.live import Lab, need, status

VIEWS = dict(
    password="accounts",
    usb="usb",
    windows="systems",
    linux="systems",
    agent="systems",
    integrity="integrity",
    zabbix="zabbix",
    soc="health",
    cisco="network",
    policy="accounts",
)
LAB = {"qa-11", "qa-10", "qa-xp", "qa-7", "qa-in", "qa-out", "qa-fw", "qa-linux", "qa-relay", "soc-server"}


class Observations(Lab):
    def confirm(self, c):
        need(self.events and len(self.events) <= 64, "Select 1..64 event IDs")
        for event_id in self.events:
            eid = str(UUID(event_id))
            row = status(c.get("/api/events/" + eid)).json()
            src = row["source"]
            asset = row["asset"]
            need(asset in LAB and not row["synthetic"] and src in VIEWS, "Real QA observation required")
            original = row["original"]
            digest = sha256(
                json.dumps(
                    original["payload"], ensure_ascii=False, separators=(",", ":"), sort_keys=True
                ).encode()
            ).hexdigest()
            need(digest == original["digest"], "Original SHA-256 mismatch")
            args = dict(section=VIEWS[src], asset=asset, q=eid, source=src, hours=168, clock="receipt")
            deadline = time.monotonic() + 90
            while True:
                dash = status(c.get("/api/dashboard", params=args)).json()
                if len(dash["events"]) == 1 and dash["events"][0]["id"] == eid and dash["events"][0]["indexed"]:
                    break
                if time.monotonic() > deadline:
                    raise AssertionError("Dashboard " + src)
                time.sleep(1)
            # Deliberately register verification work as manual. It must never be counted as an automated detection.
            body = dict(
                event_id=eid,
                priority=4,
                title="Приёмка · " + asset + " · " + src,
                reason="Ручная проверка пути события в лаборатории. Оценка угрозы не проводилась.",
            )
            opened = status(c.post("/api/incidents", json=body), 201).json()
            path = "/api/incidents/" + opened["id"]
            case = status(c.get(path)).json()
            need(case["rule"] == "manual" and case["status"] == "new", "Manual label")
            need(case["evidence"][0]["digest"] == digest and case["evidence"][0]["id"] == eid, "Evidence")
            case = status(
                c.patch(
                    path,
                    json=dict(version=case["version"], status="investigating", comment="Проверена карточка"),
                )
            ).json()
            case = status(
                c.patch(
                    path,
                    json=dict(
                        version=case["version"],
                        status="closed",
                        comment="Подтверждён приём лабораторного события",
                    ),
                )
            ).json()
            need([x["action"] for x in case["timeline"]] == ["manual", "edit", "edit"], "Audit trail")
            r = status(c.get(path + "/report/html"))
            need(digest in r.text and eid in r.text, "Case report")
            self.note(
                "observation",
                asset=asset,
                source=src,
                kind=row["kind"],
                transport=original["transport"],
                event=eid,
                quality=row["quality"],
                digest=digest,
                incident=case["id"],
                classification="manual",
                section=VIEWS[src],
                status=case["status"],
                native_alerts=[v["id"] for v in row["cases"] if v["rule"] != "manual"],
                report_sha256=sha256(r.content).hexdigest(),
                observed_at=row["ts"],
                received_at=row["received"],
            )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lab-url", required=True)
    p.add_argument("--ca", type=Path, required=True)
    p.add_argument("--admin", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("ids", nargs="+")
    a = p.parse_args()
    lab = Observations(a.lab_url, a.ca, dict(login=a.admin, password=getpass("SOC > ")), a.output)
    lab.events = a.ids
    lab.run(["confirm"])
