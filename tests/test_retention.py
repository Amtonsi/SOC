"""A real scratch PostgreSQL and recorded index responses, never a live index deletion."""

import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import httpx

from ops.snapshot import expired
from soc import indexer
from soc.db import connect
from tests.portal import Portal


class Retention(Portal):
    def test_incident_hold_expired_projection_and_index_boundaries(self):
        expired_id = self.put("usb", 1, action="present_on_start", device_id="SAMPLE-EXPIRED")
        fresh_id = self.put("json", 2, title="Сохранить недавнее событие")
        held = self.put("windows", 3, eventid=1102)
        (cid,) = self.cases("log-cleared")
        self.assertEqual(self.detail(cid)["evidence"][0]["id"], held)
        with connect() as db:
            ids = [expired_id, held]
            db.execute(
                "UPDATE event SET received=now()-interval '100 days',indexed=now() WHERE id=ANY(%s::uuid[])",
                (ids,),
            )
            for t in ("raw_event", "state"):
                db.execute(
                    "UPDATE " + t + " SET received=now()-interval '100 days' WHERE event_id=ANY(%s::uuid[])",
                    (ids,),
                )
        selectors = []

        def index_api(request):
            path = request.url.path
            if request.method == "DELETE":
                selectors.append(path)
            if request.method == "GET":

                def info(n):
                    return {"settings": {"index": {"creation_date": str(n)}}}

                examples = {
                    k: info(1)
                    for k in (
                        "soc-events-2001.01.01",
                        "wazuh-archives-4.x-2001.01.01",
                        "soc-events-2001.01.01x",
                        "custom-2001.01.01",
                        "soc-state-v1",
                        "wazuh-states-vulnerabilities-qa",
                        "soc-events-2999.01.01",
                        "soc-events-2001.19.50",
                    )
                }
                examples["wazuh-alerts-4.x-2001.01.01"] = info(
                    int(datetime.now(timezone.utc).timestamp() * 1000)
                )
                return httpx.Response(200, json=examples)
            return httpx.Response(200, json={"acknowledged": True})

        with patch.object(
            indexer,
            "client",
            side_effect=lambda: httpx.Client(base_url="https://test", transport=httpx.MockTransport(index_api)),
        ):
            stats = indexer.retention()
        self.assertEqual(stats["removed_indices"], 2)
        self.assertEqual(set(selectors), {"/soc-events-2001.01.01", "/wazuh-archives-4.x-2001.01.01"})
        self.assertEqual(self.c.get("/api/events/" + expired_id).status_code, 404)
        self.assertEqual(self.dashboard(section="usb")["states"], [])
        for eid in (held, fresh_id):
            item = self.check(self.c.get("/api/events/" + eid))
            self.assertTrue(item["original"]["digest"])

    def test_prune_lists_only_final_archives_with_two_age_checks(self):
        with tempfile.TemporaryDirectory() as d:
            sub = Path(d) / "wlogs/archives/2001/Jan"
            sub.mkdir(parents=True)
            valid = sub / "ossec-archive-02.json.gz"
            for item in [
                valid,
                sub / "ossec-archive-03.json",
                sub / "control.json.gz",
                sub / "ossec-archive-40.json.gz",
            ]:
                item.write_bytes(b"fixture")
                os.utime(item, (1, 1))
            (sub / "ossec-archive-04.json.gz").write_bytes(b"current")
            (sub / "ossec-archive-05.json.gz").symlink_to(valid)
            self.assertEqual(list(expired(dict(data=d, raw_days=7, retention_days=14))), [valid])
