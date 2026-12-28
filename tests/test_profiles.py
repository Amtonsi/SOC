"""Operator examples must pass through the actual public ingress as synthetic records."""

import json
from pathlib import Path

from ops.inputs import check_site, published_sources, template
from soc.adapters import REGISTRY, parse
from tests.portal import Portal
from tools.catalog import profile


class Profiles(Portal):
    def test_examples_and_routes(self):
        cfg = template()
        data = profile()
        self.assertEqual(set(REGISTRY), published_sources() | {"soc", "agent"})
        for key in published_sources() | {"soc", "agent"}:
            with self.subTest(adapter=key):
                r = json.loads(Path("adapters", key + ".schema.json").read_bytes())
                if key in data:
                    self.assertEqual(r, data[key])
                self.assertTrue(r.get("properties") or r.get("oneOf") or r.get("pattern"))
                ops = r["x-soc"]
                self.assertTrue(ops["instruction"] and ops["normalized_fields"])
                samples = r["examples"]
                self.assertTrue(samples)
                if key in {"soc", "agent"}:
                    self.assertNotIn("feed", ops)
                    self.assertEqual([parse(key, e).kind for e in samples], ops["expected_kinds"])
                    continue
                cfg["syslog_routes"].append(ops["syslog_route"])
                self.check(self.c.post("/api/assets", json=ops["asset"]))
                form = dict(ops["feed"], label=ops["feed"]["label"] + "-" + self.uid)
                token = self.check(self.c.post("/api/admin/feeds", json=form))["token"]
                self.assertTrue(form["synthetic"])
                result = self.check(
                    self.c.post(
                        "/api/v1/events",
                        headers={"Authorization": "Bearer " + token},
                        json={"records": samples},
                    )
                )["results"]
                self.assertEqual([v["status"] for v in result], ["accepted"] * len(samples))
                self.assertEqual([v["kind"] for v in result], ops["expected_kinds"])
        check_site(cfg, host=False)

    def test_bearer_reports_only_own_binding_before_upload(self):
        from tests.portal import client

        form = dict(label="sample-" + self.uid, asset=self.primary, source="windows", synthetic=True, days=1)
        token = self.check(self.c.post("/api/admin/feeds", json=form))["token"]
        with client() as other:
            path = "/api/v1/feed"
            self.assertEqual(self.c.get(path).status_code, 401)
            other.headers.update({"Authorization": "Bearer " + token})
            metadata = self.check(other.get(path))
            self.assertEqual(set(metadata), {"label", "asset", "source", "synthetic", "expires"})
            for k in ("asset", "source", "label", "synthetic"):
                self.assertEqual(metadata[k], form[k])
            self.assertEqual(other.get("/api/dashboard").status_code, 401)
            self.check(self.c.delete("/api/admin/feeds/" + form["label"]))
            self.assertEqual(other.get(path).status_code, 403)

    def test_metadata_only_snapshot_is_explicitly_partial_and_replayable(self):
        row = dict(
            uid="System/qa/72",
            metadata_only=True,
            win=dict(
                system=dict(channel="System", eventID=7036, eventRecordID="72", systemTime=self.time(1)),
                eventdata={},
            ),
        )
        first, second = self.send("windows", [row, row])
        self.assertEqual((first["status"], second["status"]), ("accepted", "duplicate"))
        self.assertEqual(first["quality"], "partial")
        detail = self.check(self.c.get("/api/events/" + first["id"]))
        self.assertTrue(detail["data"]["metadata_only"])
        self.assertEqual(detail["data"]["user"], "")
