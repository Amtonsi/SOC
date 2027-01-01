"""Acceptance records must be bound to a source archive, a medium, and local evidence."""

import unittest
from tests.qa_site import lab
from tools.evidence import VERSION, validate


class Delivery(unittest.TestCase):
    def test_qa_roles_and_sources(self):
        c, _ = lab("192.0.2.10", "192.0.2.1", "192.0.2.3", "192.0.2.5", "192.0.2.9", "192.0.2.128/25")
        self.assertNotIn("192.0.2.3/32", c["source_networks"])
        self.assertNotIn("192.0.2.5/32", c["admin_networks"])
        self.assertEqual([r.get("synthetic", False) for r in c["syslog_routes"]], [True, True, True, False])
        self.assertFalse(c["xp_agents"])

    def test_release_acceptance_requires_linked_local_evidence(self):
        sha = "a" * 64
        offline = "b" * 64
        row = dict(
            id="QA-001",
            at="2026-01-10T10:55:00Z",
            name="Разбор",
            status="PASS",
            expected="одна запись",
            actual="получена одна запись",
            proof=["proof/events.json"],
            version=VERSION,
            sha256=sha,
        )
        row["class"] = "синтетические"
        doc = dict(version=VERSION, sha256=sha, offline_sha256=offline, versions={"SOC": VERSION}, checks=[row])
        files = {"proof/events.json": "c" * 64}
        self.assertEqual(validate(doc, sha, files, offline)["summary"]["PASS"], 1)
        for key, wrong in [
            ("status", "OK"),
            ("proof", []),
            ("proof", ["../host.txt"]),
            ("proof", ["proof/missing.txt"]),
            ("version", "prototype"),
            ("sha256", "f" * 64),
            ("at", "2026-01-01"),
        ]:
            with self.subTest(field=key):
                with self.assertRaises(ValueError):
                    validate(dict(doc, checks=[{**row, key: wrong}]), sha, files, offline)
        with self.assertRaises(ValueError):
            validate(dict(doc, checks=[row, row]), sha, files, offline)
        with self.assertRaises(ValueError):
            validate(doc, sha, files, "d" * 64)
