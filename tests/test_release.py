"""Acceptance records must be bound to a source archive, a medium, and local evidence."""

import gzip
import unittest

from tests.qa_site import lab
from tools.evidence import VERSION, validate
from tools.release import stored_gzip


class Delivery(unittest.TestCase):
    def test_portable_gzip_roundtrip_at_every_block_boundary(self):
        for n in (0, 1, 65534, 65535, 65536, 131070, 131071):
            sample = (bytes(range(251)) * (n // 251 + 1))[:n]
            encoded = stored_gzip(sample)
            self.assertEqual(len(encoded), 18 + n + 5 * max(1, (n + 65534) // 65535))
            self.assertEqual(gzip.decompress(encoded), sample)

    def test_notices_and_mit_license_are_packaged(self):
        from tools.release import TOP

        self.assertTrue({"LICENSE", "NOTICE.md"} <= TOP)

    def test_offline_timer_is_optional_and_part_of_verified_sources(self):
        from tools.release import TOP

        self.assertIn("fieldkit/offline_cache.py", TOP)
        self.assertIn("fieldkit/test_cache.py", TOP)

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
        doc = dict(
            version=VERSION, sha256=sha, offline_sha256=offline, versions={"SOC": VERSION}, checks=[row]
        )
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
