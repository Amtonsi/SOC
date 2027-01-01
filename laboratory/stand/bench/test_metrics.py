"""The observer must not smooth away disk contention or hide missing samples."""

import unittest


class Telemetry(unittest.TestCase):
    def test_rates_and_cpu_wait(self):
        from laboratory.stand.bench.observe import io_interval

        base = {
            "cpu_total": 100,
            "cpu_wait": 20,
            "read": 10,
            "write": 40,
            "busy": 900,
            "pressure": 50,
        }
        end = {
            "cpu_total": 500,
            "cpu_wait": 80,
            "read": 4106,
            "write": 2088,
            "busy": 1400,
            "pressure": 200050,
        }
        out = io_interval(base, end, 2.0)
        self.assertEqual(out["iowait_pct"], 15.0)
        self.assertEqual(out["io_stall_pct"], 10.0)
        self.assertEqual(out["disk_read_mib"], 2.0)
        self.assertEqual(out["disk_written_mib"], 1.0)
        self.assertEqual(out["busy_ms"], 500)
        self.assertIsNone(
            io_interval({**base, "pressure": None}, end, 2.0)["io_stall_pct"]
        )
        with self.assertRaises(ValueError):
            io_interval(end, base, 2.0)

    def test_failed_series_stays_failed(self):
        from laboratory.stand.bench.endurance import finish_series

        samples = [
            {
                "minute": 1,
                "synthetic": True,
                "sent": 1200,
                "accepted": 1200,
                "exported": 1200,
                "dashboard": 1200,
                "subject": "load-0123affee4",
                "http_ms": [20.0] * 60,
                "jitter_ms": [0] * 60,
                "key_rejected": 403,
                "after_logout": 401,
            }
        ]
        index = {
            "status": "PASS",
            "outside_scope": 0,
            "series": [
                {
                    "subject": "load-0123affee4",
                    "received": 1200,
                    "indexed": 1200,
                    "found": 1200,
                    "raw": 1200,
                    "uids": 1200,
                    "ok": True,
                    "id_sha256": "a" * 64,
                    "index_id_sha256": "a" * 64,
                }
            ],
        }
        result = finish_series(samples, index, 1)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["counts"]["raw"], 1200)
        self.assertEqual(
            finish_series(samples, {**index, "status": "FAIL"}, 1)["status"], "FAIL"
        )
        for key, x in (
            ("after_logout", 200),
            ("key_rejected", 200),
            ("http_ms", [1]),
            ("synthetic", False),
            ("minute", 2),
            ("jitter_ms", [3120] * 60),
        ):
            self.assertEqual(
                finish_series([{**samples[0], key: x}], index, 1)["status"], "FAIL"
            )
        for key, x in (
            ("ok", False),
            ("raw", 1199),
            ("uids", 1199),
            ("index_id_sha256", "b" * 64),
        ):
            changed = {**index, "series": [{**index["series"][0], key: x}]}
            self.assertEqual(finish_series(samples, changed, 1)["status"], "FAIL")

    def test_interrupted_work_is_retained_without_any_secret(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from laboratory.stand.bench.endurance import exercise

        def fail(*args, **kwargs):
            kwargs["progress"].update(
                subject="load-acb12345de",
                sent=760,
                accepted=740,
                http_ms=[75.0],
                jitter_ms=[3045.8],
                stage="frame",
            )
            raise AssertionError("must not reveal exception text")

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("laboratory.stand.bench.endurance.minute", side_effect=fail),
        ):
            root = Path(tmp).resolve()
            ca = root / "ca.pem"
            ca.write_bytes(b"test")
            with self.assertRaises(AssertionError):
                exercise(
                    "https://10.77.40.50",
                    ca,
                    {"password": "dummy-not-for-log"},
                    root,
                    1,
                )
            record = root / "interrupted.json"
            self.assertTrue(record.exists())
            body = record.read_text("utf8")
            self.assertNotIn("dummy-not-for-log", body)
            self.assertNotIn("must not reveal", body)
            interrupted = json.loads(body)
            self.assertEqual(interrupted["accepted"], 740)
            self.assertEqual(interrupted["error"], "AssertionError")
            self.assertFalse((root / "client.json").exists())
