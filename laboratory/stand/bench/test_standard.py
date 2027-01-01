"""Guard a finite run against the wrong host and against missing telemetry."""

import unittest

from laboratory.stand.bench.standard import guard, report_checks, verify_site


class Standard(unittest.TestCase):
    def test_profile_constraints(self):
        site = {
            "admin_ip": "10.77.40.50",
            "profile": "standard",
            "expected_eps": 20,
            "retention_days": 2,
            "raw_days": 1,
        }
        verify_site(site, "https://10.77.40.50", 120)
        for k, v in (
            ("admin_ip", "10.77.40.49"),
            ("profile", "minimal"),
            ("expected_eps", 75),
            ("retention_days", 0),
            ("raw_days", 0),
        ):
            with self.assertRaises(ValueError):
                verify_site({**site, k: v}, "https://10.77.40.50", 120)

    def test_low_memory_requests_a_stop(self):
        row = {
            "win_free_mib": 2000,
            "win_disk_free_mib": 30000,
            "MemAvailable": 6000,
            "disk_free_mib": 50000,
        }
        self.assertIsNone(guard(row))
        for key in row:
            self.assertTrue(guard({**row, key: 0}))

    def test_report_requires_full_telemetry(self):
        r = {
            "state": "INPUT_COMPLETE",
            "observer": 0,
            "issues": [],
            "minutes": 1,
            "clock": [0.01, 0.0],
            "clock_end": [0.02, -0.008],
        }
        c = {"minutes": 1, "seconds": 60.0, "total": 1200}
        samples = [
            {"containers": 11, "interval_s": 5, "vcpu": 6, "MemTotal": 11698}
            for _ in range(13)
        ]
        self.assertEqual(report_checks(r, c, samples), [])
        for change in (
            {"observer": None},
            {"issues": ["stop"]},
            {"state": "INTERRUPTED"},
            {"clock_end": [0.02, 100]},
        ):
            self.assertTrue(report_checks({**r, **change}, c, samples))
        self.assertTrue(report_checks(r, c, samples[:5]))
        self.assertTrue(
            report_checks(r, c, [*samples, dict(samples[0], containers=10)])
        )
