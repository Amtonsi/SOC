"""Test meaningful resource summaries and post-boot equality."""

import unittest

from fieldkit.metrics import aggregate_resources, check_totals, compare_index


class Metrics(unittest.TestCase):
    def test_weighted_samples_do_not_distort_cpu_mean(self):
        base = {
            "interval_s": 5,
            "cpu_percent": 6,
            "MemAvailable": 8000,
            "MemTotal": 11698,
            "working_set_mib": 4000,
            "containers": 11,
            "win_free_mib": 6200,
            "win_disk_free_mib": 35200,
            "disk_free_mib": 120000,
            "data_mib": 800,
            "iowait_pct": 2.0,
            "io_stall_pct": None,
            "busy_ms": 100,
            "disk_read_mib": 20,
            "disk_written_mib": 13,
        }
        rows = [
            base,
            {
                **base,
                "interval_s": 1,
                "cpu_percent": 18,
                "MemAvailable": 7600,
                "data_mib": 850,
                "disk_free_mib": 119950,
                "working_set_mib": 4200,
            },
        ]
        out = aggregate_resources(rows)
        self.assertEqual(out["cpu_average"], 8.0)
        self.assertEqual(out["containers_peak_mib"], 4200)
        self.assertEqual(out["data_delta_mib"], 50)
        self.assertEqual(out["disk_written_mib"], 26)
        self.assertEqual(out["ram_floor_mib"], 7600)
        self.assertIsNone(out["io_stall_peak"])
        self.assertEqual(out["disk_free_floor_mib"], 119950)
        self.assertEqual(out["seconds"], 6.0)

    def test_reboot_comparison_denies_equal_counts_with_different_ids(self):
        entry = {
            "subject": "load-123456789a",
            "raw": 1200,
            "uids": 1200,
            "received": 1200,
            "indexed": 1200,
            "found": 1200,
            "id_sha256": "c" * 64,
            "index_id_sha256": "c" * 64,
            "ok": True,
        }
        report = {
            "status": "PASS",
            "series": [entry],
            "outside_scope": 0,
            "total": {"id_sha256": "c" * 64, "received": 1200},
        }
        compare_index(report, report)
        for broken in (
            {**report, "status": "FAIL"},
            {**report, "series": [{**entry, "id_sha256": "b" * 64}]},
            {**report, "series": [{**entry, "uids": 1199}]},
            {**report, "series": []},
        ):
            with self.assertRaises(ValueError):
                compare_index(report, broken)

    def test_every_measured_boundary_is_mandatory(self):
        counts = dict.fromkeys(
            [
                "sent",
                "accepted",
                "received",
                "dashboard",
                "exported",
                "found",
                "indexed",
                "raw",
                "uids",
            ],
            1200,
        )
        check_totals(counts, 1200)
        with self.assertRaises(ValueError):
            check_totals({**counts, "found": 1199}, 1200)
        with self.assertRaises(ValueError):
            check_totals({"accepted": 1200}, 1200)
