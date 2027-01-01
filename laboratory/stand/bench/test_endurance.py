"""Public contract for the laboratory performance report."""

import unittest

from laboratory.stand.bench.endurance import reconcile


class Reports(unittest.TestCase):
    def test_delivery_compares_dashboard_csv_and_real_index_counts(self):
        sample = {
            "subject": "load-bdc3eac63f",
            "sent": 1200,
            "accepted": 1200,
            "dashboard": 1200,
            "exported": 1200,
        }
        index = {
            "subject": sample["subject"],
            "received": 1200,
            "indexed": 1200,
            "found": 1199,
        }
        report = reconcile([sample], [index], expected_minutes=1)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["counts"]["found"], 1199)
        self.assertEqual(report["mismatches"], [sample["subject"]])
        report = reconcile([sample], [dict(index, found=1200)], expected_minutes=1)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["target"], 1200)

    def test_counts_cannot_hide_missing_frames_or_duplicate_identifiers(self):
        self.assertEqual(reconcile([], [], expected_minutes=1)["status"], "FAIL")
        first = {
            "subject": "load-028ddbd089",
            "sent": 1200,
            "accepted": 1200,
            "dashboard": 1200,
            "exported": 1200,
        }
        with self.assertRaises(ValueError):
            reconcile([first, first], [], expected_minutes=2)
        with self.assertRaises(ValueError):
            reconcile([dict(first, sent=True)], [], expected_minutes=1)
        with self.assertRaises(ValueError):
            reconcile([dict(first, subject="ordinary asset")], [], expected_minutes=1)

    def test_csv_counts_records_not_occurrences_in_one_row(self):
        from laboratory.stand.bench.endurance import count_export

        csv = 'Имя;Описание\n"load-a";"load-a\nперенос"\n"load-a";"тест"\n'
        self.assertEqual(count_export(csv.encode("utf-8-sig"), "load-a"), 2)
        with self.assertRaises(ValueError):
            count_export((csv + "other;тест\n").encode(), "load-a")

    def test_runner_requires_private_lab_address_and_a_bounded_duration(self):
        from laboratory.stand.bench.endurance import target

        for url in (
            "http://10.77.40.50",
            "https://example.com",
            "https://192.168.1.1/path",
            "https://192.168.1.1@10.0.0.1",
            "https://127.0.0.1",
            "https://169.254.169.254",
        ):
            with self.assertRaises(ValueError):
                target(url, 120)
        for minutes in (0, 361, 1.5, True):
            with self.assertRaises(ValueError):
                target("https://10.77.40.50", minutes)
        self.assertEqual(target("https://10.77.40.50", 120), "10.77.40.50")
