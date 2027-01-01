"""Check exact evidence pairs for the synthetic batch in tests/live.py."""

from contextlib import redirect_stdout
import io
import json
import unittest
from unittest.mock import MagicMock, patch
from uuid import UUID

from laboratory.verification.check_links import check, main


# Zero-based positions in the client receipt, independent of the validator's tables.
LINKS = {
    "auth-chain": [0, 1, 2, 3, 4, 5],
    "admin-change": [6],
    "log-cleared": [8],
    "usb-access": [7, 10],
    "malware": [15],
    "protection-chain": [5, 12, 15],
    "vulnerability": [19],
    "availability": [21],
    "ot-alert": [23],
}
EVENTS = {
    **dict.fromkeys(range(5), ("windows", "auth.failure")),
    5: ("windows", "auth.success"),
    6: ("windows", "admin.group"),
    7: ("windows", "file.access"),
    8: ("windows", "log.cleared"),
    10: ("usb", "usb.connected"),
    12: ("cisco", "network.deny"),
    15: ("kaspersky", "protection.detection"),
    19: ("integrity", "vulnerability.detected"),
    21: ("zabbix", "zabbix.down"),
    23: ("ot", "ot.alert"),
}


def uid(n):
    return str(UUID(int=0xABC000 + n, version=4))


class CheckLinksTests(unittest.TestCase):
    def setUp(self):
        ids = [uid(i) for i in range(29)]
        rules = {key: uid(n) for n, key in enumerate(LINKS, 100)}
        self.summary = dict(asset="qa-out", event_ids=ids, rules=rules)
        self.rows = []
        for rule, positions in LINKS.items():
            for i in positions:
                source, kind = EVENTS[i]
                self.rows.append(dict(
                    incident=rules[rule], event=ids[i], rule=rule, source=source, kind=kind,
                    protocol="Modbus/TCP" if i == 23 else None, asset="qa-out",
                    context=True, synthetic=True, indexed=True, quality="ok",
                ))

    def test_unordered_rows_and_shared_evidence(self):
        expected = dict(incidents=9, events=15, links=17, reused=[5, 15], checks=LINKS)
        self.assertEqual(check(self.summary, self.rows[::-1]), expected)

    def test_missing_extra_and_duplicate_pairs(self):
        cases = {
            "missing": self.rows[:-1],
            "extra": self.rows + self.rows[:1],
            "duplicate": [self.rows[1], *self.rows[1:]],
        }
        for label, rows in cases.items():
            with self.subTest(label=label), self.assertRaises(ValueError):
                check(self.summary, rows)

    def test_wrong_event_in_same_batch(self):
        substitutions = {
            "log-cleared": 6,
            "ot-alert": 24,
            "protection-chain": 4,
            "vulnerability": 20,
            "availability": 22,
        }
        for rule, index in substitutions.items():
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                rows = [r.copy() for r in self.rows]
                next(r for r in rows if r["rule"] == rule)["event"] = uid(index)
                check(self.summary, rows)

    def test_swapped_receipt_positions_preserve_totals_but_break_links(self):
        for a, b in ((8, 23), (7, 10)):
            ids = self.summary["event_ids"].copy()
            ids[a], ids[b] = ids[b], ids[a]
            with self.subTest(pair=(a, b)), self.assertRaises(ValueError):
                check({**self.summary, "event_ids": ids}, self.rows)

    def test_event_and_incident_attributes(self):
        changes = [
            dict(incident=self.summary["rules"]["log-cleared"]), dict(rule="admin-change"),
            dict(event=uid(90)), dict(source="json"), dict(kind="ot.observation"),
            dict(protocol=None), dict(protocol="Other"), dict(asset="qa-other"), dict(quality="partial"),
        ]
        changes.extend({field: value} for field in ("context", "synthetic", "indexed") for value in (False, 1))
        for change in changes:
            with self.subTest(change=change), self.assertRaises(ValueError):
                check(self.summary, [*self.rows[:-1], {**self.rows[-1], **change}])

    def test_complete_and_unambiguous_receipt(self):
        ids = self.summary["event_ids"]
        rules = self.summary["rules"]
        # The last JSON event has no evidence links, but its ID still belongs to the receipt.
        for bad_ids in (
            ids[:-1], ids + [uid(29)], ids[:-1] + [ids[-2]],
            ids[:-1] + [ids[-1].upper()], ids[:-1] + [str(UUID(int=1, version=1))],
        ):
            with self.subTest(last=bad_ids[-1]), self.assertRaises(ValueError):
                check({**self.summary, "event_ids": bad_ids}, self.rows)
        for bad_rules in (
            {k: v for k, v in rules.items() if k != "ot-alert"},
            {**rules, "extra": uid(111)},
            {**rules, "malware": rules["protection-chain"]},
        ):
            with self.subTest(rules=bad_rules), self.assertRaises(ValueError):
                check({**self.summary, "rules": bad_rules}, self.rows)

    def test_cli_reads_only_one_fixture_and_reports_positions(self):
        asset = "qa-fixture-0123456789"
        summary = dict(self.summary, asset=asset, version="0.1.6", test="sources")
        module = MagicMock()
        db = module.connect.return_value.__enter__.return_value
        db.execute.return_value.fetchall.return_value = [dict(r, asset=asset) for r in self.rows]
        output = io.StringIO()
        with patch.dict("sys.modules", {"soc.db": module}), patch("sys.stdin") as stdin:
            stdin.buffer.read.return_value = json.dumps([summary, summary]).encode()
            with self.assertRaises(ValueError):
                main()
            module.connect.assert_not_called()
            stdin.buffer.read.return_value = json.dumps([{"test": "access"}, summary]).encode()
            with redirect_stdout(output):
                main()
        self.assertEqual(db.execute.call_args_list[0].args, ("SET TRANSACTION READ ONLY",))
        self.assertEqual(json.loads(output.getvalue()), dict(
            incidents=9, events=15, links=17, reused=[5, 15], checks=LINKS,
        ))


if __name__ == "__main__":
    unittest.main()
