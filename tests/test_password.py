from pathlib import Path

from tests.portal import Portal
from tools.policy import extract


class Audit(Portal):
    def snapshot(self, t, **fields):
        base = dict(run_id="run-" + str(t), observed_at_utc=self.time(t), collection_status="ok")
        user = dict(
            base,
            kind="user",
            sid="S-1-5-21-10-20-30-624",
            username="Дежурный",
            enabled=True,
            locked=True,
            age_seconds=65 * 86400,
            never_expires=False,
        )
        user.update(fields)
        summary = dict(
            base,
            kind="summary",
            enumeration_complete=True,
            identity_complete=True,
            expected_user_count=1,
            emitted_user_count=1,
            unknown_count=0,
            policy_read_status="ok",
            policy_max_age_seconds=75 * 86400,
            policy_max_age_unlimited=False,
        )
        return user, summary

    def state(self, aid=None, **kw):
        data = self.dashboard(section="accounts", asset=aid or self.primary, **kw)
        (row,) = data["states"]
        return row

    def test_same_sid_different_sites_late_summary_and_partial_replacement(self):
        west = self.asset("west", site="west")
        first = self.snapshot(0)
        self.send("password", list(reversed(first)))
        self.send("password", list(first), west)
        current = self.state()
        self.assertEqual(current["quality"], "ok")
        self.assertEqual(current["data"]["exceeded"], 1)
        self.assertEqual(self.state(west)["data"]["exceeded"], 0)
        self.assertFalse(current["data"]["users"][0]["policy_expired_calculated"])
        self.assertTrue(current["data"]["users"][0]["locked"])
        self.assertEqual(self.send("password", [first[0]])[0]["status"], "duplicate")
        self.send("password", [self.snapshot(20)[1]])
        self.assertEqual(self.state()["quality"], "partial")
        self.send("password", list(self.snapshot(15)))
        self.assertEqual(self.state()["data"]["run_id"], "run-20")
        self.send("password", [self.snapshot(20)[0]])
        self.assertEqual(self.state()["quality"], "ok")

    def test_missing_ages_are_unknown_disabled_is_not_an_overdue_active_identity(self):
        self.send("password", list(self.snapshot(0, age_seconds=None)))
        row = self.state()
        self.assertEqual(row["quality"], "partial")
        self.assertIsNone(row["data"]["users"][0]["age_days"])
        self.send("password", list(self.snapshot(10, enabled=False, never_expires=True)))
        data = self.state()["data"]
        self.assertEqual((data["assessed"], data["disabled"], data["exceeded"]), (0, 1, 0))
        self.assertFalse(data["users"][0]["policy_expired_calculated"])

    def test_report_does_not_cross_synthetic_boundary(self):
        f = Path("tests/samples/PasswordPolicy_Example_Report.html")
        p = dict(change="REQ-17", operator="Инженер", approver="Согласующий", action="review", ts=self.time(0))
        with self.assertRaises(ValueError):
            extract(f.read_bytes(), **p)
        report = extract(f.read_bytes(), synthetic=True, **p)
        self.assertEqual(len(report["values"]), 11)
        self.assertEqual(self.send("policy", [report], synthetic=False)[0]["status"], "rejected")
        r = self.send("policy", [report])[0]
        self.assertEqual(r["status"], "accepted")
        self.assertFalse(self.cases("admin-change"))

    def test_snapshot_search_by_account_name_in_visible_state(self):
        self.send("password", list(self.snapshot(0)))
        self.assertEqual(len(self.dashboard(section="accounts", q="дежурный")["states"]), 1)
        self.assertEqual(len(self.dashboard(section="accounts", q="нетТакого")["states"]), 0)

    def test_missing_policy_and_inconsistent_counts_are_partial(self):
        for i, kw in enumerate(
            [
                dict(policy_read_status="unavailable"),
                dict(policy_max_age_seconds=None),
                dict(unknown_count=None),
                dict(known_enabled_count=0),
                dict(excluded_count=1),
            ]
        ):
            user, summary = self.snapshot(i * 10, policy_expired_calculated=True)
            summary.update(kw)
            self.send("password", [user, summary])
            with self.subTest(fields=kw):
                row = self.state()
                self.assertEqual(row["quality"], "partial")
                if i < 2:
                    self.assertIsNone(row["data"]["users"][0]["policy_expired_calculated"])
        u, s = self.snapshot(100, never_expires=None)
        self.send("password", [u, s])
        self.assertEqual(self.state()["quality"], "partial")

    def test_policy_and_accounts_exports_include_readable_comparisons_and_identity(self):
        import csv
        import io

        f = Path("tests/samples/PasswordPolicy_Example_Report.html")
        report = extract(
            f.read_bytes(),
            change="REQ-88",
            operator="Исполнитель",
            approver="Согласующий",
            action="review",
            ts=self.time(20),
            synthetic=True,
        )
        self.assertEqual(self.send("policy", [report])[0]["status"], "accepted")
        self.send("password", list(self.snapshot(0)))
        args = dict(section="accounts", synthetic="true", asset=self.primary)

        def export(table, fmt, **filters):
            r = self.c.get("/api/export/" + table + "/" + fmt, params={**args, **filters})
            self.assertEqual(r.status_code, 200)
            return r

        ev = export("event", "csv", source="policy").content.decode("utf-8-sig")
        self.assertIn(report["report_sha256"], ev)
        self.assertIn("Согласующий", ev)
        cells = list(csv.reader(io.StringIO(ev), delimiter=";"))
        for item in report["values"]:
            (row,) = [r for r in cells if item["name"] in r and "REQ-88" in r]
            self.assertEqual(row[0], "ДА")
            self.assertEqual(row[-5:], list(item.values()))
        st = export("state", "html").text
        for field in ("Срок по политике истёк", "Порог, дней", "S-1-5-21-10-20-30-624", "Дежурный", "SID"):
            self.assertIn(field, st)
        self.assertNotIn("age_seconds", st)
        for target in ["state", "event"]:
            self.assertTrue(export(target, "pdf").content.startswith(b"%PDF"))
        self.assertNotIn("REQ-88", export("event", "html", source="password").text)
        self.assertNotIn(report["report_sha256"], export("event", "csv", synthetic="false").text)
