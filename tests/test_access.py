import secrets

from tests.portal import Portal, client, login


def strong():
    return "Tt7!" + secrets.token_hex(19)


class Access(Portal):
    def account(self, role, sites=("main",)):
        name = "qa-" + role + "-" + self.uid
        pw = strong()
        self.check(
            self.c.post("/api/admin/users", json=dict(login=name, password=pw, role=role, sites=list(sites)))
        )
        c = client()
        self.addCleanup(c.close)
        login(c, name, pw)
        return c, name, pw

    def test_deferred_failure_cannot_issue_session_or_acknowledge_changes(self):
        from contextlib import contextmanager
        from unittest.mock import patch

        from soc.auth import COOKIE
        from soc.db import connect
        from soc.settings import key, site

        @contextmanager
        def rejected_commit():
            # An actual PostgreSQL constraint error raised only when the transaction ends.
            with connect() as db:
                db.execute("CREATE TEMP TABLE qa_deferred (id int UNIQUE DEFERRABLE INITIALLY DEFERRED)")
                db.execute("INSERT INTO qa_deferred VALUES (1), (1)")
                yield db

        title = "rollback-" + self.uid
        with client() as fresh, patch("soc.auth.connect", rejected_commit):
            r = fresh.post("/api/login", json={"login": site()["admin"], "password": key("portal")})
            changed = self.c.post("/api/views", json={"name": title, "settings": {"site": "main"}})
        self.assertEqual((r.status_code, changed.status_code), (409, 409))
        self.assertNotIn(COOKIE, r.cookies)
        self.assertNotIn("csrf", r.text)
        self.assertNotIn(title, [v["name"] for v in self.check(self.c.get("/api/options"))["views"]])

    def test_isolation_by_site_zone_and_role(self):
        west = self.asset("west", site="west", zone="OT")
        it = self.asset("it")
        evt = self.put("windows", 1, eventid=1102)
        other = self.put("windows", 2, west, eventid=1102)
        local = self.put("windows", 3, it, eventid=1102)
        (incident,) = self.cases("log-cleared", asset=west)
        for role in ("operator", "ot", "analyst", "auditor", "admin"):
            with self.subTest(role=role):
                c, _, _ = self.account(role)
                self.assertFalse(self.check(c.get("/api/me"))["native"])
                self.assertEqual(c.get("/internal/authorize").status_code, 403)
                self.assertEqual(c.get("/api/admin/users").status_code, 403)
                self.assertEqual(c.get("/api/audit").status_code, 200 if role in ("auditor", "admin") else 403)
                allowed = self.check(c.get("/api/events/" + evt))
                self.assertEqual("original" in allowed, role != "operator")
                self.assertEqual(c.get("/api/events/" + local).status_code, 404 if role == "ot" else 200)
                for route in [
                    "events/" + other,
                    "assets/" + west,
                    "incidents/" + incident["id"],
                    "incidents/" + incident["id"] + "/report/html",
                ]:
                    self.assertEqual(c.get("/api/" + route).status_code, 404)
                params = {"synthetic": "true", "site": "west"}
                restricted = self.check(c.get("/api/dashboard", params=params))
                for key in ("events", "assets", "incidents", "states", "zones", "sources"):
                    self.assertEqual(restricted[key], [])
                csv = c.get("/api/export/event/csv", params={"synthetic": "true"})
                self.assertEqual(csv.status_code, 200)
                self.assertNotIn(west, csv.text)
                self.assertIn(self.primary, csv.text)
                if role == "ot":
                    self.assertNotIn(it, csv.text)

    def test_object_is_an_independent_persistent_scope(self):
        title = "Цех № 1 / " + self.uid
        a = self.asset("one", object=title)
        b = self.asset("two", object=title + "0")
        other = self.asset("west", object=title, site="west")
        for i, aid in enumerate((a, b, other)):
            self.put("windows", i, aid, eventid=1102)
        local, _, _ = self.account("analyst")
        q = dict(object=title, synthetic="true", segment="Входная сеть")
        data = self.check(local.get("/api/dashboard", params=q))
        self.assertEqual(data["counts"]["events"], 1)
        self.assertEqual([r["id"] for r in data["assets"]], [a])
        self.assertEqual([r["asset"] for r in data["incidents"]], [a])
        self.assertEqual([r["asset"] for r in data["events"]], [a])
        self.check(local.post("/api/views", json={"name": "Объект", "settings": q}))
        available = self.check(local.get("/api/options"))
        self.assertEqual([r["id"] for r in available["assets"] if r["object"] == title], [a])
        self.assertEqual(available["views"][0]["settings"]["object"], title)
        report = local.get("/api/export/event/html", params=q)
        self.assertEqual(report.status_code, 200)
        for value in (a, title):
            self.assertIn(value, report.text)
        for value in (b, other):
            self.assertNotIn(value, report.text)

    def test_password_change_invalidates_other_session_and_old_login(self):
        c, account, old = self.account("analyst")
        new = strong()
        with client() as other:
            login(other, account, old)
            response = c.post("/api/password", json={"current": old, "new": new})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(other.get("/api/me").status_code, 401)
            self.assertEqual(c.get("/api/me").status_code, 401)
            self.assertEqual(c.post("/api/login", json={"login": account, "password": old}).status_code, 401)
            login(c, account, new)
            r = c.get("/api/me")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(self.c.get("/api/audit").text.find(new), -1)

    def test_csrf_disabled_user_and_revoked_feed(self):
        c, account, pw = self.account("analyst")
        self.assertEqual(c.post("/api/logout", headers={"X-CSRF-Token": "wrong"}).status_code, 403)
        self.assertEqual(c.get("/api/me").status_code, 200)
        self.check(
            self.c.post(
                "/api/admin/users",
                json=dict(login=account, enabled=False, role="analyst", revision=1, sites=["main"]),
            )
        )
        self.assertEqual(c.get("/api/me").status_code, 401)
        self.assertEqual(c.post("/api/login", json={"login": account, "password": pw}).status_code, 401)
        label = "qa-" + self.uid
        token = self.check(
            self.c.post(
                "/api/admin/feeds", json=dict(label=label, source="json", asset=self.primary, synthetic=True)
            )
        )["token"]
        self.check(self.c.delete("/api/admin/feeds/" + label))
        r = c.post(
            "/api/v1/events",
            headers={"Authorization": "Bearer " + token},
            json={"records": [{"title": "Тест"}]},
        )
        self.assertEqual(r.status_code, 403)
        self.assertNotIn(token, self.c.get("/api/audit").text)

    def test_manual_case_optimistic_lock_history_closure_and_reports(self):
        eid = self.put("json", 0, title="Проверка вручную", subject="Свидетельство")
        body = dict(
            event_id=eid, reason="Проверка поступления журналов", title="Регистрация вручную", priority=2
        )
        for role in ("auditor", "operator"):
            c, _, _ = self.account(role)
            self.assertEqual(c.post("/api/incidents", json=body).status_code, 403)
        c, person, _ = self.account("analyst")
        case = self.check(c.post("/api/incidents", json=body), 201)["id"]
        self.assertEqual(c.post("/api/incidents", json=body).status_code, 409)
        path = "/api/incidents/" + case
        row = self.check(c.get(path))
        self.assertEqual(row["rule"], "manual")
        self.assertEqual(row["owner"], person)
        self.assertEqual(len(row["evidence"][0]["digest"]), 64)
        edit = dict(version=1, priority=1, status="investigating", comment="Назначена проверка")
        self.check(c.patch(path, json=edit))
        self.assertEqual(c.patch(path, json=edit).status_code, 409)
        self.assertEqual(c.patch(path, json=dict(version=2, status="closed")).status_code, 422)
        last = self.check(c.patch(path, json=dict(version=2, status="closed", comment="Причина установлена")))
        self.assertEqual([e["action"] for e in last["timeline"]], ["manual", "edit", "edit"])
        self.assertEqual(last["status"], "closed")
        for fmt in ("pdf", "csv", "html"):
            r = c.get(path + "/report/" + fmt)
            self.assertEqual(r.status_code, 200)
            if fmt != "pdf":
                self.assertIn("Причина установлена", r.text)
                self.assertIn(eid, r.text)

    def test_event_links_distinguish_manual_and_rule_based_cases(self):
        eid = self.put("windows", 0, eventid=1102)
        event = "/api/events/" + eid
        (automatic,) = self.check(self.c.get(event))["cases"]
        self.assertEqual(automatic.get("rule"), "log-cleared")
        opened = self.check(
            self.c.post(
                "/api/incidents",
                json={
                    "event_id": eid,
                    "priority": 4,
                    "title": "Контроль свидетельства",
                    "reason": "Отдельный разбор",
                },
            ),
            201,
        )
        links = self.check(self.c.get(event))["cases"]
        self.assertEqual(
            {v["id"]: v["rule"] for v in links}, {automatic["id"]: "log-cleared", opened["id"]: "manual"}
        )

    def test_replays_of_closed_incidents_do_not_hide_new_alert(self):
        self.put("windows", 0, eventid=1102)
        (row,) = self.cases("log-cleared")
        self.check(
            self.c.patch(
                "/api/incidents/" + row["id"],
                json=dict(version=1, status="false_positive", comment="Согласованный тест"),
            )
        )
        self.put("windows", 10, eventid=1102)
        self.assertEqual(len(self.cases("log-cleared")), 2)
