"""Exercise portal authorization and the isolated advisor's wire contract offline."""

import asyncio
import json
import os
import unittest
from contextlib import nullcontext
from unittest.mock import patch
from uuid import uuid4

import httpx

from soc import advisor
from soc.auth import COOKIE
from soc.db import sha
from tests.portal import client

CATALOG = "/api/advisor/catalog"
ASK = "/api/advisor/ask"
ASK_RULE = {"rule": "usb-access", "question": "Что означает этот сигнал?"}
PATH = {
    "channel": "udp",
    "adapter": "syslog",
    "sender": "192.0.2.7",
    "destination": "192.0.2.2",
    "target": 514,
    "expected": "OT",
}


class PortalDB:
    """Only auth/session housekeeping and bound_incident's reads are expected."""

    def __init__(self):
        self.account = {
            "login": "test-operator",
            "role": "operator",
            "sites": ["main"],
            "csrf": "private-csrf",
            "external": False,
        }
        self.incident = {
            "id": uuid4(),
            "title": "private-title",
            "owner": "private-owner",
            "asset": "private-asset",
            "site": "main",
            "zone": "IT",
            "rule": "auth-chain",
            "priority": 2,
            "occurrences": 7,
            "synthetic": False,
        }
        self.active = False
        self.value = None

    def execute(self, sql, args):
        self.active = True
        if "FROM web_session s" in sql:
            self.value = self.account if args[0] in {sha("private-session"), sha("another-session")} else None
        elif sql.startswith("SELECT * FROM incident WHERE id=") and "FOR UPDATE" not in sql:
            self.value = self.incident.copy() if args == (self.incident["id"],) else None
        elif "FROM event e JOIN evidence" in sql or "FROM timeline WHERE incident_id" in sql:
            self.value = [{"info": "private-evidence"}]
        elif not sql.startswith(("UPDATE web_session SET expires", "INSERT INTO audit(")):
            raise AssertionError("Unexpected query")
        return self

    def fetchone(self):
        return self.value

    def fetchall(self):
        return self.value

    def commit(self):
        self.active = False


class AdvisorAPI(unittest.TestCase):
    def setUp(self):
        self.db = PortalDB()
        self.config = {
            "source_ip": "192.0.2.2",
            "admin_ip": "192.0.2.1",
            "source_networks": ["192.0.2.0/24"],
            "sites": {"main": {}},
            "syslog_routes": [],
            "sources": ["cisco", "windows", "linux"],
            "tls_clients": True,
            "session_minutes": 30,
            "ports": {
                "agent": 1514,
                "enroll": 1515,
                "syslog_udp": 5514,
                "syslog_tcp": 5514,
                "syslog_tls": 6514,
            },
            "onboarding": {
                "syslog": True,
                "agents": False,
                "port_514": True,
                "limit": 200,
                "profiles": [
                    {"network": "192.0.2.0/24", "zone": "DMZ"},
                    {"network": "192.0.2.7/32", "zone": "IT"},
                ],
            },
        }
        self.enterContext(patch.dict(os.environ, SOC_ADVISOR_ENABLED="1"))
        self.enterContext(patch.object(advisor, "_recent", {}))
        self.enterContext(patch("soc.auth.connect", return_value=nullcontext(self.db)))
        self.enterContext(patch("soc.auth.site", return_value=self.config))
        self.enterContext(patch.object(advisor, "site", return_value=self.config))
        self.c = self.enterContext(client())
        self.c.cookies.set(COOKIE, "private-session")
        self.c.headers.update({"x-csrf-token": "private-csrf", "authorization": "private-header"})
        self.received = []
        self.answer = {
            "intent": "check",
            "via": "guard",
            "title": "Проверка",
            "focus": "Проверка",
            "source": "Строка из выбранного CSV",
            "reference": "soc/rules.py",
            "sections": [{"heading": "Сверьте", "items": ["Журнал"]}],
            "diffs": [],
        }
        self.catalog = {
            "version": "0.1.0",
            "release": "0.1.6",
            "rules": {key: {"title": key, "match": "Условие"} for key in advisor.IDS},
        }
        self.transport = self.enterContext(
            patch.object(httpx, "AsyncHTTPTransport", return_value=httpx.MockTransport(self.respond))
        )

    def respond(self, request):
        self.assertFalse(self.db.active)
        self.assertEqual(request.headers["host"], "127.0.0.1:8846")
        self.assertEqual(str(request.url), advisor.ORIGIN + request.url.path)
        if request.method == "GET":
            self.assertEqual(request.url.path, "/catalog")
            self.assertEqual(set(request.headers), {"host"})
            result = self.catalog
        else:
            self.assertEqual((request.method, request.url.path), ("POST", "/api/ask"))
            self.assertEqual(set(request.headers), {"host", "origin", "content-length", "content-type"})
            self.assertEqual(request.headers["origin"], advisor.ORIGIN)
            self.assertEqual(request.headers["content-type"], "application/json")
            self.assertTrue(0 < len(request.content) == int(request.headers["content-length"]) <= 4096)
            self.assertNotIn(b"private-", request.content)
            self.received.append(json.loads(request.content))
            result = self.answer
        body = json.dumps(result).encode()
        return httpx.Response(
            200,
            stream=httpx.ByteStream(body),
            headers={"content-type": "application/json; charset=utf-8", "content-length": str(len(body))},
        )

    def test_session_csrf_and_catalog(self):
        with client() as guest:
            self.assertEqual(guest.get(CATALOG).status_code, 401)
            self.assertEqual(guest.post(ASK, json=ASK_RULE).status_code, 401)
        self.assertEqual(self.c.post(ASK, headers={"x-csrf-token": "wrong"}, json=ASK_RULE).status_code, 403)
        self.transport.assert_not_called()
        result = self.c.get(CATALOG)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(result.json(), dict(self.catalog, connection=False))
        self.transport.assert_called_once_with(uds="/run/advisor/advisor.sock", trust_env=False)
        self.assertEqual(result.headers["cache-control"], "no-store")
        self.assertEqual(self.c.post(ASK + "/apply", json=ASK_RULE).status_code, 404)

    def test_bound_incident_is_redacted_and_filtered_by_site_and_zone(self):
        row = self.db.incident
        post = {"question": "Что передать дежурному?", "incident_id": str(row["id"])}
        self.db.account["role"] = "ot"
        self.assertEqual(self.c.post(ASK, json=post).status_code, 404)
        row.update(zone="OT", site="west")
        self.assertEqual(self.c.post(ASK, json=post).status_code, 404)
        row.update(site="main", rule="manual")
        self.assertEqual(self.c.post(ASK, json=post).status_code, 409)
        self.transport.assert_not_called()
        row.update(rule="auth-chain")
        result = self.c.post(ASK, json=post)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotIn("private-", result.text)
        self.assertNotIn("CSV", result.text)
        self.assertIn("Свидетельства — 1", result.text)
        self.assertEqual(
            self.received[0],
            {
                "case": {
                    "kind": "incident",
                    "origin": "csv",
                    "rule": "auth-chain",
                    "priority": 2,
                    "occurrences": 7,
                },
                "question": post["question"],
                "previous": "none",
            },
        )
        row["synthetic"] = True
        self.assertIn("Учебный", self.c.post(ASK, json=post).json()["source"])
        self.assertEqual(self.received[-1]["case"]["origin"], "training")

    def test_previous_is_bound_to_the_session_selection_and_lifetime(self):
        first = self.c.post(ASK, json=ASK_RULE)
        self.assertEqual(first.status_code, 200, first.text)
        token = first.json()["previous"]
        self.assertEqual(
            self.received[0]["case"],
            {
                "kind": "incident",
                "rule": "usb-access",
                "origin": "reference",
                "priority": 0,
                "occurrences": 0,
            },
        )
        follow = dict(ASK_RULE, question="А что дальше?", previous=token)
        self.assertEqual(self.c.post(ASK, json=follow).status_code, 200)
        self.assertEqual(self.received[-1]["previous"], "check")
        for changed in (
            {"rule": "malware"},
            {"previous": "check"},
            {"previous": token.replace("check", "suggest")},
        ):
            self.assertEqual(self.c.post(ASK, json=follow | changed).status_code, 422)
        with patch.object(advisor, "time") as clock:
            clock.monotonic.return_value = 10**11
            self.assertEqual(self.c.post(ASK, json=follow).status_code, 422)
        self.c.cookies.set(COOKIE, "another-session")
        self.assertEqual(self.c.post(ASK, json=follow).status_code, 422)
        self.assertEqual(len(self.received), 2)

    def test_only_global_admin_can_project_connection(self):
        form = {"question": "Проверь настройки подключения", "connection": PATH}
        for role in ("operator", "admin", "analyst", "auditor", "ot"):
            self.db.account["role"] = role
            self.assertEqual(self.c.post(ASK, json=form).status_code, 403)
        self.transport.assert_not_called()
        self.db.account.update(role="admin", sites=["*"])
        self.assertTrue(self.c.get(CATALOG).json()["connection"])
        result = self.c.post(ASK, json=form)
        self.assertEqual(result.status_code, 200, result.text)
        self.assertNotIn("192.0.", str(self.received))
        self.assertEqual(
            self.received[0]["case"],
            {
                "kind": "connection",
                "origin": "site",
                "channel": "udp",
                "peer": "allowed",
                "profile": "IT",
                "expected": "OT",
                "route": "none",
                "adapter": "syslog",
                "enabled": False,
                "auto": True,
                "alias": True,
                "server_port": 5514,
                "target_port": 514,
                "enroll": 1,
                "enroll_target": 1,
                "mutual": False,
                "destination": True,
                "limit": 200,
                "host_profile": True,
                "profile_index": 1,
            },
        )
        path = dict(PATH, channel="windows", adapter="windows", enroll=1515, target=1514)
        self.assertEqual(self.c.post(ASK, json=dict(form, connection=path)).status_code, 200)
        case = self.received[-1]["case"]
        self.assertEqual(
            (case["server_port"], case["enroll"], case["auto"], case["alias"]), (1514, 1515, False, False)
        )

    def test_projection_respects_explicit_routes_and_exclusions(self):
        self.config["syslog_routes"] = [{"network": "192.0.2.7/32", "transport": "tls", "source": "cisco"}]

        def project(**kwargs):
            return advisor._connection(advisor.Connection(**(PATH | kwargs)))

        self.assertEqual(project()["route"], "conflict")
        case = project(channel="tls")
        self.assertEqual((case["route"], case["mutual"], case["enabled"]), ("direct", True, True))
        self.config["syslog_routes"][0]["relay"] = "192.0.2.18"
        self.assertEqual(project(channel="tls")["route"], "relay")
        for addr in ("0.0.0.0", "127.0.0.1", "224.0.0.10", "192.0.2.1", "192.0.2.2"):
            self.assertEqual(project(sender=addr)["peer"], "excluded")
        self.assertEqual(project(sender="198.51.100.1")["peer"], "outside")
        self.config["onboarding"]["profiles"].clear()
        self.assertEqual(project()["profile"], "auto_it")

    def test_proposed_differences_must_match_the_selected_server_values(self):
        self.db.account.update(role="admin", sites=["*"])
        path = dict(PATH, adapter="cisco", target=6000, expected="IT")
        form = {"question": "Предложи правку", "connection": path}
        diff = {
            "field": "Отправитель · порт назначения",
            "old": "6000",
            "new": "5514",
            "warning": "Сверьте порт",
        }
        self.answer.update(intent="suggest", diffs=[diff])
        response = self.c.post(ASK, json=form)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["diffs"], [diff])
        for bad in ({"field": "/unrelated"}, {"old": "1"}, {"new": "9999"}):
            self.answer["diffs"] = [diff | bad]
            self.assertEqual(self.c.post(ASK, json=form).status_code, 503)
        self.assertEqual(self.config["ports"]["syslog_udp"], 5514)
        self.assertEqual(path["target"], 6000)

    def test_policy_refusal_cannot_authorize_followups(self):
        self.answer.pop("source")
        self.answer.pop("reference")
        self.answer.update(intent="refuse", via="policy")
        res = self.c.post(ASK, json=dict(ASK_RULE, question="Закрой инцидент"))
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["previous"], "none")
        self.assertNotIn("reference", res.json())
        self.assertNotIn("source", res.json())

    def test_reject_unknown_fields_raw_data_and_bad_paths_before_dispatch(self):
        for bad in (
            {"case": {}},
            {"url": "http://example.invalid"},
            {"action": "apply"},
            {"priority": 1},
            {"question": "Проверь адрес 192.0.2.2"},
            {"question": "Проверь secret@example.net"},
            {"question": "x" * 221},
            {"incident_id": str(uuid4())},
            {"rule": "foreign"},
        ):
            self.assertEqual(self.c.post(ASK, json=ASK_RULE | bad).status_code, 422)
        for bad in (
            {"sender": "::1"},
            {"target": True},
            {"target": 65536},
            {"peer": "allowed"},
            {"channel": "linux"},
        ):
            self.assertEqual(
                self.c.post(ASK, json={"question": "Проверка", "connection": PATH | bad}).status_code, 422
            )
        self.assertEqual(
            self.c.post(ASK, content=b"x" * 4097, headers={"content-type": "application/json"}).status_code,
            413,
        )
        self.assertEqual(self.c.post(ASK, content=b"{}").status_code, 415)
        duplicate = b'{"rule":"drift","rule":"malware","question":"SOC?"}'
        self.assertEqual(
            self.c.post(ASK, content=duplicate, headers={"content-type": "application/json"}).status_code, 422
        )
        self.assertEqual(self.c.post(ASK + "?url=private", json=ASK_RULE).status_code, 422)
        self.transport.assert_not_called()

    def test_failures_and_untrusted_responses_are_not_forwarded(self):
        with patch.dict(os.environ, SOC_ADVISOR_ENABLED="0"):
            self.assertEqual(self.c.get(CATALOG).status_code, 503)
        with advisor._slots["ask"]:
            busy = self.c.post(ASK, json=ASK_RULE)
            self.assertEqual(busy.status_code, 503)
            self.assertEqual(busy.json()["detail"], advisor.BUSY)
        self.transport.assert_not_called()
        self.answer["command"] = "private-command"
        res = self.c.post(ASK, json=ASK_RULE)
        self.assertEqual(res.status_code, 503)
        self.assertNotIn("private", res.text)
        self.catalog["rules"].pop("ot-alert")
        self.assertEqual(self.c.get(CATALOG).status_code, 503)
        for invalid in (
            httpx.Response(302, headers={"location": "https://example.invalid"}),
            httpx.Response(503, content="private-error"),
            httpx.Response(200, headers={"content-type": "application/json", "content-length": "55000"}),
        ):
            self.transport.return_value = httpx.MockTransport(lambda _req, r=invalid: r)
            response = self.c.post(ASK, json=ASK_RULE)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(response.json()["detail"], advisor.UNAVAILABLE)
            self.assertNotIn("private", response.text)
        self.transport.side_effect = TimeoutError("private-error")
        self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 503)
        self.transport.side_effect = OSError("private-error")
        self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 503)

    def test_request_limit_does_not_block_the_portal_or_catalog(self):
        for _ in range(12):
            self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 200)
        self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 429)
        self.assertEqual(len(self.received), 12)
        self.assertEqual(self.c.get(CATALOG).status_code, 200)

    def test_deadline_releases_the_model_slot(self):
        async def stall(request):
            await asyncio.sleep(0.2)
            return self.respond(request)

        self.transport.return_value = httpx.MockTransport(stall)
        with patch.object(advisor, "asyncio") as loop:
            loop.timeout.side_effect = lambda _seconds: asyncio.timeout(0.01)
            self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 503)
            loop.timeout.assert_called_once_with(50)
        self.transport.return_value = httpx.MockTransport(self.respond)
        self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 200)

    def test_revoked_access_drops_inflight_answer(self):
        def revoke(request):
            response = self.respond(request)
            self.db.account = None
            return response

        self.transport.return_value = httpx.MockTransport(revoke)
        self.assertEqual(self.c.post(ASK, json=ASK_RULE).status_code, 401)
