"""Exercise the operator workflow. Wazuh create responses are fixtures, no real keys are used."""

import base64
import io
import secrets
import zipfile
from unittest.mock import patch
from xml.etree import ElementTree as ET

import httpx

from soc.db import connect
from soc.settings import site
from tests.portal import Portal
from tests.test_access import Access as _Access

account = _Access.account
del _Access


class Packages(Portal):
    account = account

    def setUp(self):
        super().setUp()
        self.config = dict(name="qa-" + self.uid, platform="modern", site="main", zone="IT", segment="КИП")
        self.calls = []
        self.agent = "444" + str(secrets.randbelow(99999)).zfill(5)
        self.value = secrets.token_hex(32)
        self.wrong = False

    def api(self, login, secret):
        self.assertEqual((login, secret), ("soc-registrar", "registrar"))

        def reply(req):
            import json

            payload = json.loads(req.content)
            self.assertEqual(req.method, "POST")
            self.assertEqual(req.url.path, "/agents")
            if self.config["platform"] == "xp":
                self.assertRegex(payload["name"], "^socxp-[0-9a-f]{12}-" + self.config["name"] + "$")
            else:
                self.assertEqual(payload, dict(name=self.config["name"], ip="any"))
            self.calls.append(payload)
            name = "other" if self.wrong else payload["name"]
            line = f"{self.agent} {name} any {self.value}"
            return httpx.Response(
                200,
                json=dict(error=0, data=dict(id=self.agent, key=base64.b64encode(line.encode()).decode())),
            )

        return httpx.Client(transport=httpx.MockTransport(reply), base_url="https://manager.test")

    def package(self):
        from soc import wazuh

        with patch.object(wazuh, "api", self.api):
            return self.c.post("/api/onboarding/package", json=self.config)

    def test_cisco_and_generic_export_use_server_settings_without_side_effects(self):
        url = "/api/onboarding/network"
        c, _, _ = self.account("operator")
        self.check(c.post(url, json=dict(model="ios")), 403)
        for model in ("ios", "asa", "generic"):
            r = self.c.post(url, json=dict(model=model, interface="management"))
            self.assertEqual(r.status_code, 200)
            self.assertIn(site()["source_ip"], r.text)
            self.assertIn("514", r.text)
            self.assertIn("attachment", r.headers["content-disposition"])
            if model == "asa":
                self.assertIn("logging host management ", r.text)
            self.assertNotIn("write memory", r.text)
        for model in ("asa", "ios"):
            snippet = self.c.post(url, json=dict(model=model, initial=True))
            self.assertIn("logging trap informational", snippet.text)
            self.assertNotIn("logging trap", self.c.post(url, json=dict(model=model)).text)
        self.check(self.c.post(url, json=dict(model="asa", interface="inside\nno logging")), 422)
        with patch.dict(site(), onboarding=dict(site()["onboarding"], port_514=False)):
            self.assertIn("5514", self.c.post(url, json=dict(model="ios")).text)

    def test_new_package_has_one_identity_and_no_shared_enrollment_secret(self):
        self.config["platform"] = "modern"
        r = self.package()
        self.assertEqual(r.status_code, 200)
        self.assertIn("no-store", r.headers["cache-control"])
        self.assertEqual(r.headers["content-type"], "application/zip")
        with zipfile.ZipFile(io.BytesIO(r.content)) as z:
            self.assertNotIn("enrollment.sec", z.namelist())
            self.assertEqual(
                z.read("client.keys").decode().split(), [self.agent, self.config["name"], "any", self.value]
            )
            xml = ET.fromstring(z.read("ossec.conf"))
            self.assertEqual(xml.findtext("client/server/address"), site()["source_ip"])
            self.assertEqual(xml.findtext("client/enrollment/enabled"), "no")
            self.assertNotIn(b"authd.pass", z.read("ossec.conf"))
            self.assertIn(b"client.keys", z.read("enroll.cmd"))
            self.assertNotIn(b"enrollment.sec", z.read("enroll.cmd"))
            for name in z.namelist():
                if name != "client.keys":
                    self.assertNotIn(self.value.encode(), z.read(name))
        self.check(self.package(), 409)
        self.assertEqual(len(self.calls), 1)
        aid = "arm-" + self.agent
        doc = self.check(self.c.get("/api/devices/" + aid + "/configuration"))
        self.assertEqual(doc["asset"]["agent"], self.agent)
        self.assertEqual(doc["binding"]["reported"], self.config["name"])
        changes = self.check(self.c.get("/api/changes", params={"asset": aid}))
        self.assertEqual(changes["items"][0]["action"], "package.create")
        with connect() as db:
            logs = db.execute("SELECT fields FROM audit WHERE object_id=%s", (aid,)).fetchall()
        self.assertNotIn(self.value, str((changes, doc, logs)))
        self.assertNotIn("client.keys", str(changes))

    def test_packages_observe_the_agent_limit_before_contacting_the_manager(self):
        self.assertEqual(self.package().status_code, 200)
        self.config["name"] += "-second"
        with patch.dict(site()["onboarding"], limit=1):
            self.check(self.package(), 409)
        self.assertEqual(len(self.calls), 1)

    def test_existing_or_wrong_identity_never_results_in_a_second_credential(self):
        self.wrong = True
        response = self.package()
        self.assertEqual(response.status_code, 502)
        self.assertNotIn(self.value, response.text)
        self.check(self.package(), 409)
        self.assertEqual(len(self.calls), 1)
        with connect() as db:
            self.assertFalse(db.execute("SELECT 1 FROM asset WHERE agent=%s", (self.agent,)).fetchone())
        changes = self.check(self.c.get("/api/changes"))
        self.assertIn("package.failed", [e["action"] for e in changes["items"]])
        self.assertNotIn(self.value, str(changes))

    def test_authorization_scope_name_and_delivery(self):
        c, _, _ = self.account("analyst")
        self.check(c.post("/api/onboarding/package", json=self.config), 403)
        self.check(c.get("/api/onboarding"), 403)
        original = self.config.copy()
        for patch_in in [
            dict(name="A B"),
            dict(platform="invalid"),
            dict(site="unknown"),
            dict(address="192.0.3.14"),
            dict(name="CON"),
            dict(enrollment="forbidden"),
        ]:
            self.config = dict(original, **patch_in)
            self.check(self.package(), 422)
        self.assertFalse(self.calls)

    def test_live_confirmation_populates_missing_address_and_os_once(self):
        from soc import wazuh

        self.assertEqual(self.package().status_code, 200)
        agent = dict(
            id=self.agent,
            name=self.config["name"],
            ip="192.0.2.167",
            status="active",
            os={"platform": "windows", "name": "Microsoft Windows 11", "version": "23H2"},
        )

        def read():
            return httpx.Client(
                transport=httpx.MockTransport(
                    lambda req: httpx.Response(
                        200, json={"data": {"affected_items": [agent], "total_affected_items": 1}}
                    )
                ),
                base_url="https://manager.test",
            )

        with patch.object(wazuh, "api", read):
            wazuh.agents()
            wazuh.agents()
        aid = "arm-" + self.agent
        config = self.check(self.c.get("/api/devices/" + aid + "/configuration"))
        self.assertEqual(config["asset"]["address"], "192.0.2.167")
        self.assertIn("Windows 11", config["asset"]["os"])
        history = self.check(self.c.get("/api/changes", params=dict(asset=aid)))["items"]
        self.assertEqual([x["action"] for x in history], ["wazuh.connect", "package.create"])
        self.assertTrue(
            all(
                v["before"] != v["after"] and not (v["before"] is None and v["after"] == "")
                for item in history
                for v in item["diff"]
            )
        )

    def test_only_manager_connection_can_mark_an_arm_current(self):
        from datetime import timedelta

        from soc.ingest import ingest, silence
        from soc.settings import utc

        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent

        def status():
            a = self.check(self.c.get("/api/assets/" + aid))
            (stream,) = a["streams"]
            return a["status"], stream["status"], a["missing"]

        def report(value):
            with connect() as db:
                data = dict(id=self.agent, ts=utc().isoformat(), status=value)
                result = ingest(db, "agent", aid, data, transport="wazuh-api")
                self.assertEqual(result["status"], "accepted")

        self.assertEqual(status(), ("pending", "pending", 0))
        report("never_connected")
        self.assertEqual(status(), ("pending", "never_connected", 0))
        report("active")
        report("inventory")
        self.assertEqual(status(), ("current", "ok", 0))
        report("disconnected")
        report("inventory")
        self.assertEqual(status(), ("gap", "disconnected", 1))
        report("active")
        self.assertEqual(status(), ("current", "ok", 0))
        with connect() as db:
            db.execute(
                "UPDATE state SET ts=ts-interval '6 minutes' WHERE asset=%s AND subject='connection'",
                (aid,),
            )
        report("inventory")
        self.assertEqual(status(), ("gap", "stale", 1))
        with connect() as db:
            silence(db, utc() + timedelta(seconds=1))
            self.assertIsNotNone(
                db.execute(
                    "SELECT id FROM event WHERE asset=%s AND kind='soc.silence' AND subject='agent'", (aid,)
                ).fetchone()
            )
            db.rollback()

    def test_linux_and_legacy_exports_are_personalized(self):
        for platform in ("linux", "win7", "xp"):
            self.agent = str(int(self.agent) + 1)
            self.config.update(name="QA-" + platform + self.uid, platform=platform)
            r = self.package()
            self.assertEqual(r.status_code, 200)
            with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                files = z.namelist()
                self.assertIn("client.keys", files)
                self.assertIn("install.sh" if platform == "linux" else "enroll.cmd", files)
                self.assertNotIn("enrollment.sec", files)
                self.assertEqual(
                    ET.fromstring(z.read("ossec.conf")).findtext("client/enrollment/enabled"), "no"
                )
                if platform == "linux":
                    config = ET.fromstring(z.read("ossec.conf"))
                    self.assertEqual(
                        [row.findtext("location") for row in config.findall("localfile")],
                        ["journald", "journald"],
                    )
                if platform == "xp":
                    self.assertIn("SOC-ReadPolicy.exe", files)

    def test_xp_uses_only_pinned_default_and_leaves_other_profiles_alone(self):
        import hashlib
        import tempfile
        from pathlib import Path

        from soc import packages
        from tools import windows

        test_group = b"#default\n!2 ar.conf\nx\n!2 agent.conf\ny\n"
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(packages, "MEDIA", Path(td)),
            patch.object(windows, "XP_GROUP_SHA256", hashlib.sha256(test_group).hexdigest()),
        ):
            p = Path(td) / windows.XP_GROUP
            p.write_bytes(test_group)
            for platform in ("xp", "win7", "modern"):
                self.agent = str(int(self.agent) + 1)
                self.config.update(name="QA-base-" + platform + self.uid, platform=platform)
                r = self.package()
                self.assertEqual(r.status_code, 200)
                with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                    self.assertNotIn(b"@GROUP@", z.read("enroll.cmd"))
                    self.assertEqual("group-merged.mg" in z.namelist(), platform == "xp")
                    if platform == "xp":
                        self.assertEqual(z.read("group-agent.conf"), b"y\r\n")
                        self.assertIn(b"group-agent.conf", z.read("SHA256SUMS"))
                        cmd = z.read("enroll.cmd")
                        self.assertLess(
                            cmd.index(b'copy /y /b "%SRC%group-merged.mg'),
                            cmd.index(b"net.exe start WazuhSvc"),
                        )
                        self.assertNotIn(b"agent.remote_conf=0", cmd)
                    else:
                        self.assertNotIn(b"group-merged.mg", z.read("enroll.cmd"))
            p.write_bytes(b"changed")
            self.config.update(name="QA-changed-" + self.uid, platform="xp")
            before = len(self.calls)
            r = self.package()
            self.assertEqual(r.status_code, 422)
            self.assertEqual(before, len(self.calls))

    def identity_call(
        self,
        name,
        *,
        scan="2026-11-01T01:35:09Z",
        other=None,
        os_platform="windows",
        enabled=True,
        reported=None,
        cache=None,
        missing=False,
    ):
        from soc import wazuh
        from soc.netbios import poll

        def answer(req):
            self.assertEqual(req.method, "GET")
            if req.url.path == "/agents":
                seen = dict(
                    id=self.agent,
                    name=reported or self.calls[-1]["name"],
                    status="active" if enabled else "disconnected",
                    ip="192.0.2.169",
                    os={"name": "Microsoft Windows 10", "platform": "windows"},
                )
                items = [seen]
            else:
                self.assertEqual(req.url.path, "/syscollector/" + self.agent + "/os")
                # Windows inventory in 4.14.12 rejects the Linux-only os.platform selector (HTTP 400).
                self.assertEqual(req.url.params["select"], "hostname,os.name,scan.time")
                if missing:
                    return httpx.Response(404)
                items = (
                    []
                    if name is None
                    else [
                        dict(
                            agent_id=other or self.agent,
                            hostname=name,
                            scan=dict(time=scan),
                            os=dict(
                                name="Microsoft Windows XP" if os_platform == "windows" else "CentOS Linux"
                            ),
                        )
                    ]
                )
            return httpx.Response(
                200, json=dict(data=dict(affected_items=items, total_affected_items=len(items)))
            )

        def client():
            return httpx.Client(transport=httpx.MockTransport(answer), base_url="https://manager.test")

        with patch.object(wazuh, "api", client):
            return poll({} if cache is None else cache)

    def test_netbios_at_first_connection_is_separate_from_the_package_alias(self):
        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent
        before = self.check(self.c.get("/api/assets/" + aid))
        self.assertIsNone(before["netbios"])
        self.identity_call("arm-east_7")
        a = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual(a["netbios"], "ARM-EAST_7")
        self.assertTrue(a["binding"]["confirmed_at"])
        self.assertEqual((a["name"], a["agent"]), (self.config["name"], self.agent))
        cfg = self.check(self.c.get("/api/devices/" + aid + "/configuration"))
        self.assertEqual(cfg["asset"]["netbios"], a["netbios"])
        saved = self.check(self.c.get("/api/onboarding/configuration"))["dynamic"]
        self.assertEqual(next(r["asset"]["netbios"] for r in saved if r["id"] == aid), a["netbios"])
        opt = self.check(self.c.get("/api/options"))["assets"]
        self.assertIn(a["netbios"], [r["netbios"] for r in opt if r["id"] == aid])
        page = self.dashboard(section="assets", asset="", synthetic="false", q="east_7")
        self.assertIn(aid, [r["id"] for r in page["assets"]])
        self.assertTrue(
            self.check(self.c.get("/api/changes/pulse", params={"asset": aid}))["recent"]["action"]
            == "wazuh.netbios"
        )
        history = self.check(self.c.get("/api/changes", params={"asset": aid}))["items"]
        self.assertEqual([x["action"] for x in history], ["wazuh.netbios", "wazuh.connect", "package.create"])
        self.assertEqual(history[0]["diff"], [dict(path="/asset/netbios", before=None, after="ARM-EAST_7")])
        self.check(self.c.post("/api/assets", json=cfg["asset"]), 422)

    def test_netbios_rename_is_idempotent_and_ignores_an_older_scan(self):
        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent
        self.identity_call("old-station")
        self.identity_call("OLD-STATION", scan="2026-11-01T02:35:09Z")
        self.identity_call("former", scan="2026-11-01T01:40:09Z")
        self.identity_call("LINE03-OP", scan="2026-11-01T03:35:09Z")
        self.identity_call("old-station")
        self.identity_call(None)
        history = self.check(self.c.get("/api/changes", params={"asset": aid}))["items"]
        self.assertEqual([x["action"] for x in history].count("wazuh.netbios"), 2)
        self.assertEqual(
            history[0]["diff"], [dict(path="/asset/netbios", before="OLD-STATION", after="LINE03-OP")]
        )
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["netbios"], "LINE03-OP")

    def test_netbios_is_never_guessed_or_trusted_for_another_endpoint(self):
        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent
        for changes in [
            dict(enabled=False),
            dict(reported="different"),
            dict(other="009"),
            dict(os_platform="linux"),
            dict(scan="missing"),
        ]:
            self.identity_call("WRONG", **changes)
        for name in [
            None,
            "HOST.contoso.local",
            "",
            "123",
            "(unknown)",
            "UNKNOWN",
            "X" * 16,
            "REMOTE<1>",
            "x\\y",
            "x/y",
            "=CMD",
            "10.1.2.3",
            "bad\nvalue",
            "one two",
        ]:
            self.identity_call(name)
        self.assertIsNone(self.check(self.c.get("/api/assets/" + aid))["netbios"])
        self.identity_call("W12345678901234")
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["netbios"], "W12345678901234")
        self.check(self.c.post("/api/devices/" + aid + "/enabled", json={"enabled": False}))
        self.identity_call("AFTER", scan="2026-11-01T04:00:00Z")
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["netbios"], "W12345678901234")

    def test_netbios_duplicate_names_do_not_merge_agents_or_cross_the_ot_boundary(self):
        self.assertEqual(self.package().status_code, 200)
        self.identity_call("OP-STATION")
        aid = "arm-" + self.agent
        other = self.asset("operator", site="main", zone="OT", agent="66007", os="Windows 11")
        from soc.netbios import assign

        with connect() as db:
            self.assertFalse(assign(db, other, self.agent, "X", "2026-11-02T00:00:00Z"))
            self.assertTrue(assign(db, other, "66007", "OP-STATION", "2026-11-02T00:00:00Z"))
        hits = self.dashboard(section="assets", asset="", synthetic="false", q="op-station")["assets"]
        self.assertEqual({r["id"] for r in hits if r["id"] in {aid, other}}, {aid, other})
        restricted, _, _ = self.account("ot")
        self.assertEqual(restricted.get("/api/assets/" + aid).status_code, 404)
        visible = self.check(restricted.get("/api/options"))["assets"]
        self.assertIn(other, [r["id"] for r in visible])
        self.assertNotIn(aid, [r["id"] for r in visible])

    def test_netbios_search_resolves_events_and_incidents_without_rewriting_evidence(self):
        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent
        key = self.put("windows", 2, aid, eventid=1102)
        self.put("windows", 3, self.primary, eventid=1102)
        query = dict(asset="", q="ALMA-soc")
        self.assertFalse(self.dashboard(**query)["events"])
        self.identity_call("ALMA-SOC-02")
        self.assertEqual([e["id"] for e in self.dashboard(**query)["events"]], [key])
        self.assertEqual([i["asset"] for i in self.cases("log-cleared", **query)], [aid])
        self.assertFalse(self.dashboard(asset=self.primary, q=query["q"])["events"])
        self.assertFalse(self.dashboard(**query, synthetic="false")["events"])
        self.identity_call("ALMA-NEXT", scan="2026-11-01T02:00:00Z")
        self.assertFalse(self.dashboard(**query)["events"])
        self.assertEqual(self.dashboard(asset="", q="ALMA-NEXT")["events"][0]["id"], key)

    def test_netbios_retry_after_late_inventory_and_concurrent_observers(self):
        from concurrent.futures import ThreadPoolExecutor

        from soc.netbios import assign

        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent
        cache = {}
        with patch("soc.netbios.monotonic", return_value=200):
            self.identity_call(None, cache=cache, missing=True)
            self.assertEqual(self.identity_call("REMOTE", cache=cache)["checked"], 0)
        with patch("soc.netbios.monotonic", return_value=204):
            self.assertEqual(self.identity_call("device", cache=cache)["changed"], 1)

        def receive(i):
            with connect() as db:
                return assign(db, aid, self.agent, "OP-02", "2026-11-01T02:00:00Z")

        with ThreadPoolExecutor(max_workers=3) as pool:
            self.assertEqual(sum(pool.map(receive, range(3))), 1)
        changes = self.check(self.c.get("/api/changes", params={"asset": aid}))["items"]
        self.assertEqual([e["action"] for e in changes].count("wazuh.netbios"), 2)
        self.assertEqual(changes[0]["diff"][0]["after"], "OP-02")

    def test_netbios_for_an_already_enrolled_windows_agent_skips_linux(self):
        from soc.devices import enrolled_agent
        from soc.netbios import candidates

        self.calls.append(dict(name="MANAGED"))
        profiles = [dict(network="192.0.2.192/26", site="main", zone="IT", segment="КИП")]
        with patch.dict(site()["onboarding"], profiles=profiles), connect() as db:
            aid = enrolled_agent(
                db,
                dict(
                    id=self.agent,
                    name="MANAGED",
                    ip="192.0.2.206",
                    status="active",
                    os=dict(name="Microsoft Windows 7", platform="windows"),
                ),
            )
            self.assertEqual(aid, "arm-" + self.agent)
        linux = self.asset("posix", os="Linux", agent="96161")
        with connect() as db:
            ids = {row["id"] for row in candidates(db)}
            self.assertIn(aid, ids)
            self.assertNotIn(linux, ids)
        self.identity_call("ARM-KIP-2")
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["netbios"], "ARM-KIP-2")

    def address_fixture(self):
        from soc.devices import confirmed_agent
        from soc.settings import utc

        self.assertEqual(self.package().status_code, 200)
        aid = "arm-" + self.agent
        entry = dict(
            id=self.agent,
            name=self.calls[-1]["name"],
            status="active",
            ip="any",
            os={"platform": "windows", "name": "Microsoft Windows 7"},
        )
        with connect() as db:
            confirmed_agent(db, aid, entry)
        self.assertIsNone(self.check(self.c.get("/api/assets/" + aid))["address"])
        api = {
            "agents": [entry],
            "netiface": [
                dict(
                    agent_id=self.agent,
                    name="Ethernet",
                    state="up",
                    type="ethernet",
                    scan=dict(time=utc().isoformat()),
                )
            ],
            "netaddr": [dict(agent_id=self.agent, iface="Ethernet", proto="ipv4", address="192.0.2.192")],
        }
        return aid, api

    def address_call(self, answers, partial=False):
        from soc import agent_ip, wazuh

        allowed = [dict(network="192.0.2.128/25", site="main", zone="IT", segment="КИП")]

        def reply(req):
            self.assertEqual(req.method, "GET")
            item = req.url.path.split("/")[-1]
            self.assertIn(
                req.url.path,
                [
                    "/agents",
                    "/syscollector/" + self.agent + "/netiface",
                    "/syscollector/" + self.agent + "/netaddr",
                ],
            )
            if item == "agents":
                if self.agent not in req.url.params["agents_list"].split(","):
                    return httpx.Response(
                        200, json={"data": {"affected_items": [], "total_affected_items": 0}}
                    )
            else:
                self.assertEqual(
                    req.url.params["select"],
                    {"netiface": "name,type,state,scan.time", "netaddr": "iface,address,proto"}[item],
                )
            rows = answers[item]
            return httpx.Response(
                200,
                json={
                    "data": {
                        "affected_items": rows,
                        "total_affected_items": len(rows) + int(partial and item == "netaddr"),
                    }
                },
            )

        def client():
            return httpx.Client(transport=httpx.MockTransport(reply), base_url="https://manager.test")

        with patch.object(wazuh, "api", client), patch.dict(site()["onboarding"], profiles=allowed):
            return agent_ip.poll({})

    def test_manager_any_recovers_one_address_once_after_confirmed_connection(self):
        aid, src = self.address_fixture()
        self.assertEqual(self.address_call(src)["changed"], 1)
        self.assertEqual(self.address_call(src)["changed"], 0)
        asset = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual(asset["address"], "192.0.2.192")
        entries = self.check(self.c.get("/api/changes", params={"asset": aid}))["items"]
        self.assertEqual([e["action"] for e in entries], ["wazuh.address", "wazuh.connect", "package.create"])
        self.assertEqual(entries[0]["diff"], [dict(path="/asset/address", before=None, after="192.0.2.192")])
        self.assertIn("Syscollector", entries[0]["origin"])
        self.assertEqual(
            self.check(self.c.get("/api/changes/pulse", params={"asset": aid}))["recent"]["action"],
            "wazuh.address",
        )

    def test_address_waits_for_complete_unambiguous_recent_local_inventory(self):
        import copy

        aid, src = self.address_fixture()
        samples = []
        for method, key, value in [
            ("agents", "status", "disconnected"),
            ("agents", "name", "foreign"),
            ("agents", "ip", "198.51.100.12"),
            ("netaddr", "agent_id", "000"),
            ("netiface", "agent_id", "000"),
            ("netiface", "state", "down"),
            ("netiface", "type", "tunnel"),
            ("netiface", "scan", {"time": "2000-01-01T00:00:00Z"}),
            ("netiface", "scan", {"time": "2999-01-01T00:00:00Z"}),
            ("netaddr", "iface", "old"),
            ("netaddr", "address", "127.0.0.1"),
            ("netaddr", "address", "192.0.2.255"),
            ("netaddr", "address", "192.0.2.12"),
            ("netaddr", "address", "203.0.113.7"),
        ]:
            case = copy.deepcopy(src)
            case[method][0][key] = value
            samples.append(case)
        case = copy.deepcopy(src)
        case["netaddr"].append(dict(case["netaddr"][0], address="192.0.2.193"))
        samples.append(case)
        self.assertEqual(self.address_call(src, partial=True)["changed"], 0)
        for case in samples:
            with self.subTest(case=case):
                self.assertEqual(self.address_call(case)["changed"], 0)
        self.assertIsNone(self.check(self.c.get("/api/assets/" + aid))["address"])

    def test_address_does_not_claim_a_reserved_ip_or_repopulate_a_manual_clear(self):
        from soc.db import Asset, put_asset
        from soc.devices import inventory

        aid, src = self.address_fixture()
        with connect() as db:
            db.execute(
                """INSERT INTO package_request(name,login,site,zone,platform,stage,address)
              VALUES(%s,'test','main','IT','modern','creating','192.0.2.192')""",
                ("hold-" + self.uid,),
            )
        self.assertEqual(self.address_call(src)["changed"], 0)
        with connect() as db:
            db.execute("DELETE FROM package_request WHERE name=%s", ("hold-" + self.uid,))
            a = inventory(db.execute("SELECT * FROM asset WHERE id=%s", (aid,)).fetchone())
            put_asset(db, Asset(**dict(a, address="192.0.2.194")), "ops")
        self.assertEqual(self.address_call(src)["changed"], 0)
        with connect() as db:
            put_asset(db, Asset(**dict(a, address=None)), "ops")
        self.assertEqual(self.address_call(src)["changed"], 0)
        self.assertIsNone(self.check(self.c.get("/api/assets/" + aid))["address"])

    def test_address_precedence_when_manager_later_supplies_the_peer_ip(self):
        aid, src = self.address_fixture()
        src["agents"][0]["ip"] = "192.0.2.195"
        self.assertEqual(self.address_call(src)["changed"], 1)
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["address"], "192.0.2.195")

    def test_usb_listener_must_open_the_file_before_the_first_observation(self):
        self.assertEqual(self.config["platform"], "modern")
        package = self.package()
        self.assertEqual(package.status_code, 200)
        with zipfile.ZipFile(io.BytesIO(package.content)) as z:
            cmd = z.read("enroll.cmd").decode("ascii")
            vbs = z.read("verify-agent.vbs").decode("ascii")
        sequence = [
            r'mkdir "%ROOT%\USB\logs"',
            r'"%SRC%verify-agent.vbs" /usb-log',
            "net.exe start WazuhSvc",
            r'"%SRC%verify-agent.vbs" "%DEST%"',
            "schtasks.exe /run /tn SocUsb",
        ]
        self.assertTrue(all(cmd.count(mark) == 1 for mark in sequence))
        steps = [cmd.index(mark) for mark in sequence]
        self.assertEqual(steps, sorted(steps))
        self.assertIn("(1950): Analyzing file:", vbs)
        self.assertIn("usb-storage-", vbs)
        self.assertIn("GetVarDate(False)", vbs)
        self.assertIn("CreateTextFile(file, False, False)", vbs)
        self.assertIn("connectedNow And observing", vbs)
        self.assertNotIn("collector_ready", vbs)
