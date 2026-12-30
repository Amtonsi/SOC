"""Public discovery, server configuration and personal review history on the isolated QA DB."""

import json
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from soc.db import connect
from soc.receiver import deliver, prepare, route
from soc.settings import site
from tests.portal import Portal
from tests.test_access import Access as _Access

IOS = "<189>Dec 29 10:15:43 sw-lab %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up"
ASA = "<166>Dec 29 10:15:43 fw-lab %ASA-4-106023: Deny tcp src inside:192.0.2.71/3412 dst outside:198.51.100.1/443"
account = _Access.account
del _Access


class Automatic(Portal):
    account = account

    def setUp(self):
        super().setUp()
        self.profile = dict(network="192.0.2.64/26", site="main", zone="OT", segment="Линия 3")
        self.policy = dict(syslog=True, agents=True, port_514=True, profiles=[self.profile], limit=256)
        current = patch.dict(
            site(),
            onboarding=self.policy,
            sources=[*set(site()["sources"] + ["syslog"])],
        )
        current.start()
        self.addCleanup(current.stop)

    def packet(self, host, text=IOS, transport="udp"):
        addr = "192.0.2." + str(host)
        rule = route(addr, transport)
        self.assertIsNotNone(rule, addr)
        return prepare(text.encode(), rule, addr, transport)

    def send_packet(self, *args):
        p = self.packet(*args)
        self.assertEqual(deliver([(1, p)]), 0)
        return p["asset"]

    def changes(self, aid, c=None, **params):
        return self.check((c or self.c).get("/api/changes", params=dict(asset=aid, **params)))

    def syslog_message(self, offset=0):
        stamp = self.time(offset).replace("+00:00", "Z")
        return f"<134>1 {stamp} sw-lab system 101 LINK - Interface state changed"

    def test_first_switch_frame_creates_once_and_is_searchable_after_batch_replay(self):
        item = self.packet(65)
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(list(pool.map(deliver, [[(1, item)], [(2, item)]])), [0, 0])
        aid = item["asset"]
        self.assertEqual(self.send_packet(65, IOS, "tcp"), aid)
        device = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual(
            (device["address"], device["zone"], device["kind"]),
            ("192.0.2.65", "OT", "Коммутатор"),
        )
        self.assertEqual(device["segment"], "Линия 3")
        self.assertEqual(device["binding"]["peer"], "192.0.2.65")
        self.assertIn("sw-lab", device["name"])
        data = self.dashboard(asset=aid, synthetic="false")
        self.assertEqual([e["kind"] for e in data["events"]], ["network.link"] * 2)
        changes = self.changes(aid)
        self.assertEqual(changes["unseen"], 1)
        self.assertEqual(len(changes["items"]), 1)
        change = changes["items"][0]
        self.assertEqual(change["action"], "syslog.create")
        paths = {d["path"]: d["after"] for d in change["diff"]}
        self.assertEqual(paths["/binding/peer"], "192.0.2.65")
        self.assertEqual(paths["/asset/kind"], "Коммутатор")
        self.assertEqual(paths["/binding/adapter"], "cisco")
        with connect() as db:
            self.assertIsNotNone(
                db.execute("SELECT 1 FROM mirror_pending WHERE id=%s", (item["id"],)).fetchone()
            )

    def test_firewall_cannot_reassign_an_existing_asset_from_message_fields(self):
        existing = self.asset("station", address="192.0.2.71")
        aid = self.send_packet(66, ASA)
        self.assertNotEqual(aid, existing)
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["kind"], "Межсетевой экран")
        self.assertEqual(len(self.dashboard(asset=aid, synthetic="false")["events"]), 1)
        self.assertFalse(self.dashboard(asset=existing, synthetic="false")["events"])
        self.assertNotEqual(self.send_packet(67, ASA), aid)

    def test_invalid_no_route_secret_collision_and_relay_never_create_devices(self):
        self.assertIsNone(route("203.0.113.99", "udp"))
        self.assertIsNone(route("192.0.2.30", "udp"))
        with patch.dict(
            site(),
            syslog_routes=[
                dict(
                    network="192.0.2.72/32",
                    transport="tls",
                    asset=self.primary,
                    source="cisco",
                    relay="192.0.2.11",
                )
            ],
        ):
            self.assertIsNone(route("192.0.2.72", "udp"))
            self.assertEqual(route("192.0.2.72", "tls")["asset"], self.primary)
        for value in (
            "text",
            "<999>wrong",
            "{}",
            IOS + " secret=do-not-store",
            "<1>1 2026-31-98T00:00:00Z x - - - - bad",
        ):
            aid = self.send_packet(73, value)
            self.check(self.c.get("/api/assets/" + aid), 404)
        manual = self.asset("existing", address="192.0.2.74")
        aid = self.send_packet(74)
        self.check(self.c.get("/api/assets/" + aid), 404)
        self.assertFalse(self.dashboard(asset=manual, synthetic="false")["events"])
        self.assertNotIn("do-not-store", str(self.changes(manual)))

    def test_generic_upgrade_and_hostname_conflict_do_not_overwrite_reviewed_fields(
        self,
    ):
        aid = self.send_packet(75, self.syslog_message(), "tcp")
        rec = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual(rec["kind"], "Сетевое устройство")
        events = self.dashboard(asset=aid, synthetic="false")["events"]
        self.assertEqual([e["kind"] for e in events], ["network.syslog"])
        self.send_packet(75, IOS)
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["kind"], "Коммутатор")
        self.send_packet(75, ASA)
        current = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual(current["name"], rec["name"])
        self.assertEqual(current["kind"], "Коммутатор")
        self.assertEqual(self.changes(aid)["items"][0]["action"], "syslog.conflict")
        self.assertEqual(len(self.dashboard(asset=aid, synthetic="false")["events"]), 2)

    def test_late_syslog_keeps_distinct_event_and_receipt_windows(self):
        # A syslog asset persists for its peer across test methods in this private DB.
        host = 126
        aid = self.send_packet(host, self.syslog_message(-30 * 3600), "tcp")

        def kinds(**filters):
            events = self.dashboard(asset=aid, synthetic="false", **filters)["events"]
            return [e["kind"] for e in events]

        self.assertEqual(kinds(), [])
        self.assertEqual(kinds(hours=48), ["network.syslog"])
        self.assertEqual(kinds(clock="receipt"), ["network.syslog"])
        self.assertEqual(self.send_packet(host, self.syslog_message(), "tcp"), aid)
        self.assertEqual(kinds(), ["network.syslog"])
        self.assertEqual(kinds(clock="receipt"), ["network.syslog"] * 2)

    def test_more_specific_second_message_enriches_a_generic_syslog_source_once(self):
        message = self.syslog_message()
        aid = self.send_packet(78, message)
        announcement = message.replace("Interface state changed", "MSTP instance 0 changed")
        self.send_packet(78, announcement)
        self.send_packet(78, announcement)
        details = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual((details["kind"], details["binding"]["adapter"]), ("Коммутатор", "syslog"))
        changes = self.changes(aid)["items"]
        self.assertEqual([v["action"] for v in changes], ["syslog.identify", "syslog.create"])
        self.assertEqual(
            changes[0]["diff"],
            [{"path": "/asset/kind", "before": "Сетевое устройство", "after": "Коммутатор"}],
        )
        self.send_packet(78, message.replace("Interface state changed", "FortiOS policy updated"))
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["kind"], "Коммутатор")

    def test_utf8_bom_is_allowed_at_the_start_of_an_ietf_message_only(self):
        msg = self.syslog_message().replace("Interface state changed", "\ufeffСостояние порта изменилось")
        aid = self.send_packet(79, msg)
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["binding"]["reported"], "sw-lab")
        for bad in (msg.replace("порта", "по\ufeffрта"), msg.replace("sw-lab", "sw-\ufefflab")):
            self.check(self.c.get("/api/assets/" + self.send_packet(115, bad)), 404)

    def test_vendor_framing_and_no_registration_for_partial_datagrams(self):
        cases = [
            (
                '<189>date=2026-12-29 time=18:30:12 devname="fw-remote" devid="FGT60ABCDE" logid="0000000013" type="traffic" action="deny"',
                "Межсетевой экран",
                "fw-remote",
            ),
            ("<165>CEF:0|Vendor|Firewall|12|100|Denied|3|src=192.0.2.1", "Межсетевой экран", ""),
            ("<165>LEEF:2.0|Vendor|Switch|12|100|0x09|port=3\tstate=up", "Коммутатор", ""),
            (
                '<189>1 2026-12-29T03:25:00+03:00 switch-3 kernel 12 LINK [example@32473 iut="3"][second@32473 k="v"] link down',
                "Сетевое устройство",
                "switch-3",
            ),
        ]
        for i, (line, kind, reported) in enumerate(cases, 94):
            with self.subTest(i=i):
                aid = self.send_packet(i, line)
                a = self.check(self.c.get("/api/assets/" + aid))
                self.assertEqual((a["kind"], a["binding"]["reported"]), (kind, reported))
                self.assertEqual(a["binding"]["adapter"], "syslog")
                self.assertEqual(a["address"], "192.0.2." + str(i))
        for bad in (
            "<165>CEF:0|Vendor|",
            "<74>date=2026-12-29 time=08:03:04",
            "<11>Feb 31 34:25:62 fake daemon: text",
            "<999>1 - fw - - - - ignore",
        ):
            aid = self.send_packet(98, bad)
            self.check(self.c.get("/api/assets/" + aid), 404)

    def test_fixture_profile_binds_only_synthetic_streams_and_cannot_be_reclassified(self):
        import tempfile
        from pathlib import Path

        from soc import zabbix
        from soc.devices import profile_for

        with patch.dict(self.profile, synthetic=True):
            self.assertIsNone(profile_for("192.0.2.99", "agents"))
            item = self.packet(99)
            self.assertTrue(item["synthetic"])
            self.assertEqual(deliver([(1, dict(item, synthetic=False))]), 0)
            self.check(self.c.get("/api/assets/" + item["asset"]), 404)
            aid = self.send_packet(99)
            with tempfile.TemporaryDirectory() as root, connect() as db:
                zabbix.export_streams(db, Path(root))
                self.assertNotIn(aid, (Path(root) / "soc-streams.json").read_text())
                self.assertFalse(
                    db.execute(
                        "SELECT 1 FROM mirror_pending WHERE payload::text LIKE %s", ("%" + aid + "%",)
                    ).fetchone()
                )
            a = self.check(self.c.get("/api/assets/" + aid))
            self.assertTrue(a["binding"]["synthetic"])
            self.assertEqual(a["expected"], {})
            self.assertEqual([x["source"] for x in a["sources"]], ["cisco"])
            events = self.dashboard(asset=aid, synthetic="true")["events"]
            self.assertEqual(len(events), 1)
            self.assertEqual(a["sources"][0]["event_id"], events[0]["id"])
        self.send_packet(99)
        self.assertFalse(self.dashboard(asset=aid, synthetic="false")["events"])
        self.assertEqual(self.changes(aid)["items"][0]["action"], "syslog.conflict")

    def test_reserved_ip_cannot_be_claimed_while_manager_is_creating_the_identity(self):
        from fastapi import HTTPException

        from soc.devices import enrolled_agent
        from soc.packages import Package, reserve

        ip = "192.0.2.114"
        name = "Reserved-" + self.uid
        info = dict(site="main", platform="linux", address=ip)
        with connect() as db:
            reserve(db, Package(name=name, **info), "admin")
        try:
            aid = self.send_packet(114)
            self.check(self.c.get("/api/assets/" + aid), 404)
            self.assertEqual(self.changes(aid)["items"][0]["action"], "syslog.conflict")
            with connect() as db:
                self.assertIsNone(
                    enrolled_agent(db, dict(id="42986", ip=ip, status="active", name="ARM-OTHER"))
                )
                with self.assertRaises(HTTPException) as duplicate:
                    reserve(db, Package(name=name + "-two", **info), "admin")
                self.assertEqual(duplicate.exception.status_code, 409)
        finally:
            with connect() as db:
                db.execute(
                    "DELETE FROM package_request WHERE name IN (lower(%s),lower(%s))", (name, name + "-two")
                )
        self.assertEqual(self.send_packet(114), aid)
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["address"], ip)

    def test_quota_refusal_is_visible_but_repeated_datagrams_do_not_spam(self):
        with patch.dict(self.policy, limit=1):
            self.send_packet(100)
            for _ in range(3):
                aid = self.send_packet(101)
            self.check(self.c.get("/api/assets/" + aid), 404)
            logs = self.changes(aid)["items"]
            self.assertEqual(len(logs), 1)
            self.assertEqual(logs[0]["action"], "syslog.conflict")
            self.assertIn("Лимит", logs[0]["reason"])

    def test_live_updates_respect_scope_and_never_extend_an_idle_session(self):
        from soc.auth import COOKIE
        from soc.db import sha

        aid = self.send_packet(107)
        west, _, _ = self.account("auditor", ["west"])
        route = "/api/changes/pulse"
        with connect() as db:
            token = sha(self.c.cookies.get(COOKIE))
            until = db.execute(
                "UPDATE web_session SET expires=now()+interval '2 minutes' WHERE token=%s RETURNING expires",
                (token,),
            ).fetchone()["expires"]
        pulse = self.check(self.c.get(route))
        self.assertEqual((pulse["recent"]["asset"], pulse["recent"]["action"]), (aid, "syslog.create"))
        self.assertNotIn("diff", pulse["recent"])
        self.assertNotIn("origin", pulse["recent"])
        self.assertGreaterEqual(pulse["totals"]["added"], 1)
        self.assertEqual(pulse["totals"]["latest"], pulse["recent"]["seq"])
        scoped = self.check(self.c.get(route, params={"asset": aid}))
        self.assertEqual(scoped["totals"], pulse["totals"])
        self.assertEqual(scoped["scope"], {"added": 1, "unseen": 1, "latest": pulse["recent"]["seq"]})
        hidden = self.check(west.get(route, params={"asset": aid}))
        self.assertIsNone(hidden["recent"])
        self.assertEqual(hidden["scope"], {"added": 0, "unseen": 0, "latest": None})
        self.assertNotIn(aid, str(hidden))
        self.assertEqual(self.check(self.c.get(route, params={"asset": self.primary}))["recent"], None)
        with connect() as db:
            self.assertEqual(
                until,
                db.execute("SELECT expires FROM web_session WHERE token=%s", (token,)).fetchone()["expires"],
            )

    def test_synthetic_registration_is_not_promoted_to_live_indexer_state(self):
        from contextlib import nullcontext

        from soc import indexer

        with patch.dict(self.profile, synthetic=True):
            aid = self.send_packet(108)
        real = self.send_packet(109)
        docs = []
        with (
            patch.object(indexer, "client", lambda: nullcontext(object())),
            patch.object(indexer, "multi", lambda c, d: docs.extend(d)),
        ):
            indexer.states()
        state = {d[1]: d[2]["synthetic"] for d in docs}
        self.assertTrue(state[aid])
        self.assertFalse(state[real])

    def test_all_network_feeds_are_in_native_dashboard_and_its_release(self):
        from pathlib import Path

        from tools.dashboards import build

        docs = [o for o in build() if o["id"].startswith("soc-network-")]
        filters = [
            json.loads(o["attributes"]["kibanaSavedObjectMeta"]["searchSourceJSON"])["query"]["query"]
            for o in docs
            if "kibanaSavedObjectMeta" in o["attributes"]
        ]
        targeted = [q for q in filters if 'source: "cisco"' in q]
        self.assertTrue(targeted)
        self.assertTrue(all('source: "syslog"' in q and "NOT synthetic" in q for q in targeted))
        root = Path(__file__).resolve().parents[1]
        self.assertEqual(
            [
                json.loads(line)
                for line in (root / "dashboards/soc.ndjson").read_text(encoding="utf8").splitlines()
            ],
            build(),
        )

    def test_first_upgrade_preserves_actual_before_for_legacy_routes(self):
        from soc.db import mark
        from soc.devices import publish_intake

        c = site()
        prior = dict(c)
        del prior["onboarding"]
        prior["sources"] = [s for s in prior["sources"] if s != "syslog"]
        prior["ports"] = dict(c["ports"], syslog_udp=9987)
        prior["notify"] = {"url": "not-for-display"}
        with connect() as db:
            mark(db, "intake", None)
            start = db.execute("SELECT coalesce(max(seq),0) AS n FROM device_change").fetchone()["n"]
            publish_intake(db, prior)
            publish_intake(db)
            rows = db.execute("SELECT action,diff FROM device_change WHERE seq>%s", (start,)).fetchall()
            db.rollback()
        self.assertEqual([r["action"] for r in rows], ["intake.update"])
        fields = {r["path"]: (r["before"], r["after"]) for r in rows[0]["diff"]}
        self.assertEqual(fields["/site.json/sources/syslog"], (None, True))
        self.assertEqual(fields["/site.json/ports/syslog_udp"], (9987, c["ports"]["syslog_udp"]))
        self.assertEqual(fields["/site.json/onboarding/port_514"], (None, True))
        self.assertNotIn("not-for-display", str(rows))

    def test_applied_settings_have_field_level_history_only_for_global_admin(self):
        from soc.devices import publish_intake

        c = site()
        auditor, _, _ = self.account("auditor", ["*"])
        with connect() as db:
            publish_intake(db)
            current = db.execute("SELECT coalesce(max(seq),0) AS n FROM device_change").fetchone()["n"]
            other = dict(self.profile, segment="Линия 5")
            policy = dict(self.policy, limit=901, profiles=[other])
            with patch.dict(
                c,
                onboarding=policy,
                ports=dict(c["ports"], syslog_udp=5555),
                ldap=dict(host="private.invalid"),
                notify=dict(url="not-for-report"),
            ):
                publish_intake(db)
                publish_intake(db)
        items = [x for x in self.changes("")["items"] if x["seq"] > current]
        self.assertEqual(len(items), 1)
        log = items[0]
        self.assertEqual(log["action"], "intake.update")
        delta = {x["path"]: (x["before"], x["after"]) for x in log["diff"]}
        self.assertEqual(
            delta,
            {
                "/site.json/onboarding/profiles/192.0.2.64~126/segment": ("Линия 3", "Линия 5"),
                "/site.json/onboarding/limit": (256, 901),
                "/site.json/ports/syslog_udp": (c["ports"]["syslog_udp"], 5555),
            },
        )
        self.assertNotIn(log["seq"], [x["seq"] for x in self.changes("", auditor)["items"]])
        self.check(auditor.post("/api/changes/" + str(log["seq"]) + "/seen"), 404)
        self.assertNotIn("private.invalid", str(log))
        self.assertNotIn("not-for-report", str(log))

    def test_site_zone_rbac_diff_personal_review_and_disable(self):
        aid = self.send_packet(76)
        ot, _, _ = self.account("ot")
        west, _, _ = self.account("auditor", ["west"])
        seq = self.changes(aid, ot)["items"][0]["seq"]
        self.assertEqual(self.changes(aid, west)["items"], [])
        self.check(west.post(f"/api/changes/{seq}/seen"), 404)
        self.check(ot.post(f"/api/changes/{seq}/seen"))
        self.assertEqual(self.changes(aid, ot)["unseen"], 0)
        self.assertEqual(self.changes(aid)["unseen"], 1)
        url = "/api/devices/" + aid + "/enabled"
        self.check(ot.post(url, json={"enabled": False}), 403)
        self.check(self.c.post(url, json={"enabled": False}))
        self.send_packet(76)
        self.assertFalse(self.check(self.c.get("/api/assets/" + aid))["enabled"])
        change = self.changes(aid)["items"][0]
        self.assertEqual(change["diff"], [dict(path="/asset/enabled", before=True, after=False)])
        self.assertEqual(len(self.dashboard(asset=aid, synthetic="false")["events"]), 1)
        self.check(self.c.post(url, json={"enabled": True}))
        self.send_packet(76)
        self.assertEqual(len(self.dashboard(asset=aid, synthetic="false")["events"]), 2)
        self.assertEqual(self.changes(aid, unseen=True)["unseen"], 3)

    def test_manager_inventory_only_binds_connected_allowed_ids_and_preserves_first_archive(self):
        import json

        import httpx

        from soc import wazuh
        from soc.settings import utc

        def meta(agent_id, address, status="active"):
            return dict(
                id=agent_id,
                ip=address,
                status=status,
                name="PANEL-" + agent_id,
                os={"platform": "windows", "name": "Microsoft Windows 10", "version": "22H2"},
            )

        agents = [
            meta("42400", "192.0.2.80"),
            meta("42401", "192.0.2.81", "pending"),
            meta("42402", "10.1.2.3"),
            meta("42403", "192.0.2.83", "never_connected"),
            meta("42404", "192.0.2.84"),
        ]

        def fixture(*args, **kwargs):
            def reply(req):
                self.assertEqual(req.url.path, "/agents")
                items = [
                    a
                    for a in agents
                    if not req.url.params.get("agents_list") or a["id"] == req.url.params["agents_list"]
                ]
                return httpx.Response(
                    200, json={"data": {"affected_items": items, "total_affected_items": len(items)}}
                )

            return httpx.Client(transport=httpx.MockTransport(reply), base_url="https://manager.test")

        with patch.object(wazuh, "api", fixture):
            with connect() as db:
                raw = json.dumps(
                    dict(
                        agent={"id": "42404", "name": "forged", "ip": "10.0.0.1"},
                        timestamp=utc().isoformat(),
                        full_log="Application started",
                        location="app",
                    )
                ).encode()
                self.assertEqual(wazuh.archive_record(db, raw, {}), "accepted")
            wazuh.agents()
            wazuh.agents()
        with connect() as db:
            rows = db.execute(
                "SELECT id,agent,name FROM asset WHERE agent LIKE '4240%%' ORDER BY agent"
            ).fetchall()
        self.assertEqual([r["agent"] for r in rows], ["42400", "42404"])
        self.assertEqual(rows[1]["name"], "PANEL-42404")
        self.assertEqual(len(self.changes(rows[1]["id"])["items"]), 1)
        current = self.check(self.c.get("/api/assets/" + rows[0]["id"]))
        self.assertEqual(current["address"], "192.0.2.80")
        self.assertEqual(current["binding"]["family"], "wazuh")
        self.assertEqual(current["kind"], "АРМ")
        self.assertIn("Windows", current["os"])

    def test_passive_zabbix_discovery_uses_only_local_data_and_records_binding(self):
        import json
        import tempfile
        from pathlib import Path

        from soc import worker, zabbix

        aid = self.send_packet(91)
        with tempfile.TemporaryDirectory() as root, connect() as db:
            folder = Path(root)
            zabbix.export_streams(db, folder)
            entries = json.loads((folder / "soc-streams.json").read_text())
            self.assertIn({"{#SOCID}": aid}, entries)
            self.assertEqual((folder / ("soc-stream-" + aid)).read_text().strip(), "1")
            self.assertNotIn("sw-lab", str(entries))
        one = dict(
            hostid="89001",
            host="SOC.Stream." + aid,
            name="SOC stream",
            flags="4",
            interfaces=[],
            available=None,
            metrics=[],
            problems=[],
        )
        with patch.object(zabbix, "samples", lambda: [one]):
            worker.metrics()
            worker.metrics()
        self.assertEqual(self.check(self.c.get("/api/assets/" + aid))["zabbix"], "89001")
        history = self.changes(aid)["items"]
        self.assertEqual([c["action"] for c in history], ["zabbix.link", "syslog.create"])
        self.assertEqual(history[0]["diff"], [{"path": "/asset/zabbix", "before": None, "after": "89001"}])
        self.check(self.c.post("/api/devices/" + aid + "/enabled", json=dict(enabled=False)))
        with tempfile.TemporaryDirectory() as root, connect() as db:
            zabbix.export_streams(db, Path(root))
            self.assertEqual((Path(root) / ("soc-stream-" + aid)).read_text().strip(), "3")

    def test_effective_configuration_excludes_secrets_and_marks_automated_routes(self):
        aid = self.send_packet(92)
        operator, _, _ = self.account("operator")
        self.check(operator.get("/api/onboarding/configuration"), 403)
        result = self.check(self.c.get("/api/onboarding/configuration"))
        self.assertEqual(
            next(r for r in result["dynamic"] if r["id"] == aid)["binding"]["peer"], "192.0.2.92"
        )
        for term in ("password", "secret", "cookie", "token", "key", "notification", "ldap", "authd"):
            self.assertNotIn('"' + term + '"', json.dumps(result).lower())


class SiteRules(unittest.TestCase):
    def test_migrate_legacy_site_aliases_and_validate_policy(self):
        from ops.checks import components
        from ops.inputs import check_site, template
        from ops.provision import ingress_rules, syslog_aliases

        c = template()
        c.pop("onboarding")
        c["sources"].remove("syslog")
        check_site(c, host=False)
        self.assertIn("syslog", c["sources"])
        self.assertEqual(set(syslog_aliases(c)), {"192.0.2.10:514:5514/udp", "192.0.2.10:514:5514/tcp"})
        rules = ingress_rules(c)
        self.assertIn("514,", rules)
        self.assertEqual(rules.count("ip saddr != @source"), 2)
        off = dict(c, onboarding=dict(c["onboarding"], port_514=False))
        self.assertFalse(syslog_aliases(off))
        self.assertIn("receiver", components(c, off, []))
        self.assertIn("soc", components(c, dict(c, syslog_routes=[{"network": "192.0.2.44/32"}]), []))
        custom = dict(c, ports=dict(c["ports"], syslog_udp=514, syslog_tcp=514))
        check_site(custom, host=False)
        self.assertFalse(syslog_aliases(custom))
        p = dict(site="main", zone="DMZ", segment="VLAN 80", network="192.0.2.128/25")
        check_site(dict(c, onboarding=dict(c["onboarding"], profiles=[dict(p, synthetic=True)])), host=False)
        for fields in (
            dict(profiles=[dict(p, synthetic="no")]),
            dict(profiles=[p, p]),
            dict(profiles=[dict(p, network="172.16.0.0/20")]),
            dict(profiles=[dict(p, site="unknown")]),
            dict(profiles=[dict(p, zone="any")]),
            dict(limit=True),
            dict(syslog="on"),
            dict(port_514=1),
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                check_site(dict(c, onboarding=dict(c["onboarding"], **fields)), host=False)
        with self.assertRaises(ValueError):
            check_site(dict(c, ports=dict(c["ports"], https=514)), host=False)

    def test_preflight_checks_only_new_syslog_publications_and_reports_conflicts(self):
        import socket

        from ops.deployment import check_syslog_ports
        from ops.inputs import template

        policy = template()
        with patch("socket.socket") as open_socket:
            probe = open_socket.return_value.__enter__.return_value
            check_syslog_ports(policy, policy)
            open_socket.assert_not_called()
            previous = dict(policy)
            previous.pop("onboarding")
            check_syslog_ports(policy, previous)
            self.assertEqual(
                {x.args for x in open_socket.call_args_list},
                {(socket.AF_INET, socket.SOCK_DGRAM), (socket.AF_INET, socket.SOCK_STREAM)},
            )
            self.assertEqual(probe.bind.call_count, 2)
            self.assertEqual(probe.bind.call_args.args, (("192.0.2.10", 514),))
            probe.listen.assert_not_called()
            probe.bind.side_effect = OSError(98, "already in use")
            with self.assertRaisesRegex(ValueError, "514"):
                check_syslog_ports(policy, previous)
            other = dict(policy, onboarding=dict(policy["onboarding"], port_514=False))
            check_syslog_ports(other, previous)

    def test_lab_emit_requires_explicit_synthetic_scope_not_reserved_or_active(self):
        from tests.device_qa import suitable

        plan = dict(
            host="192.0.2.10",
            allowed=["192.0.2.0/24"],
            policy=dict(
                syslog=True,
                port_514=True,
                profiles=[dict(network="192.0.2.64/27", synthetic=True), dict(network="192.0.2.80/28")],
            ),
            reserved=["192.0.2.74/32"],
        )
        self.assertTrue(suitable(plan, "192.0.2.72"))
        for ip in ["192.0.2.10", "192.0.2.74", "192.0.2.81", "192.0.2.113", "192.0.3.72"]:
            self.assertFalse(suitable(plan, ip))
        for k in ["syslog", "port_514"]:
            self.assertFalse(suitable(dict(plan, policy=dict(plan["policy"], **{k: False})), "192.0.2.72"))

    def test_single_default_and_longest_prefix_selection(self):
        from ops.inputs import template
        from soc.devices import profile_for

        c = template()
        with patch.dict(site(), c):
            self.assertEqual(profile_for("192.0.2.37", "agents")["site"], "main")
            c["sites"]["west"] = c["sites"]["main"]
            self.assertIsNone(profile_for("192.0.2.37", "agents"))
            p = dict(site="main", zone="IT", segment="Core", network="192.0.2.0/24")
            c["onboarding"]["profiles"] = [p, dict(p, network="192.0.2.32/28", site="west")]
            self.assertEqual(profile_for("192.0.2.37", "syslog")["site"], "west")
            self.assertEqual(profile_for("192.0.2.83", "syslog")["site"], "main")
            self.assertIsNone(profile_for("192.0.2.10", "syslog"))
