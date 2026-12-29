"""End-to-end passive discovery with the pinned Zabbix release and a disposable PostgreSQL."""

import time
from unittest.mock import patch

from soc import worker, zabbix
from soc.db import connect
from soc.receiver import deliver, prepare, route
from soc.settings import STATUS, site
from tests.portal import Portal


class Passive(Portal):
    def test_native_lld_creates_one_host_and_reads_only_the_local_agent(self):
        addr = "192.0.2.114"
        policy = site()["onboarding"]
        profile = dict(network=addr + "/32", site="main", zone="IT", segment="Устройства QA")
        with patch.dict(policy, profiles=[profile]):
            r = route(addr, "udp")
            frame = b"<189>Dec 29 10:15:43 lab %LINK-3-UPDOWN: Interface Gi0/1, changed state to up"
            deliver([(1, prepare(frame, r, addr, "udp"))])
        aid = r["asset"]
        with connect() as db:
            zabbix.export_streams(db, STATUS)
        zabbix.initialize(first=True)
        zabbix.initialize()
        started = time.monotonic()
        last = None
        while time.monotonic() - started < 245:
            active = [s for s in zabbix.samples() if s["host"] == "SOC.Stream." + aid]
            if active:
                self.assertEqual(len(active), 1)
                last = (active[0].get("stream"), len(active[0]["metrics"]))
                if active[0].get("stream") == "данные поступают":
                    break
            time.sleep(5)
        else:
            self.fail("Пассивная метрика не получена " + str(last))
        worker.metrics()
        worker.metrics()
        assigned = self.check(self.c.get("/api/assets/" + aid))
        self.assertEqual(assigned["zabbix"], active[0]["hostid"])
        self.assertTrue(any(v["data"].get("stream") == "данные поступают" for v in assigned["state"]))
        history = self.check(self.c.get("/api/changes", params=dict(asset=aid)))
        self.assertEqual([r["action"] for r in history["items"]], ["zabbix.link", "syslog.create"])
        with zabbix.Zabbix() as z:
            z.login("soc-reader", zabbix.key("zreader"))
            host = z.call(
                "host.get",
                hostids=[assigned["zabbix"]],
                output=["host", "flags"],
                selectInterfaces=["type", "dns", "useip"],
            )[0]
            self.assertEqual(host["flags"], "4")
            self.assertEqual(
                [(i["type"], i["useip"], i["dns"]) for i in host["interfaces"] if i["type"] == "1"],
                [("1", "0", "agent")],
            )
        print(
            "LLD OK · Agent 2 inside Docker · one host · one binding · stream=1 · seconds",
            round(time.monotonic() - started),
        )
