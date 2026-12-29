"""Test registration only against the disposable manager created in tests/check.sh."""

import io
import os
import zipfile
from xml.etree import ElementTree as ET

from soc import setup, wazuh
from soc.db import connect
from soc.settings import key
from tests.portal import Portal


class Registrar(Portal):
    def test_generated_keys_belong_only_to_new_agents(self):
        self.assertEqual(os.getenv("SOC_TEST_PRIVATE"), "1")
        setup.ready("Manager QA", setup.check_manager, 130)
        setup.manager(first=True)
        setup.registrar()
        setup.registrar()
        with wazuh.api() as c:
            initial = setup.request(c.get("/agents", params={"select": "id"}))
            self.assertEqual([row["id"] for row in initial], ["000"])
        created = {}
        full = os.getenv("SOC_TEST_AGENT_MEDIA") == "1"
        for platform in ("modern", "linux", "win7", "xp"):
            name = platform + "-" + self.uid
            data = dict(platform=platform, name=name, site="main", segment="QA")
            reply = self.c.post("/api/onboarding/package", json=data)
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(reply.headers.get("x-soc-media"), "full" if full else "configuration")
            with zipfile.ZipFile(io.BytesIO(reply.content)) as z:
                line = z.read("client.keys").decode("ascii").split()
                self.assertEqual(len(line), 4)
                if platform == "xp":
                    self.assertRegex(line[1], "^socxp-[0-9a-f]{12}-" + name + "$")
                else:
                    self.assertTrue(line[1] == name and line[2] == "any")
                self.assertTrue(len(line[3]) == 64 and line[3] not in created.values())
                self.assertTrue(key("enrollment") not in line)
                self.assertNotIn("enrollment.sec", z.namelist())
                self.assertEqual(
                    ET.fromstring(z.read("ossec.conf")).findtext("client/enrollment/enabled"), "no"
                )
                if full:
                    self.assertIn(
                        "agent.msi" if platform != "linux" else "wazuh-agent-4.14.12-1.x86_64.rpm",
                        z.namelist(),
                    )
                created[line[0]] = line[3]
            self.check(self.c.post("/api/onboarding/package", json=data), 409)
            self.assertEqual(reply.headers["x-soc-asset"], "arm-" + line[0])
        setup.registrar()  # A list still cannot reveal any of the four actual agents.
        result = wazuh.agents()
        self.assertEqual((result["registered"], result["total"]), (5, 5))
        with connect() as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM package_request WHERE stage='issued'").fetchone()["count"], 4
            )
        view = self.check(self.c.get("/api/onboarding/configuration"))
        self.assertTrue(all(k not in str(view) for k in created.values()))
        self.assertEqual({d["binding"]["peer"] for d in view["dynamic"]}, set(created))
        print(
            "Wazuh Manager 4.14.12 · 4 unique agents · media",
            full,
            "· duplicate rejected · private keys absent from export",
        )
