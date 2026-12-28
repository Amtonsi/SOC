"""Tests call only the public APIs and test-network services. All records are fixtures."""

from tests.portal import Portal


class Detection(Portal):
    def test_admin_group_by_sid_and_linux_role_not_generic_membership(self):
        self.put("windows", 0, eventid=4732, targetsid="S-1-5-32-545", targetusername="Операторы")
        self.put("linux", 1, message="groupmod[744]: group changed in /etc/group (group devs/1001)")
        self.assertFalse(self.cases("admin-change"))
        self.put(
            "windows", 2, eventid=4732, targetsid="S-1-5-32-544", targetusername="Локальные администраторы"
        )
        self.put("linux", 3, message="gpasswd[91]: user trainee added by root to group wheel")
        self.assertEqual(len(self.cases("admin-change")), 2)

    def test_unknown_target_or_non_security_source_cannot_form_a_chain(self):
        for fields in [dict(targetusername="-", targetdomainname="DOMAIN"), dict(subjectusername="service")]:
            for i in range(6):
                self.put("windows", i, eventid=4624 if i == 5 else 4625, **fields)
        self.assertFalse(self.cases("auth-chain"))
        self.put(
            "windows", 8, win={"system": {"channel": "Application", "eventID": "4697", "providerName": "Lab"}}
        )
        self.assertFalse(self.dashboard(kind="service.changed")["events"])

    def test_matrix_direction_acl_and_trusted_storage(self):
        def flow(n, port, action="permitted"):
            return self.put(
                "cisco",
                n,
                message=f"%ASA-6-106100: access-list LINE {action} tcp IN/198.19.10.33(8201) -> OUT/198.19.20.33({port}) hit-cnt 1",
            )

        flow(0, 8443)
        flow(2, 443, "denied")
        self.assertFalse(self.cases("segmentation"))
        bad = flow(3, 443)
        (case,) = self.cases("segmentation")
        self.assertEqual([r["id"] for r in self.detail(case)["evidence"]], [bad])
        self.put("usb", 4, action="connected", device_id="trusted-01", drives=["E:"])
        self.put("windows", 5, eventid=4663, objectname=r"E:\test")
        self.assertFalse(self.cases("usb-access"))

    def test_baseline_and_explicit_vulnerability_resolution(self):
        key = "qa-baseline"
        self.check(
            self.c.post(
                "/api/assets", json=dict(id=key, site="main", name="Узел QA", zone="IT", segment="Стенд")
            )
        )
        self.put("integrity", 1, key, path="/qa/test.conf", sha256_after="a" * 64)
        self.assertFalse(self.cases("drift", asset=key))
        self.put("integrity", 2, key, path="/qa/test.conf", sha256_after="b" * 64)
        self.assertEqual(len(self.cases("drift", asset=key)), 1)
        for i, name in enumerate(("detected", "resolved")):
            self.put(
                "integrity",
                5 + i,
                key,
                cve="CVE-2099-10000",
                status=name,
                package={"name": "qa-app", "version": "1"},
            )
        rows = self.dashboard(section="integrity", asset=key)["states"]
        self.assertEqual(sum(v["data"]["kind"] == "vulnerability.resolved" for v in rows), 1)
        self.assertEqual(len(self.cases("vulnerability", asset=key)), 1)

    def test_trigger_is_not_a_host_disconnect_and_has_its_own_group(self):
        alarms = [
            dict(triggerid="13801", description="Узел {HOST.NAME} перезапущен"),
            dict(triggerid="13802", description="Заполнен диск"),
        ]
        self.put("zabbix", 0, hostid="10084", name="Эталон", available=True, problems=alarms)
        self.put("zabbix", 5, hostid="10084", name="Эталон", available=True, problems=alarms[:1])
        self.put("zabbix", 8, hostid="10084", name="Эталон", available=False, problems=[])
        cases = self.cases("availability")
        self.assertEqual(len(cases), 3)
        self.assertEqual(sum("Недоступность" in r["title"] for r in cases), 1)
        self.assertEqual(next(r for r in cases if "Эталон перезапущен" in r["title"])["occurrences"], 2)
