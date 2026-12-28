"""Fabricated vendor messages exercise the parsing contract. No product export is implied."""

from tests.portal import Portal


class Industry(Portal):
    def setUp(self):
        super().setUp()
        self.device = "device-" + self.uid
        self.host = self.asset("node", kaspersky=self.device)

    def source(self, code):
        rows = self.send("kaspersky", [code])
        return rows[0]

    def test_cef_custom_fields_are_not_automatic_detections(self):
        head = "CEF:0|Kaspersky Lab|KES|12|INFO|Сведения о задаче|2|"
        good = self.source(head + f"deviceExternalId={self.device} cs1Label=Группа cs1=Смена rt={self.time(1)}")
        self.assertEqual(good.get("kind"), "protection.message")
        self.assertFalse(self.cases("malware", asset=self.host))
        row = self.source(
            head + f"deviceExternalId={self.device} cs1Label=ThreatName cs1=Тест rt={self.time(2)}"
        )
        self.assertEqual(row.get("kind"), "protection.detection")
        self.assertEqual(len(self.cases("malware", asset=self.host)), 1)

    def test_syslog_structured_status_separates_device_controller_and_time(self):
        header = f"<14>1 {self.time(2)} lab.example.test KES|12.0 - 9000 "
        record = header + (
            f'[event@23668 et="9000" etdn="Компоненты защиты отключены" hdn="{self.device}" '
            'hip="192.0.2.16" gn="Цех 7" kscfqdn="center.example.test" p1="other"] Текущее состояние'
        )
        r = self.source(record)
        self.assertEqual(r["kind"], "protection.status")
        self.assertEqual(r["quality"], "ok")
        (row,) = self.dashboard(section="protection", asset=self.host)["states"]
        for k, v in dict(
            device=self.device,
            dst="192.0.2.16",
            controller="center.example.test",
            group="Цех 7",
            product="KES",
            protection="disabled",
            code="9000",
        ).items():
            self.assertEqual(row["data"][k], v)
        self.assertEqual(row["data"]["observed_by"], self.primary)
        self.assertFalse(self.cases("malware", asset=self.host))

    def test_leef_v2_delimiter_no_detection_on_negative_or_admin_removal(self):
        header = "LEEF:2.0|Kaspersky|KICS for Nodes|3|INFO|0x09|"
        for i, phrase in enumerate(
            ("Угроз не обнаружено", "Задача обновления удалена", "No malware detected", "Uninfected")
        ):
            r = self.source(header + f"device_id={self.device}\tdevTime={self.time(i)}\tmsg={phrase}")
            self.assertIn(r["kind"], ("protection.status", "protection.message"))
        self.assertFalse(self.cases("malware", asset=self.host))
        det = self.source(
            "LEEF:1.0|Kaspersky|KES|12|THREAT_DETECTED|"
            + f"device_id={self.device}\tthreatName=Тест\tdevTime={self.time(6)}"
        )
        self.assertEqual(det["kind"], "protection.detection")

    def test_kaspersky_adapter_rejects_another_vendor(self):
        self.assertEqual(self.source("CEF:0|Other|Other|1|123|alert|9|dhost=node")["status"], "rejected")
        self.assertEqual(
            self.source('{"vendor":"unrelated","code":"threat_detected","device_id":"edge"}')["status"],
            "rejected",
        )

    def test_catalyst_acl_exposes_protocol_and_ethernet_state(self):
        msg = "%SEC-6-IPACCESSLOGP: list OFFICE denied tcp 192.0.2.8(1112) -> 198.51.100.9(443), 1 packet"
        row = self.cisco(0, msg)
        self.assertEqual(row["kind"], "network.deny")
        for k, v in dict(protocol="tcp", acl="OFFICE", src="192.0.2.8", dport=443, action="deny").items():
            self.assertEqual(row["data"].get(k), v)
        link = self.cisco(1, "%LINK-3-UPDOWN: Interface GigabitEthernet1/0/25, changed state to down")
        self.assertEqual(link["kind"], "network.link")
        self.assertEqual(link["data"].get("interface"), "GigabitEthernet1/0/25")
        self.assertEqual(link["data"].get("state"), "down")

    def cisco(self, t, msg):
        uid = self.put("cisco", t, message=msg)
        return self.check(self.c.get("/api/events/" + uid))

    def test_asa_directions_and_control_identifiers(self):
        built = self.cisco(
            0,
            "%ASA-6-302013: Built outbound TCP connection 41 for OUT:192.0.2.7/443 (192.0.2.7/443) to IN:198.51.100.8/1050 (198.51.100.8/1050)",
        )
        self.assertEqual(built["kind"], "network.allow")
        self.assertEqual(built["data"]["src"], "198.51.100.8")
        self.assertEqual(built["data"]["dport"], 443)
        self.assertEqual(built["data"]["from_if"], "IN")
        acl = self.cisco(
            1, "%ASA-6-106100: access-list LAB permitted icmp IN/198.51.100.8(8) -> OUT/192.0.2.7(0) hit-cnt 1"
        )
        for f in ["dport", "sport"]:
            self.assertIsNone(acl["data"].get(f))
        self.assertEqual(acl["data"]["icmp_type"], 8)
        self.assertEqual(acl["data"]["icmp_code"], 0)
        for i, (number, kind) in enumerate(
            [("111008", "config"), ("722051", "vpn"), ("605005", "admin"), ("106023", "deny")]
        ):
            self.assertEqual(self.cisco(2 + i, "%ASA-5-" + number + ": QA sample")["kind"], "network." + kind)
