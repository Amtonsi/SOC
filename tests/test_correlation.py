from tests.portal import Portal


class Correlation(Portal):
    def test_reused_usb_drive_does_not_attribute_a_file_to_both_devices(self):
        for t, d in enumerate(("USB-A", "USB-B")):
            self.put("usb", t, device_id=d, action="connected", drives=["D:"])
        self.put("windows", 2, eventid=4663, objectname=r"D:\учёт.txt")
        self.assertEqual(len(self.cases("usb-access")), 0)

    def test_explicit_usb_identity_wins_but_gap_and_first_sighting_are_not_connections(self):
        self.put("usb", 0, device_id="PRESENT", action="present_on_start", drives=["D:"])
        self.put("windows", 1, eventid=4663, objectname=r"D:\файл")
        connected = self.put("usb", 2, device_id="NEW", action="connected", drives=["D:"])
        access = self.put("windows", 3, eventid=4663, device_id="NEW", objectname=r"D:\документы")
        self.put("usb", 4, action="collector_gap")
        self.put("windows", 5, eventid=4663, device_id="NEW", objectname=r"D:\документы")
        self.put("usb", 6, device_id="NEW", action="present_after_gap", drives=["D:"])
        self.put("windows", 7, eventid=4663, objectname=r"D:\файл")
        (case,) = self.cases("usb-access")
        self.assertEqual([e["id"] for e in self.detail(case)["evidence"]], [connected, access])

    def test_mixed_platform_login_names_do_not_form_one_authentication_sequence(self):
        self.send("linux", [dict(message="Failed password for operator", ts=self.time(i)) for i in range(5)])
        self.put("windows", 7, eventid=4624, targetusername="operator")
        self.assertFalse(self.cases("auth-chain"))

    def test_late_failure_completes_chain_with_only_same_identity_and_time_window(self):
        self.put("windows", 0, eventid=4625, targetusername="Смена")
        self.put("windows", 899, eventid=4625, targetusername="Сосед")
        self.put("windows", 900, eventid=4625, targetusername="Смена")
        self.put("windows", 901, eventid=4624, targetusername="Смена")
        self.put("windows", 902, eventid=4625, targetusername="Смена", targetdomainname="Другой")
        ids = [self.put("windows", 903 + i, eventid=4625, targetusername="Смена") for i in range(4)]
        ids.append(self.put("windows", 910, eventid=4624, targetusername="СМЕНА"))
        self.assertEqual(len(self.cases("auth-chain")), 0)
        ids.insert(4, self.put("windows", 909, eventid=4625, targetusername="смена"))
        (case,) = self.cases("auth-chain")
        self.assertEqual([e["id"] for e in self.detail(case)["evidence"]], ids)

    def test_protection_chain_only_links_observed_host_and_three_relevant_sources(self):
        import secrets

        ip = "198.18." + str(secrets.randbelow(255)) + "." + str(secrets.randbelow(250) + 1)
        host = self.asset("node", kaspersky="kid-" + self.uid, address=ip)
        gateway = self.asset("gateway")
        asa = f'%ASA-4-106023: Deny tcp src inside:{ip}/1036 dst outside:192.0.2.3/443 by access-group "IT_OUT"'
        net = self.put("cisco", 5, gateway, message=asa)
        guard = self.put(
            "kaspersky", 7, gateway, device_id="kid-" + self.uid, code="THREAT_DETECTED", threat="Образец"
        )
        self.put("windows", 8, eventid=4625, targetusername="another")
        self.assertFalse(self.cases("protection-chain", asset=host))
        win = self.put("windows", 3, host, eventid=4624, targetusername="analyst")
        self.put("linux", 9, host, message="Accepted password for another")
        (case,) = self.cases("protection-chain", asset=host)
        self.assertEqual([e["id"] for e in self.detail(case)["evidence"]], [win, net, guard])

    def test_overlapping_addresses_and_ambiguous_observer_stay_unattributed(self):
        ip = "192.0.2.130"
        host = self.asset("h1", address=ip)
        self.asset("h2", address=ip)
        gateway = self.asset("gw")
        data = (
            f'%ASA-4-106023: Deny tcp src inside:{ip}/1332 dst outside:192.0.2.155/443 by access-group "IT_OUT"'
        )
        r = self.send("cisco", [dict(message=data, ts=self.time(4))], gateway)[0]
        self.assertEqual(r["quality"], "partial")
        self.assertFalse(self.dashboard(asset=host, source="cisco")["events"])
        self.assertEqual(self.dashboard(asset=gateway, source="cisco")["events"][0]["id"], r["id"])

    def test_denials_are_grouped_per_observer_and_ignore_duplicate_and_out_of_window(self):
        host = self.asset("client", address="192.0.2.211")
        line = (
            '%ASA-4-106023: Deny tcp src inside:192.0.2.211/54 dst outside:192.0.2.82/443 by access-group "IN"'
        )

        def record(i):
            return dict(message=line, uid="deny-" + str(i), ts=self.time(i))

        self.send("cisco", [record(0), *[record(i) for i in range(91, 100)]])
        self.put("cisco", 94, self.asset("gw2"), message=line)
        self.assertEqual(self.send("cisco", [record(99)])[0]["status"], "duplicate")
        self.assertFalse(self.cases("asa-deny", asset=host))
        self.send("cisco", [record(90), record(104)])
        (case,) = self.cases("asa-deny", asset=host)
        self.assertEqual(case["occurrences"], 2)
        self.assertEqual(len(self.detail(case)["evidence"]), 11)

    def test_usb_session_starts_before_selected_interval_without_inventing_connect_or_disconnect(self):
        a = self.put("usb", 0, device_id="A", action="connected", serial="Ф001")
        self.put("usb", 5, device_id="B", action="present_on_start")
        self.put("usb", 11, device_id="B", action="disconnected")
        d = self.put("usb", 16, device_id="A", action="disconnected")
        self.put("usb", 20, device_id="C", action="connected")
        self.put("usb", 21, action="collector_gap")
        self.put("usb", 22, device_id="C", action="disconnected")
        page = self.dashboard(section="usb", start=self.time(10), end=self.time(23))
        sessions = {r["device"]: r for r in page["sessions"]}
        self.assertEqual(
            (sessions["A"]["start_id"], sessions["A"]["end_id"], sessions["A"]["seconds"]), (a, d, 16)
        )
        self.assertEqual((sessions["B"]["origin"], sessions["B"]["seconds"]), ("present_on_start", None))
        self.assertEqual((sessions["C"]["status"], sessions["C"]["seconds"]), ("interrupted", None))
        earlier = self.dashboard(section="usb", start=self.time(10), end=self.time(14))
        self.assertFalse(next(s for s in earlier["sessions"] if s["device"] == "A")["end_id"])

    def test_session_export_includes_more_than_current_page_and_marks_synthetic_records(self):
        for d in ("AAAA", "BBBB"):
            self.put("usb", 0, device_id=d, action="connected")
            self.put("usb", 5, device_id=d, action="disconnected")
        for fmt in ["csv", "pdf", "html"]:
            r = self.c.get(
                "/api/export/session/" + fmt,
                params={"section": "usb", "asset": self.primary, "limit": 1, "synthetic": "true"},
            )
            self.assertEqual(r.status_code, 200)
            if fmt == "pdf":
                self.assertTrue(r.content.startswith(b"%PDF"))
            else:
                self.assertIn("синтетическ", r.text.casefold())
                self.assertIn("AAAA", r.text)
                self.assertIn("BBBB", r.text)

    def test_late_mount_information_links_access_with_mapping_evidence(self):
        first = self.put("usb", 0, device_id="A", action="connected")
        self.put("windows", 1, eventid=4663, objectname=r"U:\до.txt")
        volume = self.put("usb", 3, device_id="A", action="metadata", drives=["U:"])
        access = self.put("windows", 4, eventid=4663, objectname=r"U:\после.txt")
        self.put("usb", 5, device_id="A", action="metadata", drives=[])
        self.put("windows", 6, eventid=4663, objectname=r"U:\другое.txt")
        (case,) = self.cases("usb-access")
        self.assertEqual([e["id"] for e in self.detail(case)["evidence"]], [first, volume, access])

    def test_collector_replay_uses_observation_across_envelope_identifiers(self):
        original = dict(action="disconnected", device_id="источник-12", observed_at=self.time(1))
        again = {**original, "observed_at": self.time(9)}
        rows = [dict(uid=uid, usb_storage=p) for uid, p in zip(("a", "b", "c"), [original, original, again])]
        self.assertEqual([r["status"] for r in self.send("usb", rows)], ["accepted", "duplicate", "accepted"])
        self.assertEqual(len(self.dashboard(source="usb")["events"]), 2)
