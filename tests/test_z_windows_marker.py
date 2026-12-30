"""Only the Windows Application test marker belongs in the synthetic stream."""

import unittest

from soc.wazuh import windows_test_marker


class WindowsMarker(unittest.TestCase):
    def test_xp_application_marker_with_and_without_timestamp(self):
        for line in (
            "2026 Dec 30 14:29:14 WinEvtLog: Application: Unknown(170): SOC-QA: Проверка",
            "WinEvtLog: Application: INFORMATION(170): SOC-QA: Проверка",
            "WinEvtLog: Application: Information(170): SOC-QA",
        ):
            with self.subTest(line=line):
                self.assertTrue(windows_test_marker({"full_log": line}))

    def test_xp_marker_must_match_the_header(self):
        for line in (
            "WinEvtLog: System: Unknown(170): SOC-QA: text",
            "WinEvtLog: Application: Unknown(171): SOC-QA: 170 SOC-QA",
            "WinEvtLog: Application: Unknown(170): SOC-QA-Other: text",
            "WinEvtLog: Application: Unknown(170): SOC-QA Other: text",
            "Note: WinEvtLog: Application: Unknown(170): SOC-QA: text",
            "WinEvtLog: Application: Unknown(170): Other: SOC-QA",
        ):
            with self.subTest(line=line):
                self.assertFalse(windows_test_marker({"full_log": line}))

    def test_eventchannel_accepts_numeric_and_text_event_id(self):
        for code in (170, "170"):
            system = dict(channel="Application", providerName="SOC-QA", eventID=code)
            with self.subTest(code=code):
                self.assertTrue(windows_test_marker({"win": {"system": system}}))

    def test_eventchannel_requires_channel_provider_and_id(self):
        marker = dict(channel="Application", providerName="SOC-QA", eventID=170)
        for system in (
            dict(marker, channel="Security"),
            dict(marker, providerName="SOC-QA-Other"),
            dict(marker, eventID=171),
            dict(marker, eventID=170.0),
            dict(providerName="SOC-QA", eventID=170),
        ):
            with self.subTest(system=system):
                self.assertFalse(windows_test_marker({"win": {"system": system}}))
