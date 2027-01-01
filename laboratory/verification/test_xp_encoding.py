"""Offline WinEvtLog regression. Run from the repository root with
python -B -S -m unittest laboratory.verification.test_xp_encoding
"""

from importlib.util import find_spec, module_from_spec
import json
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from soc.adapters import parse


XP = {"701"}
ASSETS = {"701": "lab-xp", "702": "lab-modern"}
TIME = "2026-01-01T12:00:00+00:00"


def offline_reader():
    """Load the product reader independently of any running worker or database."""
    def forbidden(*args, **kwargs):
        raise AssertionError("Unexpected I/O during the archive test")

    db = SimpleNamespace(connect=forbidden, count=forbidden, mark=forbidden, previous=forbidden, sha=forbidden)
    devices = SimpleNamespace(confirmed_agent=forbidden, enrolled_agent=forbidden)
    sink = SimpleNamespace(ingest=Mock(return_value={"status": "captured"}),
                           quarantine=Mock(return_value={"status": "rejected"}))
    spec = find_spec("soc.wazuh")
    reader = module_from_spec(spec)
    # Only the HTTP client, registration and persistence boundary need stand-ins.
    # The real reader, time parser and Windows adapter run even without site-packages.
    with patch.dict(sys.modules, {
        "httpx": SimpleNamespace(Client=forbidden), "soc.db": db,
        "soc.devices": devices, "soc.ingest": sink,
    }):
        spec.loader.exec_module(reader)
    return reader


def packet(text, *, encoding="cp1251", agent="701", location="WinEvtLog", data=None):
    # Wazuh's own fields remain UTF-8 even when the classic log text is CP1251.
    record = dict(id="lab-1", agent=dict(id=agent, name="Учебный стенд"), timestamp=TIME,
                  location=location, full_log="@message@", data=data or {})
    envelope = json.dumps(record, ensure_ascii=False).encode("utf-8")
    body = json.dumps(text, ensure_ascii=False).encode(encoding)
    return envelope.replace(b'"@message@"', body) + b"\n"


class XPEncodingTests(unittest.TestCase):
    def read_event(self, raw, *, agent="701", synthetic=False):
        reader = offline_reader()
        status = reader.archive_record(None, raw, ASSETS.copy(), xp=XP)
        self.assertEqual(status, "captured")
        reader.quarantine.assert_not_called()
        reader.ingest.assert_called_once()
        args, meta = reader.ingest.call_args
        self.assertEqual(args[1:3], ("windows", ASSETS[agent]))
        self.assertEqual((meta["transport"], meta["sender"]), ("wazuh", agent))
        self.assertIs(meta["synthetic"], synthetic)
        self.assertEqual(meta["original"]["agent"]["name"], "Учебный стенд")
        event = parse(args[1], args[3], meta["received"])
        self.assertEqual(event.at.isoformat(), TIME)
        return event, meta["original"]["full_log"]

    def test_mixed_utf8_and_cp1251_preserve_security_event(self):
        text = 'WinEvtLog: Security: AUDIT_FAILURE(529): Имя пользователя: Учёба "Отказ" C:\\Тест'
        raw = packet(text)
        with self.assertRaises(UnicodeDecodeError):
            raw.decode("utf-8")
        event, original = self.read_event(raw)
        self.assertEqual(original, text)
        self.assertEqual((event.kind, event.data["event_id"], event.data["channel"]),
                         ("auth.failure", 529, "Security"))
        self.assertEqual((event.data["user"], event.subject), ("Учёба", "учёба"))

    def test_utf8_preserved_for_both_agents(self):
        text = "WinEvtLog: Security: AUDIT_SUCCESS(528): Имя пользователя: Учёба"
        for agent in ASSETS:
            with self.subTest(agent=agent):
                event, original = self.read_event(packet(text, encoding="utf-8", agent=agent), agent=agent)
                self.assertEqual((original, event.kind, event.data["user"]), (text, "auth.success", "Учёба"))

    def test_application_qa_marker_needs_channel_provider_and_event_number(self):
        cases = (
            ("Application", 170, "SOC-QA", True),
            ("Application", 170, "Service", False),
            ("Application", 1170, "SOC-QA", False),
            ("Security", 170, "SOC-QA", False),
        )
        for channel, number, provider, expected in cases:
            with self.subTest(channel=channel, number=number, provider=provider):
                text = f"WinEvtLog: {channel}: INFORMATION({number}): {provider}: Проверка"
                event, original = self.read_event(packet(text), synthetic=expected)
                self.assertEqual((event.data["channel"], event.data["event_id"], original),
                                 (channel, number, text))

    def test_utf8_structured_application_event(self):
        for provider, number, expected in (("SOC-QA", "170", True), ("Service", 170, False)):
            with self.subTest(provider=provider):
                system = dict(channel="Application", providerName=provider, eventID=number)
                raw = packet("Проверка", agent="702", encoding="utf-8", location="EventChannel",
                             data={"win": {"system": system}})
                event, _ = self.read_event(raw, agent="702", synthetic=expected)
                self.assertEqual((event.data["event_id"], event.data["provider"]), (170, provider))

    def test_xp_qa_header_with_and_without_timestamp(self):
        for prefix in ("", "2026 Dec 30 14:29:14 "):
            with self.subTest(prefix=prefix):
                text = prefix + "WinEvtLog: Application: Unknown(170): SOC-QA: Проверка журнала"
                event, original = self.read_event(packet(text), synthetic=True)
                self.assertEqual((event.data["channel"], event.data["event_id"], original),
                                 ("Application", 170, text))

    def test_xp_qa_words_in_message_do_not_override_header(self):
        cases = (
            ("Application", 171, "Service", "Заявка 170 SOC-QA"),
            ("Application", 170, "Service", "Ссылка на SOC-QA"),
            ("Application", 170, "SOC-QA-Archive", "Другой источник"),
            ("System", 170, "SOC-QA", "Пример WinEvtLog: Application: Unknown(170): SOC-QA: Текст"),
        )
        for channel, number, provider, body in cases:
            with self.subTest(channel=channel, number=number, provider=provider):
                text = f"2026 Dec 30 14:29:14 WinEvtLog: {channel}: Unknown({number}): {provider}: {body}"
                event, original = self.read_event(packet(text))
                self.assertEqual((event.data["channel"], event.data["event_id"], original),
                                 (channel, number, text))

    def test_structured_qa_requires_all_three_system_fields(self):
        message = "Пример WinEvtLog: Application: Unknown(170): SOC-QA: Проверка"
        for channel, number, provider, expected in (
            ("Application", 170, "SOC-QA", True),
            ("Security", 170, "SOC-QA", False),
            (None, 170, "SOC-QA", False),
            ("Application", 171, "SOC-QA", False),
            ("Application", 170, "Service", False),
        ):
            with self.subTest(channel=channel, number=number, provider=provider):
                system = dict(eventID=number, providerName=provider, message=message)
                if channel is not None:
                    system["channel"] = channel
                raw = packet(message, agent="702", encoding="utf-8", location="EventChannel",
                             data={"win": {"system": system}})
                event, _ = self.read_event(raw, agent="702", synthetic=expected)
                self.assertEqual((event.data["event_id"], event.data["provider"]), (number, provider))

    def test_structured_event_cannot_fall_back_to_quoted_classic_header(self):
        text = "WinEvtLog: Application: Unknown(170): SOC-QA: Проверка"
        system = dict(channel="Application", eventID=170, providerName="Service")
        raw = packet(text, agent="702", encoding="utf-8", location="EventChannel",
                     data={"win": {"system": system}, "full_log": text})
        self.read_event(raw, agent="702", synthetic=False)

    def assert_quarantined(self, raw, allowed):
        reader = offline_reader()
        with self.assertRaises(ValueError):
            reader.decode(raw, allowed)
        self.assertEqual(reader.archive_record(None, raw, ASSETS.copy(), xp=allowed), "rejected")
        reader.ingest.assert_not_called()
        reader.quarantine.assert_called_once()
        self.assertEqual(reader.quarantine.call_args.args[1], "wazuh")

    def test_undefined_cp1251_byte_is_not_silently_replaced(self):
        raw = packet("WinEvtLog: Application: INFORMATION(170): SOC-QA: @bad@")
        self.assert_quarantined(raw.replace(b"@bad@", b"\x98"), XP)

    def test_cp1251_rejected_outside_explicit_xp_and_classic_location(self):
        text = "WinEvtLog: Application: INFORMATION(170): SOC-QA: Проверка"
        for agent, location, allowed in (
            ("701", "WinEvtLog", set()),
            ("702", "WinEvtLog", XP),
            ("701", "EventChannel", XP),
            ("701", "journald", XP),
        ):
            with self.subTest(agent=agent, location=location):
                raw = packet(text, agent=agent, location=location)
                self.assert_quarantined(raw, allowed)


if __name__ == "__main__":
    unittest.main()
