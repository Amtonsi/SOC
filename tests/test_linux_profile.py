"""Avoid counting a single PAM/SSH record from two CentOS logging paths."""

import unittest
from pathlib import Path
from xml.etree import ElementTree as ET


class LinuxProfile(unittest.TestCase):
    def test_single_journal_for_overlapping_auth_sources(self):
        directory = Path(__file__).resolve().parents[1] / "agents" / "linux"
        for template in ("personal.conf.in", "install-agent.sh"):
            with self.subTest(template=template):
                src = (directory / template).read_text(encoding="utf-8")
                root = ET.fromstring(
                    src[src.index("<ossec_config>") : src.index("</ossec_config>") + len("</ossec_config>")]
                )
                sections = root.findall("localfile")
                self.assertEqual(len(sections), 2)
                for section in sections:
                    self.assertEqual(section.findtext("location"), "journald")
                    self.assertEqual(section.findtext("log_format"), "journald")
                    self.assertEqual(len(section.findall("filter")), 1)
                fields = {s.find("filter").attrib["field"]: s.findtext("filter") for s in sections}
                self.assertEqual(set(fields), {"_SYSTEMD_UNIT", "SYSLOG_FACILITY"})
                for unit in ("sshd", "systemd-logind", "auditd", "crond", "firewalld", "soc-relay"):
                    self.assertRegex(unit + ".service", fields["_SYSTEMD_UNIT"])
                for facility in ("4", "10"):
                    self.assertRegex(facility, fields["SYSLOG_FACILITY"])
                self.assertNotRegex("14", fields["SYSLOG_FACILITY"])
                self.assertNotRegex("other.service", fields["_SYSTEMD_UNIT"])
