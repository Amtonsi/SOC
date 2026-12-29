"""Check VMware safeguards before sending a copy to a disposable VM."""

import unittest

from fieldkit.rehearsal import parse_console, validate_vmx


class Rehearsal(unittest.TestCase):
    profile = """displayName = "SOC QA recovery 0.1.5"
ethernet0.address = "00:50:56:30:42:61"
ethernet0.connectionType = "hostonly"
ethernet0.present = "TRUE"
sata0:0.mode = "independent-nonpersistent"
sata0:0.fileName = "soc.vmdk"
sata0:0.redo = ".\\soc.vmdk.REDO_1abcdef9"
serial0.fileType = "file"
serial0.fileName = "serial.txt"
"""

    def test_require_disposable_disk_and_hostonly_connection(self):
        validate_vmx(self.profile)
        for invalid in (
            self.profile.replace("independent-nonpersistent", "persistent"),
            self.profile.replace("hostonly", "bridged"),
            self.profile.replace("serial.txt", "outside.log"),
            self.profile + 'scsi0:1.fileName = "outside.vmdk"\n',
            self.profile + 'ethernet1.present = "TRUE"\n',
            self.profile + 'sata0:0.mode = "independent-nonpersistent"\n',
        ):
            with self.assertRaises(ValueError):
                validate_vmx(invalid)

    def test_serial_status_is_tied_to_one_boot_and_excludes_unrelated_text(self):
        boot = "4353d6e0-5596-44d6-a3b9-204db630b678"
        row = f"SOCQA {boot} recovery 2026-12-29T04:48:13Z PASS stage=final-isolation"
        self.assertEqual(
            parse_console(
                "not a witness\n" + row + "\n" + row.replace("4353", "3453"),
                boot,
                "recovery",
            ),
            [row],
        )
        self.assertEqual(parse_console(row, boot, "isolation"), [])
