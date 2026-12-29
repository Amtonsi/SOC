"""XP SP2 cannot reliably replace the stock files on first synchronization."""

import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import windows


def merged(items):
    return b"#default\n" + b"".join(f"!{len(body)} {name}\n".encode("ascii") + body for name, body in items)


FILES = [
    ("ar.conf", b"first\n"),
    ("agent.conf", b"<agent_config>\n</agent_config>\n"),
    ("win_audit_rcl.txt", b"not an action\n"),
]


class StockGroup(unittest.TestCase):
    def test_only_pinned_published_group_may_leave_manager(self):
        content = merged(FILES)
        with self.assertRaises(ValueError):
            windows.xp_files(content)
        with patch.object(windows, "XP_GROUP_SHA256", hashlib.sha256(content).hexdigest()):
            files = windows.xp_files(content)
            self.assertEqual(list(files), [k for k, _ in FILES] + ["merged.mg"])
            for name, body in FILES:
                self.assertEqual(files[name], body.replace(b"\n", b"\r\n"))
            self.assertEqual(files["merged.mg"], content.replace(b"\n", b"\r\n"))
            with self.assertRaises(ValueError):
                windows.xp_files(content[:-1] + b"Z")

    def test_untrusted_names_duplicates_and_truncation_never_become_commands(self):
        for content in (
            merged(FILES + [("../extra.txt", b"anything")]),
            merged(FILES + [("a&pause.txt", b"")]),
            merged(FILES + [("tool.cmd", b"not allowed")]),
            merged(FILES + [("WIN_AUDIT_RCL.txt", b"duplicate")]),
            merged(FILES[:-2]),
            merged(FILES)[:-1],
            merged(FILES).replace(b"#default", b"#another"),
            merged(FILES).replace(b"first", b"fi\x00st"),
        ):
            with (
                self.subTest(content=content),
                patch.object(windows, "XP_GROUP_SHA256", hashlib.sha256(content).hexdigest()),
                self.assertRaises(ValueError),
            ):
                windows.xp_files(content)

    def test_install_seed_checks_all_inputs_and_writes_marker_last(self):
        data = merged(FILES)
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(windows, "XP_GROUP_SHA256", hashlib.sha256(data).hexdigest()),
        ):
            d = Path(td)
            p = d / "group"
            p.write_bytes(data)
            dest = d / "kit"
            dest.mkdir()
            script = windows.xp_install(p, dest)
            self.assertIn(r'if not exist "%SRC%group-merged.mg" exit /b 37', script)
            self.assertLess(script.rindex("exit /b 37"), script.index("copy /y /b"))
            self.assertIn(r'"%DEST%\shared\merged.mg"', script.splitlines()[-1])
            self.assertEqual(
                (dest / "group-agent.conf").read_bytes(), b"<agent_config>\r\n</agent_config>\r\n"
            )
            self.assertEqual((dest / "group-merged.mg").read_bytes(), data.replace(b"\n", b"\r\n"))
            self.assertNotIn("remote_conf", script)
            self.assertNotIn("net start", script)

    def test_missing_media_is_explicit_and_tampered_media_fails(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            self.assertIn("WARNING", windows.xp_install(None, d))
            f = d / "changed"
            f.write_bytes(b"private\n")
            with self.assertRaises(ValueError):
                windows.xp_install(f, d)
            self.assertEqual(list(d.iterdir()), [f])

    def test_cache_rejects_private_manager_group_and_retires_only_its_own_seed(self):
        from ops import provision

        data = merged(FILES)
        approved = hashlib.sha256(data).hexdigest()
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(windows, "XP_GROUP_SHA256", approved),
            patch.object(provision, "XP_GROUP_SHA256", approved),
            patch.object(provision, "HOME", Path(td)),
            patch.object(provision, "save", side_effect=lambda p, b, m: p.write_bytes(b)),
            patch("builtins.print"),
        ):
            d = Path(td).resolve()
            src = d / "wetc/shared/default/merged.mg"
            src.parent.mkdir(parents=True)
            target = d / "agent-media" / windows.XP_GROUP
            target.parent.mkdir()
            config = {"data": str(d)}
            self.assertFalse(provision.xp_group(config))
            self.assertFalse(target.exists())
            src.write_bytes(data)
            self.assertTrue(provision.xp_group(config))
            self.assertEqual(target.read_bytes(), data)
            src.write_bytes(data + b"!7 custom.txt\nprivate")
            self.assertFalse(provision.xp_group(config))
            self.assertFalse(target.exists())
            target.write_bytes(b"custom")
            self.assertFalse(provision.xp_group(config))
            self.assertEqual(target.read_bytes(), b"custom")
