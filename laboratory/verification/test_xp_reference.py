"""Offline XP reference checks using a miniature group, never a real agent directory."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools import windows
from . import xp_reference


class XPReference(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.source = self.root / windows.XP_GROUP
        self.dest = self.root / "package"
        self.installed = self.root / "installed-default"
        parts = {"ar.conf": b"first\nsecond\n", "agent.conf": b"example\n"}
        parts.update({f"item-{i}.txt": f"row {i}\n".encode("ascii") for i in range(21)})
        self.raw = b"#default\n" + b"".join(
            f"!{len(body)} {name}\n".encode("ascii") + body for name, body in parts.items()
        )
        self.source.write_bytes(self.raw)
        parts["merged.mg"] = self.raw
        self.expected = {name: body.replace(b"\n", b"\r\n") for name, body in parts.items()}
        self.installed.mkdir()
        for name, body in self.expected.items():
            (self.installed / name).write_bytes(body)

    def pin(self):
        # Keep the real parser and its hash check. Change only the expected digest for this test.
        self.enterContext(patch.object(windows, "XP_GROUP_SHA256", hashlib.sha256(self.raw).hexdigest()))

    def cli(self, expected, *args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = xp_reference.main([str(arg) for arg in args])
        self.assertEqual(code, expected)
        if expected == 0:
            self.assertEqual(out.getvalue(), f"XP {args[0]} PASS files=24\n")
            self.assertEqual(err.getvalue(), "")
        else:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())
            self.assertNotIn(str(self.root), err.getvalue())

    def test_untrusted_source_with_real_release_pin(self):
        self.cli(1, "prepare", self.source, self.dest)
        self.assertFalse(self.dest.exists())
        self.cli(1, "check", self.source, self.installed)

    def test_changed_source_same_length(self):
        self.pin()
        self.source.write_bytes(self.raw.replace(b"example", b"changed"))
        self.cli(1, "prepare", self.source, self.dest)
        self.assertFalse(self.dest.exists())

    def test_prepare_exact_names_bytes_and_no_overwrite(self):
        self.pin()
        self.cli(0, "prepare", self.source, self.dest)
        self.assertEqual(self.source.read_bytes(), self.raw)
        self.assertEqual({p.name: p.read_bytes() for p in self.dest.iterdir()},
                         {"group-" + name: body for name, body in self.expected.items()})
        self.cli(1, "check", self.source, self.dest)
        sentinel = self.dest / "group-agent.conf"
        sentinel.write_bytes(b"keep")
        self.cli(1, "prepare", self.source, self.dest)
        self.assertEqual(sentinel.read_bytes(), b"keep")
        empty = self.root / "empty"
        empty.mkdir()
        self.cli(1, "prepare", self.source, empty)
        self.assertFalse(list(empty.iterdir()))

    def test_prepare_outside_project_only(self):
        self.pin()
        project = self.root / "project"
        project.mkdir()
        with patch.object(xp_reference, "ROOT", project):
            self.cli(1, "prepare", self.source, project / "new")
        self.assertFalse(list(project.iterdir()))

    def test_check_is_read_only_and_requires_exact_contents(self):
        self.pin()

        def snapshot():
            return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.installed.iterdir()}

        def verify(code):
            before = snapshot()
            self.cli(code, "check", self.source, self.installed)
            self.assertEqual(snapshot(), before)

        verify(0)
        extra = self.installed / "extra.txt"
        extra.write_bytes(b"extra")
        verify(1)
        extra.unlink()
        for name in ("agent.conf", "merged.mg"):
            part = self.installed / name
            part.unlink()
            verify(1)
            part.write_bytes(self.expected[name].replace(b"\r\n", b"\n"))
            verify(1)
            part.write_bytes(self.expected[name].replace(b"example", b"changed"))
            verify(1)
            part.write_bytes(self.expected[name])

    def test_hard_linked_inputs(self):
        self.pin()
        alias = self.root / "alias"
        alias.hardlink_to(self.source)
        self.cli(1, "prepare", self.source, self.dest)
        alias.unlink()
        alias.hardlink_to(self.installed / "ar.conf")
        self.cli(1, "check", self.source, self.installed)

    def test_reparse_points_without_link_privileges(self):
        self.pin()
        original = Path.lstat
        for link in (self.root, self.source, self.installed, self.installed / "ar.conf"):
            def linked(path):
                if path == link:
                    return SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
                return original(path)

            with self.subTest(link=link.name), patch.object(Path, "lstat", linked):
                self.cli(1, "check", self.source, self.installed)

    def test_symbolic_links(self):
        self.pin()
        alias = self.root / "alias"
        try:
            alias.symlink_to(self.source)
        except OSError:
            self.skipTest("Local account cannot create symbolic links")
        self.cli(1, "prepare", alias, self.dest)
        part = self.installed / "agent.conf"
        outside = self.root / "copy"
        outside.write_bytes(part.read_bytes())
        part.unlink()
        part.symlink_to(outside)
        self.cli(1, "check", self.source, self.installed)

    def test_syntax_errors(self):
        for args in ((), ("other", "a", "b"), ("prepare", "a"), ("check", "a", "b", "c")):
            with self.subTest(args=args):
                self.cli(2, *args)


if __name__ == "__main__":
    unittest.main()
