"""Regression tests for successive reproducible releases unpacked into the same directory."""

import hashlib
import io
import os
import tarfile
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from ops import common


class PlatformImage(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        for name in (
            "Dockerfile",
            "VERSION",
            "requirements.lock",
            "tools/__init__.py",
            "tools/windows.py",
            "manifests/windows-agents.json",
            "manifests/linux-agents.json",
            "agents/linux/personal.sh",
            "agents/windows/tool.ps1",
            "soc/api.py",
            "soc/static/app.js",
            "build/wheels/test.whl",
        ):
            self.write(name, name.encode("ascii"))

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        os.utime(path, (0, 0))
        return path

    def test_build_inputs_keep_posix_order_on_every_host(self):
        from pathlib import PurePosixPath

        from ops.platform_image import payload

        self.write("soc/Zulu.py", b"case")
        self.write("soc/api/sub.py", b"path")
        names = list(payload(self.root))
        self.assertEqual(names, sorted(names, key=PurePosixPath))

    def test_build_stream_uses_changed_bytes_even_with_same_mtime_and_size(self):
        from ops.platform_image import build_archive, payload

        self.write("settings/private.txt", b"do not copy")
        self.write("build/wheels/unrelated.txt", b"ignored")
        self.write("soc/__pycache__/cached.pyc", b"ignored")
        self.write("tools/not_used.py", b"ignored")
        for version in (b"0.1.5\n", b"0.1.6\n"):
            self.write("VERSION", version)
            self.write("soc/api.py", version)
            wanted = payload(self.root)
            self.assertEqual(wanted["VERSION"], hashlib.sha256(version).hexdigest())
            buf = io.BytesIO()
            build_archive(buf, self.root, wanted)
            buf.seek(0)
            with tarfile.open(fileobj=buf, mode="r:") as stream:
                self.assertEqual(
                    set(stream.getnames()),
                    set(wanted) | {"Dockerfile", "build/wheels", "build/wheels/test.whl"},
                )
                self.assertEqual(stream.extractfile("VERSION").read(), version)
                self.assertEqual(stream.extractfile("soc/api.py").read(), version)
                self.assertNotIn("tools/not_used.py", wanted)
                self.assertFalse(any("__pycache__" in name for name in wanted))
        self.write("VERSION", b"0.1.4\n")
        with self.assertRaisesRegex(ValueError, "VERSION"):
            build_archive(io.BytesIO(), self.root, wanted)

    def test_content_check_rejects_stale_missing_extra_and_duplicate_files(self):
        from ops.platform_image import verify_archive

        def compare(entries):
            b = io.BytesIO()
            with tarfile.open(fileobj=b, mode="w") as t:
                for name, data in entries:
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    t.addfile(item, io.BytesIO(data))
            b.seek(0)
            verify_archive(b, {"VERSION": hashlib.sha256(b"0.1.6\n").hexdigest()})

        version = ("./VERSION", b"0.1.6\n")
        compare([version])
        for sample in ([("./VERSION", b"0.1.5\n")], [], [version, version], [version, ("unexpected", b"x")]):
            with self.subTest(rows=len(sample)), self.assertRaises(ValueError):
                compare(sample)

    def test_cached_image_is_checked_before_install_and_every_app_after_start(self):
        from ops import platform_image

        with (
            patch.object(common, "ROOT", self.root),
            patch("tools.images.main"),
            patch("tools.images.image_id", return_value="sha256:" + "1" * 64),
            patch.object(platform_image, "verify_image", side_effect=ValueError("VERSION")) as verify,
        ):
            with self.assertRaisesRegex(ValueError, "VERSION"):
                common.build(offline=True)
            verify.assert_called_once()
        services = {"soc": "1" * 12, "worker": "2" * 12, "receiver": "3" * 12}
        rows = {service: dict(ID=value) for service, value in services.items()}
        with patch.object(platform_image, "verify_container") as verify:
            platform_image.verify_active(self.root, rows)
            self.assertEqual({x.args[0] for x in verify.call_args_list}, set(services.values()))
            del rows["receiver"]
            with self.assertRaises(ValueError):
                platform_image.verify_active(self.root, rows)
