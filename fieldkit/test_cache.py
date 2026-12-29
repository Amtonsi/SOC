"""Verification of local DNF repository selection without modifying systemd."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from fieldkit.offline_cache import audit, unit


class LocalCache(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.file = self.root / "host/repodata/repomd.xml"
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(b"local")
        self.sums = self.root / "SHA256SUMS"
        digest = hashlib.sha256(b"local").hexdigest()
        self.sums.write_bytes(
            (digest + "  host/repodata/repomd.xml\n" + digest + "  wheels/unused.whl\n").encode()
        )
        self.pin = hashlib.sha256(self.sums.read_bytes()).hexdigest()

    def check(self):
        return audit(self.root, "host/", self.pin, 1)

    def test_partial_media_checks_only_host_payload_but_pins_the_full_manifest(self):
        self.assertEqual(len(self.check().splitlines()), 2)
        self.sums.write_bytes(self.sums.read_bytes().splitlines()[0] + b"\n")
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_metadata_and_extra_repo_files_are_rejected(self):
        self.file.write_bytes(b"x")
        with self.assertRaises(ValueError):
            self.check()
        self.file.write_bytes(b"local")
        (self.file.parent / "unlisted").write_bytes(b"x")
        with self.assertRaises(ValueError):
            self.check()

    def test_server_dropin_is_version_independent_but_accepts_the_managed_prior_unit(self):
        from fieldkit.offline_cache import managed_unit

        data = unit("server")
        self.assertTrue(data.startswith(b"# SOC / local cache server"))
        self.assertTrue(managed_unit("server", data))
        old = data.replace(b"# SOC /", b"# SOC 0.1.5 /")
        self.assertTrue(managed_unit("server", old))
        self.assertFalse(managed_unit("server", old.replace(b"gpgcheck=1", b"gpgcheck=0")))
        self.assertFalse(managed_unit("server", unit("console")))

    def test_dnf_is_limited_to_a_local_cache_with_package_signature_checks(self):
        for k in ("server", "console"):
            data = unit(k).decode()
            self.assertIn("ExecStartPre=/usr/bin/sha256sum ", data)
            self.assertIn("--disablerepo=*", data)
            self.assertIn("file:///opt/", data)
            self.assertIn(".gpgcheck=1", data)
            self.assertIn(" makecache", data)
            self.assertNotIn("http:", data)
            self.assertNotIn(" --nogpgcheck", data)
