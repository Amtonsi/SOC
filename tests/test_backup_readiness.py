"""Exercise the cold-copy boundary before a worker image has been replaced."""

import contextlib
import datetime as dt
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from ops import checks, snapshot


class BackupReadiness(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        data, home, self.out = base / "data", base / "home", base / "out"
        self.status = data / "status"
        self.status.mkdir(parents=True)
        (home / "config").mkdir(parents=True)
        self.out.mkdir()
        self.site = {"sources": ["zabbix"], "data": str(data)}
        (home / "config/site.json").write_text(json.dumps(self.site), encoding="utf8")
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        for name, value in {"HOME": home, "CFG": home / "config"}.items():
            stack.enter_context(patch.object(snapshot, name, value))
        for name, value in (
            ("dc", ""),
            ("audit", None),
            ("save", None),
            ("directory_ok", True),
            ("fingerprints", {}),
            ("private", None),
            ("run", "128 data"),
        ):
            stack.enter_context(patch.object(snapshot, name, return_value=value))
        # The host installer syncs a read-only descriptor on Linux. The test also runs on Windows.
        stack.enter_context(patch.object(snapshot.os, "fsync"))
        # Model the destination volume independently from the isolated runner's 64 MiB /tmp.
        # du above reports 128 bytes. Exercise the exact reserve boundary on the successful path.
        fs = stack.enter_context(patch.object(snapshot, "shutil", wraps=snapshot.shutil))
        self.volume = SimpleNamespace(free=128 + 256 * 2**20)
        fs.disk_usage.return_value = self.volume
        services = {name: {"State": "running"} for name in checks.SERVICES}
        stack.enter_context(patch.object(checks, "running", return_value=services))
        stack.enter_context(patch.object(checks.time, "monotonic", side_effect=[0, 361] * 6))
        self.jobs = {
            key: {"ok": True}
            for key in (
                "watchdog",
                "indexer",
                "registry",
                "publication",
                "agents",
                "archives",
                "zabbix",
            )
        }

    def report(self):
        at = (dt.datetime.now(dt.UTC) + dt.timedelta(seconds=5)).isoformat()
        for name in ("worker", "syslog"):
            doc = {"at": at, "checks": self.jobs}
            (self.status / (name + ".json")).write_text(json.dumps(doc), encoding="utf8")

    def copy_before_update(self, version):
        prior = {
            "version": version,
            "image": "soc/platform:" + version,
            "config": self.site,
            "files": {},
            "deployment": "src",
        }
        self.report()
        return snapshot.backup(self.out, prior, auto=True)

    def test_015_cold_backup_precedes_the_first_netbios_worker(self):
        self.assertTrue(self.copy_before_update("0.1.5").is_file())

    def test_one_byte_short_of_the_reserve_does_not_stop_services(self):
        self.volume.free -= 1
        with self.assertRaisesRegex(ValueError, "Недостаточно места для резервирования"):
            self.copy_before_update("0.1.5")
        snapshot.dc.assert_not_called()
        self.assertEqual(list(self.out.iterdir()), [])

    def test_older_worker_still_requires_existing_jobs(self):
        del self.jobs["indexer"]
        with self.assertRaisesRegex(RuntimeError, "indexer"):
            self.copy_before_update("0.1.5")

    def test_reported_failure_is_never_ignored_even_on_prior_version(self):
        self.jobs["netbios"] = {"ok": False}
        with self.assertRaisesRegex(RuntimeError, "netbios"):
            self.copy_before_update("0.1.5")

    def test_current_version_requires_netbios_even_with_old_site_parameters(self):
        with self.assertRaisesRegex(RuntimeError, "netbios"):
            self.copy_before_update("0.1.6")
        with self.assertRaisesRegex(RuntimeError, "netbios"):
            checks.readiness(self.site, wait=0)
        self.jobs["netbios"] = {"ok": True}
        self.report()
        self.assertEqual(set(checks.readiness(self.site, wait=0)), set(checks.SERVICES))
