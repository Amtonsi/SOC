"""Offline BENCH-006 checks with generated data and no connections."""

import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from laboratory.verification import check_run, performance, repeat_exports as repeat


IP = "10.77.40.59"
URL = "https://" + IP
SITE = dict(profile="standard", admin_ip=IP, expected_eps=20, raw_days=1, retention_days=1)


def csv_bytes(marker, count=1200):
    return b'\xef\xbb\xbf"Subject";"Value"\r\n' + (f'"{marker}";"A;B"\r\n' * count).encode()


def trial(folder):
    """Make a complete, synthetic input for the real metrics.build and CSV parser."""
    def stamp(seconds):
        start = datetime(2025, 1, 1, tzinfo=timezone.utc)
        return (start + timedelta(seconds=seconds)).isoformat()

    def lines(name, rows):
        with (folder / name).open("x", encoding="ascii") as out:
            for row in rows:
                print(json.dumps(row), file=out)

    save = repeat.standard.save
    save(folder, "run.json", dict(
        version="0.1.6", site=SITE, minutes=10, synthetic=True, release_sha256=repeat.standard.RELEASE,
        clock=[0, 0], clock_end=[0, 0], issues=[], observer=0, state="INPUT_COMPLETE",
    ))
    save(folder, "client.json", dict(
        start=stamp(0), end=stamp(600), minutes=10, total=12000, seconds=600,
        measured_eps=20, p95_http_ms=10,
    ))
    save(folder, "boots.json", dict(before="1" * 32, after="2" * 32))
    lines("resources.jsonl", (
        dict(at=stamp(t), interval_s=10, containers=11, vcpu=6, MemTotal=12000,
             MemAvailable=5000, cpu_percent=25, disk_free_mib=30000, data_mib=2000,
             working_set_mib=4000, win_free_mib=5000, win_disk_free_mib=20000)
        for t in range(0, 601, 10)
    ))
    minutes, indexed = [], []
    ack = dict(p50=30, p95=40, p99=50, max=60)
    for i in range(10):
        label = f"load-{i:010x}"
        digest = hashlib.sha256(label.encode()).hexdigest()
        minutes.append(dict(
            minute=i + 1, subject=label, first_frame=stamp(i * 60), synthetic=True,
            sent=1200, accepted=1200, exported=1200, dashboard=1200, key_rejected=403,
            after_logout=401, http_ms=[10] * 60, jitter_ms=[0] * 60,
            export_sha256=hashlib.sha256(csv_bytes(label)).hexdigest(),
        ))
        indexed.append(dict(
            subject=label, received=1200, indexed=1200, raw=1200, found=1200, uids=1200,
            id_sha256=digest, index_id_sha256=digest, ok=True, ack_ms=ack,
        ))
    lines("minutes.jsonl", minutes)
    index = dict(status="PASS", outside_scope=0, series=indexed,
                 total=dict(received=12000, id_sha256="f" * 64, ack_ms=ack))
    result = repeat.standard.finish_series(minutes, index, 10)
    for i, phase in enumerate(("final", "after-reboot")):
        save(folder, f"index-{phase}.json", dict(index, finished=stamp(606 + i * 120)))
        save(folder, f"result-{phase}.json", dict(result, issues=[]))


class Response:
    def __init__(self, code=200, data=None, content=b""):
        self.status_code, self.data, self.content = code, data, content

    def json(self):
        return self.data


class FakeLab:
    def __init__(self):
        self.calls = []
        self.csv = csv_bytes
        self.total = 1200
        self.after = 401
        self.assets = repeat.ASSETS
        self.version = "0.1.6"

    def client(self):
        return contextlib.nullcontext(self)

    def enter(self, client, credentials):
        return dict(role="admin", version=self.version)

    def get(self, path, params=None):
        self.calls.append((path, params))
        if path == "/api/options":
            return Response(data=dict(assets=[dict(id=i, site=s, zone=z) for i, s, z in self.assets]))
        if path == "/api/dashboard":
            return Response(data=dict(counts=dict(events=self.total)))
        if path == "/api/export/event/csv":
            return Response(content=self.csv(params["q"]))
        if path == "/api/me":
            return Response(self.after)
        raise AssertionError("Unexpected GET")

    def post(self, path):
        if path != "/api/logout":
            raise AssertionError("Unexpected POST")
        self.calls.append((path, None))
        return Response()


class RepeatExports(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        trial(self.folder)
        self.summary = self.folder / "metrics.json"
        self.result = self.folder / "repeat-exports.json"
        self.ca = self.folder / "test-ca.pem"
        self.ca.touch()
        self.lab = FakeLab()
        self.ssh = self.enterContext(patch.object(repeat.standard, "session"))
        self.preflight = self.enterContext(patch.object(repeat.standard, "preflight", return_value=SITE))
        self.portal = self.enterContext(patch.object(repeat, "portal", return_value=self.lab))
        self.prompt = self.enterContext(patch.object(repeat, "getpass", return_value=object()))
        self.args = [
            "--isolated-qa", "--ip", IP, "--hostname", "soc59", "--ca", str(self.ca),
            "--identity", "mock-identity", "--host-keys", "mock-hosts", "--output", str(self.folder),
            "--admin", "mock-operator",
        ]

    def check_cli(self, expected):
        text = io.StringIO()
        with contextlib.redirect_stdout(text), contextlib.redirect_stderr(text):
            code = repeat.main(self.args)
        self.assertEqual(code, expected, text.getvalue())
        return text.getvalue()

    def test_complete_and_append_only(self):
        self.check_cli(0)
        self.portal.assert_called_once_with(URL, self.ca, self.folder)
        self.preflight.assert_called_once_with(self.ssh.return_value.__enter__.return_value, "soc59", URL, 10)
        self.assertEqual(json.loads(self.summary.read_bytes()), repeat.metrics.build(self.folder))
        original = self.result.read_bytes()
        report = json.loads(original)
        self.assertEqual(set(report), {"status", "start", "end", "synthetic", "release", "events",
                                      "identical", "after_logout", "series"})
        self.assertEqual((report["status"], report["events"], report["identical"]), ("PASS", 12000, 10))
        self.assertTrue(report["synthetic"])
        self.assertEqual(report["after_logout"], 401)
        self.assertEqual(report["release"], repeat.standard.RELEASE)
        self.assertEqual(len(report["series"]), 10)
        self.assertEqual(len(self.lab.calls), 23)
        for i, row in enumerate(report["series"]):
            marker = f"load-{i:010x}"
            query = dict(asset="qa-out", section="reports", source="json", q=marker, synthetic=True, hours=24)
            self.assertEqual(self.lab.calls[1 + i * 2:3 + i * 2],
                             [("/api/dashboard", query), ("/api/export/event/csv", query)])
            self.assertEqual(row, dict(minute=i + 1, events=1200, exported=1200, identical=True,
                                       sha256=hashlib.sha256(csv_bytes(marker)).hexdigest()))
        self.assertNotIn(b"mock-operator", original)
        self.assertNotIn(b"load-", original)
        projected = performance.extract(lambda name: (self.folder / name).read_bytes(), report["release"])
        self.assertEqual([m["repeat_exported"] for m in projected["minutes"]], [1200] * 10)
        self.assertEqual(check_run.check(self.folder), (
            "SERIES PASS files=6 minutes=10 frames=600 events=12000 "
            "csv=10 repeated_events=12000 eps=20.000 samples=61"
        ))
        self.check_cli(2)
        self.assertEqual(self.result.read_bytes(), original)
        self.ssh.assert_called_once()

    def test_byte_difference_is_recorded_as_failure(self):
        self.lab.csv = lambda s: csv_bytes(s).replace(b"A;B", b"A;C", 1) if s.endswith("00") else csv_bytes(s)
        self.check_cli(1)
        report = json.loads(self.result.read_bytes())
        self.assertEqual((report["status"], report["identical"]), ("FAIL", 9))
        self.assertFalse(report["series"][0]["identical"])

    def test_wrong_duration_or_release_stops_before_measurement_and_network(self):
        path = self.folder / "run.json"
        original = json.loads(path.read_bytes())
        with patch.object(repeat.metrics, "build") as build:
            for field, value in (
                ("minutes", 3), ("minutes", 9), ("minutes", 11), ("minutes", 120),
                ("minutes", 10.0), ("release_sha256", "0" * 64), ("synthetic", False),
            ):
                with self.subTest(field=field, value=value):
                    path.write_bytes(json.dumps({**original, field: value}).encode())
                    self.check_cli(2)
            build.assert_not_called()
        self.ssh.assert_not_called()
        self.portal.assert_not_called()
        self.prompt.assert_not_called()
        self.assertFalse(self.summary.exists())
        self.assertFalse(self.result.exists())

    def test_mismatches_stop_before_network(self):
        self.args[2] = "10.77.40.60"
        self.check_cli(2)
        self.args[2] = IP
        self.summary.write_bytes(b"{}")
        self.check_cli(2)
        self.assertEqual(self.summary.read_bytes(), b"{}")
        self.ssh.assert_not_called()
        self.portal.assert_not_called()
        self.prompt.assert_not_called()

    def test_changed_server_does_not_receive_login(self):
        self.preflight.return_value = dict(SITE, raw_days=2)
        self.check_cli(2)
        self.portal.assert_not_called()
        self.prompt.assert_not_called()

    def test_requires_explicit_isolated_run_and_ca(self):
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            repeat.main(self.args[1:])
        self.ca.unlink()
        self.check_cli(2)
        self.ssh.assert_not_called()
        self.prompt.assert_not_called()

    def test_redirect_is_never_a_successful_export(self):
        with self.assertRaises(repeat.CheckError):
            repeat.checked(Response(302))

    def test_failed_check_closes_session_and_preserves_metrics(self):
        existing = json.dumps(repeat.metrics.build(self.folder)).encode("ascii")
        self.summary.write_bytes(existing)
        for key, value in (
            ("version", "0.1.5"), ("assets", set()), ("total", 1199), ("after", 200),
            ("csv", lambda marker: csv_bytes(marker, 1199)),
            ("csv", lambda marker: csv_bytes("foreign")),
            ("csv", lambda marker: csv_bytes("load-0000000000 load-0000000001")),
        ):
            with self.subTest(key=key):
                fake = FakeLab()
                setattr(fake, key, value)
                self.portal.return_value = fake
                self.check_cli(2)
                self.assertEqual(fake.calls[-2:], [("/api/logout", None), ("/api/me", None)])
                self.assertFalse(self.result.exists())
                self.assertEqual(self.summary.read_bytes(), existing)

    def test_no_server_error_body_is_printed(self):
        self.portal.side_effect = RuntimeError("hidden reply")
        self.assertNotIn("hidden reply", self.check_cli(2))


if __name__ == "__main__":
    unittest.main()
