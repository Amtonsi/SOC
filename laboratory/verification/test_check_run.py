"""Offline tests with six temporary, fully synthetic trial records."""

import contextlib
from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from . import check_run


def trial(folder, duration=10):
    def stamp(t):
        return (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=t)).isoformat()

    def save(name, value):
        content = "\n".join(map(json.dumps, value)) if name.endswith(".jsonl") else json.dumps(value)
        (folder / name).write_bytes(content.encode())

    scheduled_seconds, events = duration * 60, duration * 1200
    seconds = scheduled_seconds + 0.030
    observations = range(0, scheduled_seconds + 1, 10)
    minutes, indexed, repeated = [], [], []
    ack = dict(p50=10, p95=20, p99=30, max=40)
    for m in range(1, duration + 1):
        marker = f"load-{m:010x}"
        digest = hashlib.sha256(marker.encode()).hexdigest()
        minutes.append(dict(minute=m, subject=marker, synthetic=True, export_sha256=digest, http_ms=[7] * 60,
                            sent=1200, accepted=1200, dashboard=1200, exported=1200))
        indexed.append(dict(subject=marker, ok=True, id_sha256=digest, index_id_sha256=digest, ack_ms=ack,
                            received=1200, indexed=1200, found=1200, raw=1200, uids=1200))
        repeated.append(dict(minute=m, events=1200, exported=1200, identical=True, sha256=digest))
    save("minutes.jsonl", minutes)
    save("resources.jsonl", [
        dict(at=stamp(t), interval_s=10, cpu_percent=25, containers=11, vcpu=6,
             MemAvailable=5000, working_set_mib=4000, data_mib=2000)
        for t in observations
    ])
    common = dict(status="PASS", release=check_run.RELEASE, synthetic=True)
    total = dict(received=events, ack_ms=ack, id_sha256="a" * 64)
    for name, delay in (("index-final.json", 6), ("index-after-reboot.json", 100)):
        save(name, dict(status="PASS", outside_scope=0, total=total, series=indexed,
                        finished=stamp(scheduled_seconds + delay)))
    save("repeat-exports.json", dict(**common, events=events, identical=duration,
                                     after_logout=401, series=repeated))
    save("metrics.json", dict(
        **common, start=stamp(0), minutes=duration, frames=duration * 60,
        seconds=seconds, measured_eps=round(events / seconds, 3),
        before="1" * 32, after="2" * 32, identical_after_boot=True, id_sha256=total["id_sha256"],
        counts=dict.fromkeys(check_run.performance.COUNTS, events), index_ack_ms=ack,
        http_ms=dict.fromkeys(("p50", "p95", "p99", "max"), 7),
        resource=dict(samples=len(observations), seconds=len(observations) * 10,
                      cpu_average=25, cpu_p95=25, cpu_peak=25,
                      ram_floor_mib=5000, containers_peak_mib=4000, data_initial_mib=2000,
                      data_final_mib=2000, data_delta_mib=0),
    ))


class CheckRun(unittest.TestCase):
    def setUp(self):
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        trial(self.folder)

    def cli(self, expected=1, args=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = check_run.main([str(self.folder)] if args is None else args)
        self.assertEqual(code, expected, (out.getvalue(), err.getvalue()))
        self.assertEqual((out if expected else err).getvalue(), "")
        text = (err if expected else out).getvalue()
        self.assertNotIn(str(self.folder), text)
        self.assertNotIn("PRIVATE", text)
        if expected == 1:
            self.assertTrue(text.startswith("SERIES FAIL "))
        return text

    def test_read_only_exactly_six_files(self):
        (self.folder / "run.json").write_bytes(b"PRIVATE")
        opened = []
        original = Path.open

        def record(path, mode="r", **kwargs):
            self.assertEqual(mode, "rb")
            opened.append(path)
            return original(path, mode, **kwargs)

        with patch.object(Path, "open", record):
            self.assertEqual(self.cli(0), "SERIES PASS files=6 minutes=10 frames=600 events=12000 "
                             "csv=10 repeated_events=12000 eps=19.999 samples=61\n")
        self.assertCountEqual(opened, [self.folder / name for name in check_run.performance.SOURCES])

    def test_current_release_rejects_otherwise_consistent_wrong_durations(self):
        for duration in (3, 9, 11, 120):
            with self.subTest(minutes=duration):
                trial(self.folder, duration)
                self.cli()

    def test_each_input_required(self):
        for name in check_run.performance.SOURCES:
            with self.subTest(name=name):
                path = self.folder / name
                raw = path.read_bytes()
                path.unlink()
                self.cli()
                path.write_bytes(raw)

    def test_source_disagreement(self):
        for name, key, value in (
            ("metrics.json", "release", "0" * 64), ("metrics.json", "after", "1" * 32),
            ("metrics.json", "measured_eps", 19.998), ("metrics.json", "frames", 599),
            ("metrics.json", "minutes", 10.0), ("repeat-exports.json", "release", "0" * 64),
            ("repeat-exports.json", "identical", 9), ("repeat-exports.json", "events", 11999),
            ("repeat-exports.json", "after_logout", 200), ("repeat-exports.json", "status", "FAIL"),
            ("index-final.json", "outside_scope", 1),
        ):
            with self.subTest(name=name, key=key):
                path = self.folder / name
                raw = path.read_bytes()
                path.write_bytes(json.dumps({**json.loads(raw), key: value}).encode())
                self.cli()
                path.write_bytes(raw)

    def test_swapped_or_changed_indexes(self):
        before, after = (self.folder / name for name in ("index-final.json", "index-after-reboot.json"))
        a, b = before.read_bytes(), after.read_bytes()
        before.write_bytes(b)
        after.write_bytes(a)
        self.cli()
        before.write_bytes(a)
        changed = json.loads(b)
        changed["series"][0]["ack_ms"]["p50"] = 9
        after.write_bytes(json.dumps(changed).encode())
        self.cli()

    def test_invalid_or_ambiguous_json_is_not_echoed(self):
        path = self.folder / "metrics.json"
        raw = path.read_bytes()
        for content in (b"PRIVATE", b"[]", b'{"status":"PRIVATE",' + raw[1:], b'{"PRIVATE":NaN,' + raw[1:]):
            path.write_bytes(content)
            self.cli()
        path.write_bytes(raw)
        path = self.folder / "resources.jsonl"
        path.write_bytes(b'{"at":"PRIVATE",' + path.read_bytes()[1:])
        self.cli()

    def test_hard_link(self):
        path = self.folder / "metrics.json"
        os.link(path, self.folder / "other")
        self.cli()

    def test_linked_parent_or_file(self):
        original = Path.lstat
        for link in (self.folder.parent, self.folder, self.folder / "metrics.json"):
            def linked(path):
                if path == link:
                    return SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT)
                return original(path)

            with self.subTest(link=link.name), patch.object(Path, "lstat", linked):
                self.cli()

    def test_unc_and_bad_arguments_are_rejected_before_reading(self):
        with patch.object(Path, "lstat", side_effect=AssertionError("unexpected filesystem access")):
            self.cli(args=[r"\\PRIVATE\share"])
            self.cli(2, ["PRIVATE", "other"])
            self.cli(2, [])
            self.cli(0, ["--help"])


if __name__ == "__main__":
    unittest.main()
