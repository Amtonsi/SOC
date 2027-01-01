#!/usr/bin/env bash
set -euo pipefail
d=$(mktemp -d /run/soc-ready.XXXXXX)
test "$(readlink -f "$d")" = "$d"
test "$(stat -f -c %T /run)" = tmpfs
cd "$d"
mkdir fieldkit
touch fieldkit/__init__.py
cat >fieldkit/agent_ready.py <<'END_ARM_TEST'
"""Read-only Linux preflight after Wazuh Agent installation or reload. No network requests."""

import argparse
import json
import os
import re
import stat
import time
from pathlib import Path

ROOT = Path("/var/ossec")
LIMIT = 4 * 1024 * 1024


def tail(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        file = os.fstat(stream.fileno())
        if not stat.S_ISREG(file.st_mode):
            raise ValueError("regular file required")
        offset = max(0, file.st_size - limit)
        stream.seek(offset)
        data = stream.read(limit)
        if offset:
            data = data.partition(b"\n")[2]
        return data.decode("utf-8", "replace")


def observed(log, pid):
    """A ready line from an earlier process must not carry over to a new PID."""
    alive = baseline = realtime = False
    for line in log.splitlines():
        match = re.fullmatch(r"\d{4}/\d\d/\d\d \d\d:\d\d:\d\d wazuh-syscheckd: INFO: (.+)", line)
        if not match:
            continue
        msg = match.group(1)
        start = re.fullmatch(r"Started \(pid: (\d+)\)\.", msg)
        if start or msg.startswith("(1225): SIGNAL"):
            alive = bool(start and int(start.group(1)) == pid)
            baseline = realtime = False
        elif alive and msg.startswith("(6009): File integrity monitoring scan ended"):
            baseline = True
        elif alive and msg.startswith("(6012): Real-time file integrity monitoring started"):
            realtime = True
    return alive and baseline and realtime


def processes():
    expected = ROOT / "bin/wazuh-syscheckd"
    found = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if os.readlink(entry / "exe") != str(expected):
                continue
            row = (entry / "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
            if row[0] in ("Z", "X"):
                continue
            found.append((int(entry.name), int(row[19])))
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return found


def snapshot(stable):
    before = processes()
    if len(before) != 1:
        return {"ready": False, "reason": "process", "instances": len(before)}
    pid, start = before[0]
    uptime = float(Path("/proc/uptime").read_text(encoding="ascii").split()[0])
    age = int(uptime - start / os.sysconf("SC_CLK_TCK"))
    log = tail(ROOT / "logs/ossec.log", LIMIT)
    state = tail(ROOT / "var/run/wazuh-agentd.state", 8192)
    checks = {
        "process_unchanged": before == processes(),
        "settled": age >= stable,
        "fim_started": observed(log, pid),
        "connected": bool(re.search(r"""(?m)^status=['"]?connected['"]?\s*$""", state)),
    }
    return {"ready": all(checks.values()), "process_age_seconds": age, **checks}


def poll(seconds=180, stable=70):
    deadline = time.monotonic() + seconds
    while True:
        try:
            result = snapshot(stable)
        except (OSError, IndexError, ValueError) as exc:
            result = {"ready": False, "reason": type(exc).__name__}
        left = deadline - time.monotonic()
        if result["ready"] or left <= 0:
            return result
        time.sleep(min(2, left))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--wait", type=int, default=180, help="maximum wait in seconds, 0 for one observation")
    p.add_argument("--stable", type=int, default=70, help="minimum age of the current FIM process in seconds")
    args = p.parse_args()
    if not (0 <= args.wait <= 3600 and 1 <= args.stable <= 1800):
        p.error("wait 0..3600, stable 1..1800")
    if os.geteuid() != 0:
        p.error("read-only checks require access to Wazuh state and process information")
    result = poll(args.wait, args.stable)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
END_ARM_TEST
cat >fieldkit/test_agent_ready.py <<'END_ARM_TEST'
"""Unit tests use synthetic state. No live Wazuh instance is consulted."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from fieldkit import agent_ready as module


def lines(*messages):
    return "".join("2026/12/29 09:39:05 wazuh-syscheckd: INFO: " + s + "\n" for s in messages)


START = "Started (pid: 44)."
BASE = "(6009): File integrity monitoring scan ended."
REAL = "(6012): Real-time file integrity monitoring started."
STOP = "(1225): SIGNAL [(15)-(Terminated)] Received. Exit Cleaning..."


class Preflight(unittest.TestCase):
    def test_good(self):
        self.assertTrue(module.observed(lines(START, BASE, REAL), 44))

    def test_previous_pid_cannot_satisfy_new_start(self):
        log = lines(START, BASE, REAL, STOP, "Started (pid: 56).", BASE)
        for pid in (44, 56):
            self.assertFalse(module.observed(log, pid))

    def test_partial_and_stopped(self):
        for messages in ((BASE, REAL), (START, REAL), (START, BASE), (START, BASE, REAL, STOP)):
            self.assertFalse(module.observed(lines(*messages), 44))

    def test_unavailable_state(self):
        with patch.object(module, "snapshot", side_effect=FileNotFoundError()):
            self.assertFalse(module.poll(0)["ready"])

    def test_duplicates(self):
        with patch.object(module, "processes", return_value=[(44, 10), (56, 12)]):
            self.assertFalse(module.poll(0)["ready"])

    @unittest.skipUnless(module.os.name == "posix", "Linux file descriptors")
    def test_partial_tail_drops_startup(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "log"
            path.write_bytes(lines(START, BASE, REAL).encode())
            self.assertFalse(module.observed(module.tail(path, len(lines(BASE, REAL)) + 2), 44))

    def test_status_and_restart_check(self):
        for age, state, after, expected in [
            (80, "connected", 44, True),
            (3, "connected", 44, False),
            (80, "disconnected", 44, False),
            (80, "connected", 45, False),
        ]:
            with (
                self.subTest(age=age, state=state, after=after),
                patch.object(module, "processes", side_effect=[[(44, 100)], [(after, 100)]]),
                patch.object(module.os, "sysconf", create=True, return_value=100),
                patch.object(Path, "read_text", return_value=f"{age + 1}.5 60"),
                patch.object(module, "tail", side_effect=[lines(START, BASE, REAL), f"status='{state}'\n"]),
            ):
                self.assertEqual(module.snapshot(70)["ready"], expected)


if __name__ == "__main__":
    unittest.main()
END_ARM_TEST
sha256sum fieldkit/agent_ready.py fieldkit/test_agent_ready.py
python3 -B -m unittest fieldkit.test_agent_ready 2>&1
unlink fieldkit/agent_ready.py
unlink fieldkit/test_agent_ready.py
unlink fieldkit/__init__.py
rmdir fieldkit
cd /run
rmdir "$d"
