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
