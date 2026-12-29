"""Loopback-only accounting, including loss before SQLite, without a live source."""

import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from soc import spool


@unittest.skipUnless(sys.platform == "linux", "Requires Linux UDP socket accounting")
class SocketAccounting(unittest.TestCase):
    def test_only_bound_socket_losses_are_reported_separately_from_the_queue(self):
        with tempfile.TemporaryDirectory() as d:
            queue = spool.Spool(Path(d) / "db", 1, 5)
            self.addCleanup(queue.close)
            with (
                spool.bind_udp("127.0.0.1", 0) as receiving,
                spool.bind_udp("127.0.0.1", 0) as idle,
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender,
            ):
                before = spool.udp_stats(receiving)
                self.assertEqual(before["udp_socket_drops"], 0)
                self.assertGreater(before["udp_buffer_bytes"], 0)
                receiving.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                for _ in range(64):
                    sender.sendto(b"x" * 1024, receiving.getsockname())
                stats = spool.udp_stats(receiving)
                self.assertGreater(stats["udp_socket_drops"], 0)
                self.assertGreater(stats["udp_unread_bytes"], 0)
                self.assertEqual(spool.udp_stats(idle)["udp_socket_drops"], 0)
                self.assertEqual(queue.stats()["dropped"], 0)
                receiving.setblocking(False)
                received = 0
                while True:
                    try:
                        receiving.recv(2048)
                    except BlockingIOError:
                        break
                    received += 1
                self.assertEqual(received + stats["udp_socket_drops"], 64)

    def test_missing_udp_statistics_are_unknown_and_do_not_stop_reception(self):
        with spool.bind_udp("127.0.0.1", 0) as sock:
            with patch.object(Path, "open", side_effect=PermissionError):
                stats = spool.udp_stats(sock)
            self.assertIsNone(stats["udp_socket_drops"])
            self.assertIsNone(stats["udp_unread_bytes"])
            self.assertEqual(stats["udp_buffer_bytes"], sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF))
            self.assertEqual(spool.udp_stats(sock)["udp_socket_drops"], 0)


class HostLimit(unittest.TestCase):
    def test_udp_limit_is_raised_only_on_small_defaults_and_preserves_manual_policy(self):
        from ops import provision

        with tempfile.TemporaryDirectory() as d:
            live = Path(d) / "rmem_max"
            conf = Path(d) / "91-soc-udp.conf"
            live.write_text("212992\n")
            with patch.object(provision, "save") as write, patch.object(provision, "run") as run:
                run.side_effect = lambda *a: live.write_text("4194304\n")
                provision.tune_udp(live, conf)
                write.assert_called_once_with(conf, "net.core.rmem_max = 4194304\n", 0o644)
                run.assert_called_once_with("sysctl", "-p", conf)
                write.reset_mock()
                run.reset_mock()
                for value in ("4194304", "8388608"):
                    live.write_text(value)
                    provision.tune_udp(live, conf)
                live.write_text("212992")
                conf.write_text("# Reserved by operator\n")
                with self.assertRaisesRegex(ValueError, "91-soc-udp.conf"):
                    provision.tune_udp(live, conf)
                self.assertEqual(conf.read_text(), "# Reserved by operator\n")
                write.assert_not_called()
                run.assert_not_called()
