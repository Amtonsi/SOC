"""Reproduce an early Windows timer and a previous minute still exporting."""

from threading import Event
import time
import unittest
from unittest.mock import call, patch

from . import endurance as driver


class Pacing(unittest.TestCase):
    def test_early_wake_rechecks_deadline(self):
        with (
            patch.object(driver.time, "perf_counter", side_effect=[9.0, 9.985, 10.002]),
            patch.object(driver.time, "sleep") as sleep,
        ):
            self.assertEqual(driver.wait_until(10.0), 10.002)
            self.assertEqual(sleep.call_count, 2)
            self.assertEqual(sleep.call_args_list[0], call(1.0))
            self.assertAlmostEqual(sleep.call_args_list[1][0][0], 0.015)

    def test_late_wake_is_measured_not_clipped(self):
        with (
            patch.object(driver.time, "perf_counter", return_value=14.0),
            patch.object(driver.time, "sleep") as sleep,
        ):
            self.assertEqual(driver.wait_until(10.0) - 10, 4)
            sleep.assert_not_called()

    def test_one_minute_may_finish_after_the_next_starts(self):
        second_sent = Event()
        first = time.perf_counter()

        def worker(n, deadline):
            self.assertGreaterEqual(time.perf_counter(), deadline)
            if n == 1:
                self.assertTrue(second_sent.wait(2))
            if n == 2:
                second_sent.set()
            return n, deadline

        observed = list(driver.scheduled(3, first, 0.015, worker))
        self.assertEqual(observed, [(i + 1, first + 0.015 * i) for i in range(3)])

    def test_guard_stops_next_minute(self):
        started = []
        checks = []

        def stop():
            if checks:
                raise RuntimeError("guard")
            checks.append(True)

        def worker(n, deadline):
            started.append(n)
            return n

        with self.assertRaisesRegex(RuntimeError, "guard"):
            list(driver.scheduled(3, time.perf_counter(), 0.01, worker, stop))
        self.assertEqual(started, [1])

    def test_a_failed_worker_cannot_be_silently_dropped(self):
        def worker(n, deadline):
            raise ValueError("bad csv")

        with self.assertRaisesRegex(ValueError, "bad csv"):
            list(driver.scheduled(3, time.perf_counter(), 0.01, worker))


if __name__ == "__main__":
    unittest.main()
