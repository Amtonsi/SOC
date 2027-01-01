"""Run on a dedicated standard lab host in the versioned SOC directory."""

import json
import os
import select
import sys
import time
from pathlib import Path

from tests.measure import disk, memory, read_cpu, status, utc


def io_sample(data):
    """Device of the data directory. Linux accounting is in 512-byte sectors."""
    cpu = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    dev = data.stat().st_dev
    entry = Path(f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}/stat")
    sectors = list(map(int, entry.read_text().split()))
    pressure = Path("/proc/pressure/io")
    stall = None
    if pressure.is_file():
        line = next(
            s for s in pressure.read_text().splitlines() if s.startswith("some ")
        )
        stall = int(line.split("total=")[1])
    return {
        "cpu_total": sum(cpu),
        "cpu_wait": cpu[4],
        "read": sectors[2],
        "write": sectors[6],
        "busy": sectors[9],
        "pressure": stall,
    }


def io_interval(prev, current, elapsed):
    diff = {
        k: current[k] - prev[k]
        for k in current
        if current[k] is not None and prev[k] is not None
    }
    if elapsed <= 0 or any(
        value < 0 for name, value in diff.items() if name != "cpu_wait"
    ):
        raise ValueError("I/O counter reset")
    # Linux can report a decreasing iowait count. Keep that interval unavailable.
    wait = (
        round(100 * diff["cpu_wait"] / diff["cpu_total"], 3)
        if diff["cpu_total"] > 0 and diff["cpu_wait"] >= 0
        else None
    )
    return {
        "iowait_pct": wait,
        "io_stall_pct": round(diff["pressure"] / elapsed / 10000, 3)
        if "pressure" in diff
        else None,
        "disk_read_mib": round(diff["read"] / 2048, 4),
        "disk_written_mib": round(diff["write"] / 2048, 4),
        "busy_ms": diff["busy"],
    }


def observe(seconds, stream, stop=None):
    config = json.loads(Path("/etc/soc/config/site.json").read_bytes())
    if not (
        60 <= seconds <= 22500
        and config["profile"] == "standard"
        and config["expected_eps"] == 20
    ):
        raise ValueError("Isolated standard profile for 20 EPS required")
    data = Path(config["data"])
    deadline = time.monotonic() + seconds
    baseline = read_cpu()
    io_start = io_sample(data)
    last = time.monotonic()
    ordinal = 0
    while True:
        wait = max(0, min(5, deadline - time.monotonic()))
        if stop:
            done = bool(select.select([stop], [], [], wait)[0])
        else:
            time.sleep(wait)
            done = False
        now = time.monotonic()
        total, idle = read_cpu()
        io_end = io_sample(data)
        cpu = 100 * (1 - (idle - baseline[1]) / max(1, total - baseline[0]))
        finished = done or now >= deadline
        row = dict(
            at=utc(),
            interval_s=round(now - last, 4),
            cpu_percent=round(cpu, 3),
            vcpu=os.cpu_count(),
            **memory(),
            **status(),
            **io_interval(io_start, io_end, now - last),
        )
        if ordinal % 12 == 0 or finished:
            row.update(disk(data))
        print(json.dumps(row), file=stream, flush=True)
        baseline = (total, idle)
        io_start = io_end
        ordinal += 1
        last = now
        if finished:
            break


if __name__ == "__main__":
    observe(
        int(sys.argv[1]),
        sys.stdout,
        sys.stdin if "--stop-on-input" in sys.argv else None,
    )
