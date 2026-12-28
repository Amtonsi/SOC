"""Run on the QA server before 'tests/live.py ... load'. Prints host-only aggregates."""

import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path


def utc():
    return datetime.now(timezone.utc).isoformat()


def read_cpu():
    parts = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(parts), parts[3] + parts[4]


def memory():
    fields = dict(
        (k, int(n))
        for k, n in re.findall(
            r"^(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+([0-9]+)", Path("/proc/meminfo").read_text(), re.M
        )
    )
    return {k: n // 1024 for k, n in fields.items()}


def status():
    groups = Path("/sys/fs/cgroup/system.slice")
    if not (groups / "cpu.stat").exists():
        return {}
    numbers = []
    for file in groups.glob("docker-*.scope/memory.current"):
        try:
            means = file.with_name("memory.stat").read_text()
            reclaimable = int(re.search(r"^inactive_file (\d+)$", means, re.M)[1])
            numbers.append(max(0, int(file.read_text()) - reclaimable))
        except FileNotFoundError:
            pass
    return dict(containers=len(numbers), working_set_mib=sum(numbers) // 1048576)


def disk(data):
    return dict(
        disk_free_mib=shutil.disk_usage(data).free // 1048576,
        data_mib=int(subprocess.check_output(["du", "-sm", str(data)], timeout=30).split()[0]),
    )


def measure(duration):
    if not 20 <= duration <= 600:
        raise ValueError("20..600 s")
    config = json.loads(Path("/etc/soc/config/site.json").read_bytes())
    data = Path(config["data"])
    start = utc()
    initial = disk(data)
    prev = read_cpu()
    stats = []
    for _ in range(duration):
        time.sleep(1)
        total, wait = read_cpu()
        pct = 100 * (1 - (wait - prev[1]) / max(1, total - prev[0]))
        stats.append(dict(at=utc(), cpu=round(pct, 2), **memory(), **status()))
        prev = total, wait
    final = disk(data)
    result = dict(
        start=start,
        end=utc(),
        profile=config["profile"],
        vcpu=os.cpu_count(),
        samples=stats,
        cpu_mean_pct=round(statistics.mean(x["cpu"] for x in stats), 2),
        cpu_peak_pct=max(x["cpu"] for x in stats),
        ram_total_mib=stats[0]["MemTotal"],
        min_available_mib=min(x["MemAvailable"] for x in stats),
        swap_peak_mib=max(x["SwapTotal"] - x["SwapFree"] for x in stats),
        containers_peak_mib=max((x["working_set_mib"] for x in stats if x.get("containers")), default=None),
        before=initial,
        after=final,
    )
    return result


if __name__ == "__main__":
    print(json.dumps(measure(int(sys.argv[1]) if len(sys.argv) > 1 else 80)))
