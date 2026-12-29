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
