"""One finite standard-profile test via a pinned SSH host and a verified TLS endpoint."""

import argparse
import ctypes
import datetime as dt
import json
import os
import shlex
import shutil
import threading
import time
from getpass import getpass
from pathlib import Path

from .endurance import exercise, finish_series, target
from .safebox import endpoint, session
from .verify_flow import names

DC = "docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json"
VERSION = "0.1.6"
RELEASE = "945f5f8c38e6a202594c9094596bfda257d28dc872ed8e8c2c739fed3a01aa32"


def utc():
    return dt.datetime.now(dt.UTC).isoformat()


def verify_site(site, url, minutes):
    ip = target(url, minutes)
    if (
        site["profile"] != "standard"
        or site["expected_eps"] != 20
        or site["admin_ip"] != ip
        or site["raw_days"] < 1
        or site["retention_days"] < 1
    ):
        raise ValueError("Expected the isolated standard test profile at 20 EPS")


def guard(row):
    for key, minimum in {
        "win_free_mib": 1350,
        "win_disk_free_mib": 9500,
        "MemAvailable": 1024,
        "disk_free_mib": 25000,
    }.items():
        if key in row and row[key] < minimum:
            return key
    return None


def report_checks(run, client, resources):
    issues = []
    if run["state"] != "INPUT_COMPLETE" or run["observer"] != 0 or run["issues"]:
        issues.append("incomplete")
    if (
        client["minutes"] != run["minutes"]
        or client["total"] != run["minutes"] * 1200
        or client["seconds"] + 0.001 < 60 * run["minutes"]
    ):
        issues.append("duration")
    if any(abs(run.get(key, [0, 99])[1]) >= 2 for key in ("clock", "clock_end")):
        issues.append("clock")
    if sum(row["interval_s"] for row in resources) < client["seconds"] - 0.1 or any(
        not (0 < row["interval_s"] < 20) for row in resources
    ):
        issues.append("telemetry")
    if any(
        row["containers"] != 11 or row["vcpu"] < 6 or row["MemTotal"] < 11500
        for row in resources
    ):
        issues.append("profile")
    return issues


def winfree():
    if os.name != "nt":
        raise OSError("Windows host expected")
    data = (ctypes.c_ulonglong * 8)()
    data[0] = 64
    if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(data)):
        raise RuntimeError("Memory reading failed")
    return data[2] // 1048576


def execute(c, cmd, *, data=b"", timeout=45):
    _, out, _err = c.exec_command(
        "sudo -n bash -ec " + shlex.quote("cd /opt/soc\n" + cmd), timeout=timeout
    )
    if data:
        out.channel.sendall(data)
    out.channel.shutdown_write()
    body = out.read()
    if out.channel.recv_exit_status() != 0:
        raise RuntimeError("QA command failed")
    return body.decode().strip()


def clock(c):
    items = []
    for _ in range(3):
        start = time.time()
        remote = float(execute(c, "date +%s.%N"))
        end = time.time()
        items.append([round(end - start, 4), round(remote - (start + end) / 2, 4)])
    return min(items)


def preflight(c, hostname, url, minutes):
    ip = target(url, minutes)
    endpoint(ip, hostname)
    code = """import json
config=json.load(open('/etc/soc/config/site.json'))
print(json.dumps({k:config[k] for k in ('profile','expected_eps','admin_ip','raw_days','retention_days')}))
"""
    cmd = f"""
set -euo pipefail
test "$(hostname)" = {shlex.quote(hostname)}
test "$(cat VERSION)" = {VERSION}
echo "{RELEASE}  /opt/soc-016-945f5f8c38e6/SOC-0.1.6.tar.gz" | sha256sum -c --quiet -
sha256sum -c --quiet SHA256SUMS
test -z "$(ip -4 route show default;ip -6 route show default)"
test "$(getenforce)" = Enforcing
systemctl is-active --quiet firewalld
test "$({DC} ps -q --status running | wc -l)" = 11
python3 -IB -c {shlex.quote(code)}
"""
    info = json.loads(execute(c, cmd))
    verify_site(info, url, minutes)
    return info


def read_observer(ch, folder, disk, issues):
    try:
        with (
            ch.makefile("rb") as stream,
            (folder / "resources.jsonl").open(
                "x", encoding="ascii", newline="\n"
            ) as log,
        ):
            for line in stream:
                row = json.loads(line)
                row.update(
                    win_free_mib=winfree(),
                    win_disk_free_mib=shutil.disk_usage(disk).free // 1048576,
                )
                log.write(json.dumps(row) + "\n")
                log.flush()
                issue = guard(row)
                if issue and issue not in issues:
                    issues.append(issue)
    except (OSError, ValueError, RuntimeError, TypeError, EOFError) as exc:
        issues.append(type(exc).__name__)


def save(folder, name, record):
    with (folder / name).open("x", encoding="ascii", newline="\n") as f:
        f.write(json.dumps(record, indent=2) + "\n")


def run(c, hostname, url, ca, credentials, folder, minutes, disk):
    info = preflight(c, hostname, url, minutes)
    start_clock = clock(c)
    if abs(start_clock[1]) >= 2 or not ca.is_file() or folder.resolve() != folder:
        raise ValueError("Check clock, trusted CA and output directory")
    folder.mkdir(mode=0o700)
    record = {
        "begin": utc(),
        "version": VERSION,
        "release_sha256": RELEASE,
        "clock": start_clock,
        "minutes": minutes,
        "synthetic": True,
        "site": info,
        "host_start_free_mib": winfree(),
        "state": "RUNNING",
    }
    save(folder, "start.json", record)
    src = Path(__file__).with_name("observe.py").read_text(encoding="utf8")
    ch = c.get_transport().open_session()
    ch.settimeout(100)
    cmd = f"cd /opt/soc\nexec python3 -Bu -c {shlex.quote(src)} {60 * minutes + 720} --stop-on-input"
    ch.exec_command("sudo -n bash -ec " + shlex.quote(cmd))
    issues = []
    thread = threading.Thread(
        target=read_observer, args=(ch, folder, disk, issues), daemon=True
    )
    thread.start()

    def check():
        if issues or not thread.is_alive() or (folder / "STOP").exists():
            raise RuntimeError("Resource, observer or manual stop")

    try:
        time.sleep(5.8)
        check()
        if not (folder / "resources.jsonl").stat().st_size:
            raise RuntimeError("No initial measurement")
        samples = exercise(url, ca, credentials, folder, minutes, guard=check)
        if len(samples) != minutes:
            raise ValueError("Incomplete series")
        record.update(completed=utc(), state="INPUT_COMPLETE", clock_end=clock(c))
    except BaseException as exc:
        record.update(state="INTERRUPTED", error=type(exc).__name__)
        raise
    finally:
        if not ch.closed:
            ch.shutdown_write()
        thread.join(20)
        if thread.is_alive():
            issues.append("observer-timeout")
            ch.close()
        status = ch.recv_exit_status() if not thread.is_alive() else None
        record.update(observer=status, issues=issues, end=utc())
        save(folder, "run.json", record)
        print(
            record["end"], record["state"], "observer", record["observer"], flush=True
        )


def jsonl(path):
    return [json.loads(line) for line in path.read_text("utf8").splitlines()]


def verify(c, hostname, url, folder, name="final"):
    meta = json.loads((folder / "run.json").read_bytes())
    if meta["state"] != "INPUT_COMPLETE":
        raise RuntimeError("No completed run")
    if preflight(c, hostname, url, meta["minutes"]) != meta["site"]:
        raise RuntimeError("Different verification target")
    client = json.loads((folder / "client.json").read_bytes())
    rows = jsonl(folder / "minutes.jsonl")
    labels = names([s["subject"] for s in rows])
    resources = jsonl(folder / "resources.jsonl")
    src = Path(__file__).with_name("verify_flow.py").read_bytes()
    cmd = DC + " run --rm --no-deps -T setup python - " + " ".join(labels)
    report = json.loads(execute(c, cmd, data=src, timeout=360))
    save(folder, "index-" + name + ".json", report)
    totals = finish_series(rows, report, meta["minutes"])
    totals["issues"] = report_checks(meta, client, resources)
    if totals["issues"]:
        totals["status"] = "FAIL"
    save(folder, "result-" + name + ".json", totals)
    print(json.dumps(totals), flush=True)
    if totals["status"] != "PASS":
        raise RuntimeError("End-to-end check failed")
    return totals


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--isolated-qa", action="store_true", required=True)
    p.add_argument("--ip", required=True)
    p.add_argument("--hostname", required=True)
    p.add_argument("--identity", required=True, type=Path)
    p.add_argument("--host-keys", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    sub = p.add_subparsers(dest="action", required=True)
    start = sub.add_parser("run")
    start.add_argument("--minutes", required=True, type=int)
    start.add_argument("--ca", required=True, type=Path)
    start.add_argument("--admin", required=True)
    start.add_argument("--vm-disk", required=True, type=Path)
    confirm = sub.add_parser("verify")
    confirm.add_argument("--name", choices=("final", "after-reboot"), default="final")
    args = p.parse_args()
    url = "https://" + endpoint(args.ip, args.hostname)
    with session(args) as c:
        c.get_transport().set_keepalive(20)
        if args.action == "run":
            target(url, args.minutes)
            creds = {"login": args.admin, "password": getpass("SOC > ")}
            run(
                c,
                args.hostname,
                url,
                args.ca,
                creds,
                args.output.resolve(),
                args.minutes,
                args.vm_disk,
            )
        else:
            verify(c, args.hostname, url, args.output.resolve(), args.name)


if __name__ == "__main__":
    main()
