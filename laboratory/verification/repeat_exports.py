"""BENCH-006. Manually recheck a completed ten-minute run on its isolated SOC server."""

import argparse
from datetime import datetime, timezone
from getpass import GetPassWarning, getpass
import hashlib
import json
from pathlib import Path
import sys
import warnings

from laboratory.stand.bench import metrics, standard
from laboratory.stand.bench.endurance import count_export
from laboratory.verification.performance import MINUTES, PER_MINUTE


ASSETS = {("qa-in", "main", "IT"), ("qa-out", "main", "OT"), ("qa-11", "west", "IT")}


class CheckError(Exception):
    """Fixed diagnostics only. Never include server replies or credentials."""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save_new(path, data):
    text = json.dumps(data, indent=2, allow_nan=False)
    with path.open("x", encoding="ascii", newline="\n") as stream:
        stream.write(text)


def portal(url, ca, folder):
    # The standard runner uses this same CA-verified client without proxies or redirects.
    from tests.live import Lab

    return Lab(url, ca, {}, folder)


def checked(response, expected=200):
    if response.status_code != expected:
        raise CheckError("Unexpected HTTPS response")
    return response


def read_exports(client, minutes):
    series = []
    digests = set()
    for row in minutes:
        marker = row["subject"]
        query = dict(asset="qa-out", section="reports", source="json", q=marker, synthetic=True, hours=24)
        total = checked(client.get("/api/dashboard", params=query)).json()["counts"]["events"]
        blob = checked(client.get("/api/export/event/csv", params=query)).content
        digest = hashlib.sha256(blob).hexdigest()
        count = count_export(blob, marker)
        if type(total) is not int or not total == count == row["exported"] == PER_MINUTE:
            raise CheckError("Dashboard or CSV count mismatch")
        if digest in digests:
            raise CheckError("Duplicate CSV")
        digests.add(digest)
        series.append(dict(minute=row["minute"], events=total, exported=count,
                           sha256=digest, identical=digest == row["export_sha256"]))
    return series


def repeat(lab, admin, minutes, release):
    if len(minutes) != MINUTES or release != standard.RELEASE:
        raise CheckError("Wrong trial length or release")
    start = now()
    with lab.client() as client:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            info = lab.enter(client, {"login": admin, "password": getpass("SOC > ")})
        try:
            if info["role"] != "admin" or info["version"] != standard.VERSION:
                raise CheckError("Wrong QA role or SOC version")
            options = checked(client.get("/api/options")).json()
            if not ASSETS <= {(a["id"], a["site"], a["zone"]) for a in options["assets"]}:
                raise CheckError("Expected isolated QA assets")
            series = read_exports(client, minutes)
        finally:
            checked(client.post("/api/logout"))
            checked(client.get("/api/me"), 401)
    events = sum(row["events"] for row in series)
    if len(series) != MINUTES or events != MINUTES * PER_MINUTE:
        raise CheckError("Incomplete repeat")
    identical = sum(row["identical"] for row in series)
    return dict(status="PASS" if identical == MINUTES else "FAIL", start=start, end=now(),
                synthetic=True, release=release, events=events, identical=identical,
                after_logout=401, series=series)


def run(args):
    if not args.isolated_qa or not args.ca.is_file():
        raise CheckError("Isolated QA confirmation and trusted CA required")
    folder = args.output.absolute()
    if folder.resolve(strict=True) != folder or folder.is_relative_to(Path(__file__).resolve().parents[2]):
        raise CheckError("Use the original external run directory without links")
    result = folder / "repeat-exports.json"
    summary = folder / "metrics.json"
    if result.exists() or result.is_symlink() or summary.is_symlink():
        raise CheckError("Existing repeat or linked report")

    url = "https://" + standard.endpoint(args.ip, args.hostname)
    run_info = json.loads((folder / "run.json").read_bytes())
    if (
        run_info["version"] != standard.VERSION
        or run_info["release_sha256"] != standard.RELEASE
        or run_info["synthetic"] is not True
        or type(run_info["minutes"]) is not int
        or run_info["minutes"] != MINUTES
    ):
        raise CheckError(f"Expected a {MINUTES}-minute synthetic run of the selected SOC release")
    standard.verify_site(run_info["site"], url, MINUTES)
    # Recompute both index checks, reboot, counts, pacing and resource coverage locally.
    measured = metrics.build(folder)
    minutes = standard.jsonl(folder / "minutes.jsonl")
    standard.names([row["subject"] for row in minutes])
    if len(minutes) != MINUTES or measured["test_guest"] != args.ip:
        raise CheckError("Wrong run or host")
    if summary.exists():
        if json.loads(summary.read_bytes()) != measured:
            raise CheckError("Existing metrics disagree with the run")
    else:
        save_new(summary, measured)

    with standard.session(args) as ssh:
        if standard.preflight(ssh, args.hostname, url, MINUTES) != run_info["site"]:
            raise CheckError("Server profile changed")
    report = repeat(portal(url, args.ca, folder), args.admin, minutes, measured["release"])
    save_new(result, report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--isolated-qa", action="store_true", required=True)
    parser.add_argument("--ip", required=True)
    parser.add_argument("--hostname", required=True)
    parser.add_argument("--identity", required=True, type=Path)
    parser.add_argument("--host-keys", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--ca", required=True, type=Path)
    parser.add_argument("--admin", required=True)
    args = parser.parse_args(argv)
    try:
        report = run(args)
    except CheckError as exc:
        print("BENCH-006 stopped:", exc, file=sys.stderr)
        return 2
    except Exception as exc:
        print("BENCH-006 stopped:", type(exc).__name__, file=sys.stderr)
        return 2
    print("BENCH-006", report["status"], "events", report["events"], "identical", report["identical"])
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
