"""Recalculate measured statistics from a finished live run, never from projected EPS."""

import argparse
import itertools
import json
import math
import re
import statistics
import uuid
from datetime import datetime
from pathlib import Path

from .endurance import finish_series, pctl
from .standard import RELEASE, jsonl, report_checks
from .verify_flow import names


def aggregate_resources(rows):
    if not rows or any(not 0 < item["interval_s"] < 20 for item in rows):
        raise ValueError("Resource coverage")
    timed = sum(s["interval_s"] for s in rows)

    def samples(key):
        return [s[key] for s in rows if s.get(key) is not None]

    def peak(key):
        values = samples(key)
        return max(values) if values else None

    def amount(key):
        return round(sum(samples(key)), 2) if len(samples(key)) == len(rows) else None

    data = samples("data_mib")
    cpu = samples("cpu_percent")
    if len(data) < 2 or len(cpu) != len(rows) or not all(0 <= x <= 100 for x in cpu):
        raise ValueError("Sampling error")
    return {
        "samples": len(rows),
        "seconds": round(timed, 3),
        "cpu_average": round(
            sum(s["interval_s"] * s["cpu_percent"] for s in rows) / timed, 3
        ),
        "cpu_p95": pctl(cpu, 0.95),
        "cpu_peak": max(cpu),
        "io_wait_peak": peak("iowait_pct"),
        "io_stall_peak": peak("io_stall_pct"),
        "disk_read_mib": amount("disk_read_mib"),
        "disk_written_mib": amount("disk_written_mib"),
        "disk_free_floor_mib": min(samples("disk_free_mib")),
        "data_initial_mib": data[0],
        "data_final_mib": data[-1],
        "data_delta_mib": data[-1] - data[0],
        "data_peak_mib": max(data),
        "disk_samples": len(data),
        "ram_total_mib": min(samples("MemTotal")),
        "ram_floor_mib": min(samples("MemAvailable")),
        "containers_peak_mib": peak("working_set_mib"),
        "containers_min": min(samples("containers")),
        "containers_max": peak("containers"),
        "host_ram_floor_mib": min(samples("win_free_mib")),
        "host_disk_floor_mib": min(samples("win_disk_free_mib")),
    }


def check_totals(counts, expected):
    keys = {
        "sent",
        "accepted",
        "received",
        "dashboard",
        "exported",
        "found",
        "indexed",
        "raw",
        "uids",
    }
    if (
        set(counts) != keys
        or type(expected) is not int
        or expected < 1
        or not all(type(n) is int and n == expected for n in counts.values())
    ):
        raise ValueError("Disagreement at an observation point")


def compare_index(first, other):
    def proof(report):
        labels = names([item["subject"] for item in report["series"]])
        if (
            report["status"] != "PASS"
            or report["outside_scope"] != 0
            or report["total"]["received"] != len(labels) * 1200
        ):
            raise ValueError("Index coverage")
        result = {}
        for item in report["series"]:
            if (
                item["ok"] is not True
                or not re.fullmatch("[a-f0-9]{64}", item["id_sha256"])
                or item["id_sha256"] != item["index_id_sha256"]
                or any(
                    item[k] != 1200
                    for k in ("received", "indexed", "raw", "uids", "found")
                )
            ):
                raise ValueError("Index identifiers")
            result[item["subject"]] = item["id_sha256"]
        return result, report["total"]["id_sha256"]

    if proof(first) != proof(other):
        raise ValueError("Data changed after the boot")


def latency(values):
    if not all(math.isfinite(v) and v >= 0 for v in values):
        raise ValueError("Invalid measurement")
    return {
        "p50": round(statistics.median(values), 3),
        "p95": pctl(values, 0.95),
        "p99": pctl(values, 0.99),
        "max": max(values),
    }


def stamp(text):
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError("Time zone required")
    return value.timestamp()


def build(folder):
    def read(name):
        return json.loads((folder / name).read_bytes())

    run = read("run.json")
    if run["synthetic"] is not True or run["release_sha256"] != RELEASE:
        raise ValueError("Not the selected test")
    client = read("client.json")
    rows = jsonl(folder / "minutes.jsonl")
    system = jsonl(folder / "resources.jsonl")
    indexes = read("index-final.json")
    repeat = read("index-after-reboot.json")
    before, after = (str(uuid.UUID(read("boots.json")[k])) for k in ("before", "after"))
    if before == after:
        raise ValueError("Server reboot not confirmed")
    compare_index(indexes, repeat)
    for report, expected in (
        (indexes, "result-final.json"),
        (repeat, "result-after-reboot.json"),
    ):
        totals = finish_series(rows, report, run["minutes"])
        totals["issues"] = report_checks(run, client, system)
        if totals != read(expected) or totals["status"] != "PASS" or totals["issues"]:
            raise ValueError("Inconsistent measurements")
    check_totals(totals["counts"], 1200 * run["minutes"])
    ack = [r for row in rows for r in row["http_ms"]]
    jitter = [r for row in rows for r in row["jitter_ms"]]
    if len(ack) * 20 != client["total"] or len(rows) != run["minutes"]:
        raise ValueError("Frame totals")
    if (
        abs(stamp(client["end"]) - stamp(client["start"]) - client["seconds"]) > 2
        or abs(client["measured_eps"] - client["total"] / client["seconds"]) > 0.001
        or abs(client["p95_http_ms"] - pctl(ack, 0.95)) > 0.001
    ):
        raise ValueError("Time accounting")
    if (
        stamp(system[0]["at"]) > stamp(client["start"]) + 2
        or stamp(system[-1]["at"]) < stamp(client["end"]) - 2
        or any(stamp(b["at"]) <= stamp(a["at"]) for a, b in itertools.pairwise(system))
    ):
        raise ValueError("Observer time coverage")
    for n, row in enumerate(rows):
        if (
            not re.fullmatch("[a-f0-9]{64}", row["export_sha256"])
            or abs(stamp(row["first_frame"]) - stamp(client["start"]) - n * 60) > 3.1
        ):
            raise ValueError("Export or pacing mismatch")
    return {
        "status": "PASS",
        "release": RELEASE,
        "minutes": run["minutes"],
        "seconds": client["seconds"],
        "start": client["start"],
        "end": client["end"],
        "synthetic": True,
        "measured_eps": client["measured_eps"],
        "frames": len(ack),
        "counts": totals["counts"],
        "http_ms": latency(ack),
        "frame_jitter_ms": latency(jitter),
        "index_ack_ms": indexes["total"]["ack_ms"],
        "resource": aggregate_resources(system),
        "test_guest": run["site"]["admin_ip"],
        "before": before,
        "after": after,
        "id_sha256": indexes["total"]["id_sha256"],
        "identical_after_boot": True,
        "clock_start_s": run["clock"][1],
        "clock_end_s": run["clock_end"][1],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(build(parser.parse_args().folder), sort_keys=True, indent=2))
