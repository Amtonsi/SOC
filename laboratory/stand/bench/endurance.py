"""Compare per-minute synthetic POST, dashboard, export and index evidence."""

from concurrent.futures import ThreadPoolExecutor, wait
import csv
import hashlib
import io
import ipaddress
import json
import math
import re
import statistics
import time
from pathlib import Path
from urllib.parse import urlsplit


def reconcile(samples, indexes, *, expected_minutes):
    """One observation per unique subject at each boundary, including failures."""
    keys = ("sent", "accepted", "dashboard", "exported", "received", "indexed", "found")
    out = dict.fromkeys(keys, 0)
    groups = {}
    for rows, fields in ((samples, keys[:4]), (indexes, keys[4:])):
        seen = set()
        for row in rows:
            ident = row["subject"]
            if not re.fullmatch("load-[a-f0-9]{10}", ident) or ident in seen:
                raise ValueError("Invalid or duplicate subject")
            seen.add(ident)
            group = groups.setdefault(ident, {})
            for k in fields:
                v = row[k]
                if type(v) is not int or v < 0:
                    raise ValueError("Invalid counter")
                group[k] = v
                out[k] += v
    missing = sorted(
        name for name, row in groups.items() if any(row.get(k) != 1200 for k in keys)
    )
    ok = len(groups) == expected_minutes and expected_minutes > 0 and not missing
    return {
        "status": "PASS" if ok else "FAIL",
        "target": expected_minutes * 1200,
        "counts": out,
        "mismatches": missing,
    }


def finish_series(samples, index, minutes):
    rows = index["series"]
    totals = reconcile(samples, rows, expected_minutes=minutes)
    failures = []
    for n, s in enumerate(samples, 1):
        ok = (
            s["synthetic"] is True
            and s["minute"] == n
            and s["key_rejected"] == 403
            and s["after_logout"] == 401
            and len(s["http_ms"]) == len(s["jitter_ms"]) == 60
            and all(0 <= value < 3000 for value in s["jitter_ms"])
            and all(math.isfinite(value) and value >= 0 for value in s["http_ms"])
        )
        if not ok:
            failures.append(s["subject"])
    for row in rows:
        if not (
            row["ok"] is True
            and row["raw"] == row["uids"] == 1200
            and re.fullmatch("[a-f0-9]{64}", row["id_sha256"] or "")
            and row["id_sha256"] == row["index_id_sha256"]
        ):
            failures.append(row["subject"])
    totals["counts"].update({key: sum(s[key] for s in rows) for key in ("raw", "uids")})
    totals["mismatches"] = sorted({*failures, *totals["mismatches"]})
    if totals["mismatches"] or index["status"] != "PASS" or index["outside_scope"] != 0:
        totals["status"] = "FAIL"
    return totals


def count_export(data, marker):
    rows = csv.reader(
        io.StringIO(data.decode("utf-8-sig"), newline=""), delimiter=";", strict=True
    )
    headings = next(rows)
    count = 0
    for row in rows:
        if len(row) != len(headings) or not any(marker in cell for cell in row):
            raise ValueError("Unexpected export row")
        count += 1
    return count


def target(url, minutes):
    if type(minutes) is not int or not 1 <= minutes <= 360:
        raise ValueError("1 to 360 whole minutes")
    parsed = urlsplit(url)
    ip = ipaddress.IPv4Address(parsed.hostname or "")
    if url != f"https://{ip}" or not any(
        ip in ipaddress.ip_network(cidr)
        for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("Private QA server on HTTPS port 443 required")
    return str(ip)


def pctl(data, q):
    values = sorted(data)
    return values[max(0, math.ceil(len(values) * q) - 1)]


def wait_until(deadline):
    """After every wakeup re-read the same high-resolution monotonic clock."""
    while True:
        now = time.perf_counter()
        if now >= deadline:
            return now
        time.sleep(deadline - now)


def scheduled(count, origin, period, worker, guard=None):
    """Overlap the prior HTTPS export with at most one new timed minute."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        pending = None
        for n in range(1, count + 1):
            due = origin + period * (n - 1)
            if pending is not None:
                wait([pending], timeout=max(0, due - time.perf_counter()))
                if pending.done():
                    yield pending.result()
                    pending = None
            wait_until(due)
            if guard:
                guard()
            current = pool.submit(worker, n, due)
            if pending is not None:
                yield pending.result()
            pending = current
        if pending is not None:
            yield pending.result()


def minute(url, ca, credentials, folder, ordinal, *, progress, origin):
    """One minute of synthetic messages, with independent checks and scoped key revocation."""
    from tests.live import Lab, clock, need, status

    lab = Lab(url, ca, credentials, folder)
    label = "load-" + lab.tag
    ack, jitter = [], []
    started = clock().isoformat()
    result = progress
    result.update(
        minute=ordinal,
        start=started,
        subject=label,
        sent=0,
        accepted=0,
        synthetic=True,
        http_ms=ack,
        jitter_ms=jitter,
        stage="preflight",
    )
    with lab.client() as client:
        info = lab.enter(client)
        try:
            need(
                info["role"] == "admin" and info["version"] == "0.1.6",
                "Wrong profile or version",
            )
            opts = status(client.get("/api/options")).json()
            assets = {(a["id"], a["site"], a["zone"]) for a in opts["assets"]}
            need(
                {
                    ("qa-in", "main", "IT"),
                    ("qa-out", "main", "OT"),
                    ("qa-11", "west", "IT"),
                }
                <= assets,
                "Expected isolated QA assets",
            )
            with lab.feed(client, "json", "qa-out", "duration") as send:
                result["stage"] = "frame"
                for i in range(60):
                    due = origin + i
                    actual = wait_until(due)
                    jitter.append(round((actual - due) * 1000, 3))
                    need(jitter[-1] < 3000, "Generator could not follow requested pace")
                    stamp = clock().isoformat()
                    if i == 0:
                        result["first_frame"] = stamp
                    rows = [
                        {
                            "uid": f"{lab.tag}-{i * 20 + n}",
                            "ts": stamp,
                            "subject": label,
                            "synthetic": True,
                            "title": f"Проверка потока {label}",
                            "message": f"Обработка события {i * 20 + n}",
                        }
                        for n in range(20)
                    ]
                    t = time.perf_counter()
                    result["sent"] += len(rows)
                    reply = send(rows)
                    ack.append(round((time.perf_counter() - t) * 1000, 3))
                    accepted = sum(r["status"] == "accepted" for r in reply)
                    result["accepted"] += accepted
                    need(
                        accepted == len(rows) == len(reply),
                        "Unexpected result for a load frame",
                    )
            result.update(
                stage="compare",
                end_frames=clock().isoformat(),
                http_ms=ack,
                jitter_ms=jitter,
                post_p95_ms=pctl(ack, 0.95),
                post_max_ms=max(ack),
            )
            query = {
                "asset": "qa-out",
                "section": "reports",
                "source": "json",
                "q": label,
                "synthetic": True,
                "hours": 24,
            }
            result["dashboard"] = status(
                client.get("/api/dashboard", params=query)
            ).json()["counts"]["events"]
            export = status(client.get("/api/export/event/csv", params=query)).content
            result["exported"] = count_export(export, label)
            result["export_sha256"] = hashlib.sha256(export).hexdigest()
            need(
                result["dashboard"] == result["exported"] == 1200,
                "Dashboard/export disagreement",
            )
        finally:
            status(client.post("/api/logout"))
        status(client.get("/api/me"), 401)
    result.update(
        stage="complete", key_rejected=403, after_logout=401, end=clock().isoformat()
    )
    return result


def exercise(url, ca, credentials, directory, minutes, guard=None):
    """Drive a finite series. Reports are append-only and contain no logins or tokens."""
    from tests.live import clock

    target(url, minutes)
    if not Path(ca).is_file():
        raise ValueError("CA file required")
    folder = Path(directory)
    if folder.resolve() != folder:
        raise ValueError("Absolute output directory without links required")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    samples = []
    start = clock().isoformat()
    with (folder / "minutes.jsonl").open("x", encoding="utf-8", newline="\n") as f:

        def drive(number, due):
            progress = {"minute": number, "stage": "setup"}
            try:
                return minute(
                    url,
                    ca,
                    credentials,
                    folder,
                    number,
                    progress=progress,
                    origin=due,
                )
            except BaseException as exc:
                progress.update(error=type(exc).__name__, end=clock().isoformat())
                try:
                    dest = (folder / "interrupted.json").open(
                        "x", encoding="ascii", newline="\n"
                    )
                except FileExistsError:
                    dest = (folder / f"interrupted-{number}.json").open(
                        "x", encoding="ascii", newline="\n"
                    )
                with dest:
                    dest.write(json.dumps(progress) + "\n")
                raise

        t0 = time.perf_counter()
        for item in scheduled(minutes, t0, 60, drive, guard):
            number = item["minute"]
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
            f.flush()
            samples.append(item)
            if number == 1 or number % 10 == 0:
                print(
                    "QA minutes",
                    number,
                    "rows",
                    number * 1200,
                    "HTTP p95",
                    item["post_p95_ms"],
                    flush=True,
                )
        elapsed = wait_until(t0 + minutes * 60) - t0
    latency = [ms for item in samples for ms in item["http_ms"]]
    stats = {
        "start": start,
        "end": clock().isoformat(),
        "minutes": minutes,
        "seconds": round(elapsed, 3),
        "total": 1200 * minutes,
        "requested_eps": 20,
        "measured_eps": round(1200 * minutes / elapsed, 3),
        "median_http_ms": round(statistics.median(latency), 3),
        "p95_http_ms": pctl(latency, 0.95),
        "worst_http_ms": max(latency),
    }
    (folder / "client.json").write_text(
        json.dumps(stats, indent=2) + "\n", encoding="ascii"
    )
    return samples


def main():
    import argparse
    import getpass

    p = argparse.ArgumentParser(
        description="Synthetic flow, only on a dedicated SOC 0.1.6 QA server"
    )
    p.add_argument("--isolated-qa", action="store_true", required=True)
    p.add_argument("--lab-url", required=True)
    p.add_argument("--ca", required=True, type=Path)
    p.add_argument("--admin", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--minutes", type=int, required=True)
    args = p.parse_args()
    target(args.lab_url, args.minutes)
    credentials = {"login": args.admin, "password": getpass.getpass("SOC > ")}
    exercise(args.lab_url, args.ca, credentials, args.output.resolve(), args.minutes)


if __name__ == "__main__":
    main()
