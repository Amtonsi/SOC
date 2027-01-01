"""Verify SOC archives, the historical M trial and Docker delivery. Read only, no extraction."""

import argparse
import io
import json
import re
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

if __package__:
    from .history import CATALOG, check, digest, examine, require
else:
    from history import CATALOG, check, digest, examine, require

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
MEASURED = "5510aeb4247d20c2387731776e6d0c75d1917c3df09b683c812cea6d618b75a2"
INTERMEDIATE = "e6c68d278cba06d18d5833623e1241fda5dd0fa0e5650fcd9a61a0a1d183c9f5"
PREVIOUS = "945f5f8c38e6a202594c9094596bfda257d28dc872ed8e8c2c739fed3a01aa32"
CURRENT = "a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3"
INSTALL_M = "322dc582383e1546d204920331d59f98dfebf847cc2d03a3a67d9a8ac4560de4"
INSTALL = "068eb8b27259e64b3ab5155599ad6a654b9f4e3b7abb12a721941cd8256dde19"
EARLIER = "5dec687e975c4573ee5d0410d7f59e0c0438e5e87fb978bf50ecaa944dbc9b66"
M_SERIES = "20e55d99b701cde9708e82529f8b05b6cc94b32ba26a2e58647fac2bac363625"
GENERATED = {"CONTENTS.json", "SHA256SUMS", "docs/SOC.html"}
FROM_L = GENERATED | {"tests/test_onboarding.py"}
FROM_K = FROM_L | {"tests/test_backup_readiness.py"}
FROM_M = GENERATED | {
    "soc/wazuh.py",
    "README.md",
    "tools/guide.py",
    "docs/chapters/adapters.html",
    "docs/chapters/deploy.html",
}
ADDED_N = {"tests/test_z_windows_marker.py"}


def members(raw, expected, size, inputs):
    require(len(raw) == size, "Archive size")
    require(digest(raw) == expected, "Archive SHA-256")
    require(examine(raw, "0.1.6") == inputs + len(GENERATED), "SOC version and manifest")
    files = {}
    contents = {}
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as source:
        for member in source:
            if not member.isfile():
                continue
            name = member.name.partition("/")[2]
            data = source.extractfile(member).read()
            files[name] = (member.mode, digest(data), len(data))
            if name == "CONTENTS.json":
                contents = json.loads(data)
    require(GENERATED <= files.keys() and len(files.keys() - GENERATED) == inputs, "Release inputs")
    listed = {
        name: {"bytes": length, "sha256": sha}
        for name, (_, sha, length) in files.items()
        if name not in {"CONTENTS.json", "SHA256SUMS"}
    }
    require(
        contents.get("version") == "0.1.6" and contents.get("files") == listed,
        "CONTENTS.json",
    )
    return files


def differences(label, before, after, expected, added=frozenset(), *, unchanged_bytes=None):
    common = before.keys() & after.keys()
    changed = {name for name in common if before[name] != after[name]}
    removed = before.keys() - after.keys()
    new = after.keys() - before.keys()
    require(not removed, f"{label} · removed files {sorted(removed)}")
    require(new == added, f"{label} · added files mismatch {sorted(new ^ added)}")
    require(changed == expected, f"{label} · changed files mismatch {sorted(changed ^ expected)}")
    same = common - changed
    size = sum(before[name][2] for name in same)
    if unchanged_bytes is not None:
        require(size == unchanged_bytes, f"{label} · unchanged bytes {size}")
    print(f"{label} · совпали содержимое и права {len(same)} из {len(common)} общих файлов, {size} байт.")
    for name in sorted(changed):
        print("Изменён", name)
    for name in sorted(added):
        print("Добавлен", name)


def previous():
    raw = (BASE / "earlier.json").read_bytes()
    require(digest(raw) == EARLIER, "Historical observations")
    data = json.loads(raw)
    rows = {entry["id"]: entry for entry in data["checks"]}
    require(len(rows) == len(data["checks"]) == 25, "Separate historical checks")
    for name, row in rows.items():
        expected = INTERMEDIATE if name == "SUITE-L" else MEASURED
        require(row["version"] == "0.1.6" and row["sha256"] == expected, name)
        require(
            row["original_sha256"]
            and all(re.fullmatch("[0-9a-f]{64}", x) for x in row["original_sha256"]),
            name,
        )
    counts = Counter(r["status"] for r in rows.values())
    require(counts == {"PASS": 21, "FAIL": 3, "BLOCKED": 1}, "Historical results")
    require(rows["BENCH-000"]["status"] == "BLOCKED", "Interrupted run")
    for name in ("BENCH-CLOCK", "SUITE-K", "SUITE-L"):
        require(rows[name]["status"] == "FAIL", name)


def series_m():
    # The standalone archive checks do not need the report generator or the current release matrix.
    if __package__:
        from .performance import summarize
    else:
        from performance import summarize

    require(re.fullmatch("[0-9a-f]{64}", M_SERIES), "Missing series-m.json SHA-256")
    raw = (BASE / "series-m.json").read_bytes()
    require(digest(raw) == M_SERIES, "series-m.json SHA-256")
    board = summarize(json.loads(raw), PREVIOUS)
    print(f"Редакция M · проверено минут {len(board['series'])}, событий {board['counts']['sent']}.")


def delivery(files, release, path, expected, compatibility):
    # Git normalizes the newlines in the original Windows record.
    require(re.fullmatch("[0-9a-f]{64}", expected), "Missing Windows record SHA-256 · " + path.name)
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    require(digest(raw.replace(b"\n", b"\r\n")) == expected, "Windows delivery record · " + path.name)
    record = json.loads(raw)
    require(
        record["version"] == "0.1.6"
        and record["release"] == release
        and record["status"] == "PASS"
        and record["absent_before_load"] is True
        and record["running_unchanged"] == 11
        and record["recreate"] is True,
        "Delivery result",
    )
    home = ROOT / "laboratory/advisor"
    pins = json.loads((home / "models.lock.json").read_bytes())
    meta = json.loads((home / "image.lock.json").read_bytes())
    require(pins["soc_sha256"] == MEASURED, "Assistant measurements")
    require(record["imageId"] == meta["imageId"] and record["tag"] == meta["tag"], "Image ID")
    require(record["assistant"] == pins["version"] == "0.1.0", "Assistant version")
    assets = {
        pins["model"]["name"]: record["model_sha256"],
        meta["image"]["name"]: record["image_sha256"],
    }
    require(record["model_sha256"] == pins["model"]["sha256"], "Model SHA-256")
    require(record["image_sha256"] == meta["image"]["sha256"], "Image SHA-256")
    require(
        assets.items() <= record["hashes"].items()
        and "compatibility.py" in record["hashes"]
        and len(record["hashes"]) == 18,
        "Payload",
    )
    for name, pin in record["hashes"].items():
        if name not in assets:
            local = compatibility if name == "compatibility.py" else home / name
            require(digest(local.read_bytes()) == pin, name)
    for name in ("ops/inputs.py", "config/rules.json"):
        require(digest((ROOT / name).read_bytes()) == files[name][1], name)
    print(f"{path.name} · сверены 16 файлов и два хеша из ведомостей.")


def compare(history, current):
    previous()
    check(history)
    catalog = json.loads(CATALOG.read_bytes())
    require(catalog["current"] == "0.1.6" and catalog["current_sha256"] == CURRENT, "Current release")
    names = {item["revision"]: item["path"] for item in catalog["archives"]}
    require(len(names) == len(catalog["archives"]) == 19, "Historical revisions")
    with zipfile.ZipFile(history) as source:
        k = members(source.read(names["0.1.6-k"]), MEASURED, 5_110_168, 232)
        intermediate = members(source.read(names["0.1.6-l"]), INTERMEDIATE, 5_110_168, 232)
        m = members(source.read(names["0.1.6-m"]), PREVIOUS, 5_110_168, 232)
    require(current.stat().st_size == 5_130_653, "Current release size")
    n = members(current.read_bytes(), CURRENT, 5_130_653, 233)
    differences("K → L", k, intermediate, FROM_K)
    differences("L → M", intermediate, m, FROM_L)
    differences("K → M", k, m, FROM_K)
    differences("M → N", m, n, FROM_M, ADDED_N, unchanged_bytes=1_937_238)
    differences("K → N", k, n, FROM_K | FROM_M, ADDED_N, unchanged_bytes=1_901_446)
    differences("L → N", intermediate, n, FROM_L | FROM_M, ADDED_N, unchanged_bytes=1_905_998)
    series_m()
    delivery(m, PREVIOUS, BASE / "advisor-delivery-m.json", INSTALL_M, BASE / "compatibility_m.py")
    delivery(n, CURRENT, BASE / "advisor-delivery.json", INSTALL, ROOT / "laboratory/advisor/compatibility.py")
    print("Модель и образ при этой проверке не открываются.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("history", type=Path)
    parser.add_argument("release", type=Path)
    args = parser.parse_args()
    compare(args.history, args.release)
