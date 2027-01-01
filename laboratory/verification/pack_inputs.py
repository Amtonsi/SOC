"""Validate laboratory sources and published historical extracts directly from archive inputs."""

import ast
from collections import Counter
from datetime import datetime, timedelta
import hashlib
import json
import re


STAND = "laboratory/stand/"
PRIOR = "laboratory/prior/"
HISTORY = "laboratory/history.json"
HISTORY_SHA256 = "dda47cc3e6087e3b375ccc925c6ccd431eb41b08f97f11debb147a0dcc8e474b"
STATES = ("PASS", "FAIL", "BLOCKED", "NOT TESTED")
# Hashes of the four published extracts, separate from their source and installer hashes.
EXTRACTS = {
    "0.1.4.json": "596188b728f171ee77c2ad96446a9a7a53574b53e04f6c68560e8798b5e12e4c",
    "0.1.5.json": "7a75dfae619161950b3e08a28495cdd0c675a817f48514503920ebe4d779773d",
    "0.1.5-access.json": "e0ede8db36c51946a77e23c6ac82aed1490cdd28fb2d05c5c6689899ad03287b",
    "0.1.5-operations.json": "4c35bd99d67d0bbb8f78821825f2ab9b977fd26cbdc8931b0cddcdf2da2fa4b1",
}


def require(ok, label):
    if not ok:
        raise ValueError("Laboratory inputs: " + label)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def blob(files, name):
    item = files.get(name)
    require(isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], bytes)
            and type(item[1]) is bool and item[0], name)
    return item[0]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch("[0-9a-f]{64}", value)


def stand(files):
    names = {path[len(STAND):] for path in files if path.startswith(STAND)}
    require("files.json" in names and 1 < len(names) <= 1500, "stand inventory")
    require(len({name.lower() for name in names}) == len(names), "ambiguous stand paths")
    for name in names:
        require(re.fullmatch(r"[A-Za-z0-9._/-]+", name)
                and all(p not in ("", ".", "..", ".git") for p in name.split("/")), "stand path")
        require(len(blob(files, STAND + name)) <= 4 * 1024**2, STAND + name)
    catalog = json.loads(blob(files, STAND + "files.json"), object_pairs_hook=unique)
    require(type(catalog) is dict and catalog.keys() == names - {"files.json"}, "stand file set")
    for name, record in catalog.items():
        path = STAND + name
        data = blob(files, path)
        require(type(record) is dict and record.keys() == {"template", "bytes", "sha256"}
                and type(record["template"]) is bool and type(record["bytes"]) is int
                and record["bytes"] == len(data) and record["sha256"] == digest(data), path)
        if name.endswith(".py"):
            try:
                ast.parse(data.decode("utf-8-sig"), filename=path)
            except (SyntaxError, UnicodeError):
                raise ValueError("Invalid Python source: " + path) from None


def archives(files):
    raw = blob(files, HISTORY)
    history = json.loads(raw, object_pairs_hook=unique)
    revisions = {f"0.1.{i}" for i in range(6)} | {"0.1.6-" + c for c in "abcdefghijklm"}
    require(history["current"] == "0.1.6" and valid_hash(history["current_sha256"]), HISTORY)
    entries = history["archives"]
    require(isinstance(entries, list) and len(entries) == len(revisions), HISTORY)
    hashes = {}
    for entry in entries:
        key = entry["revision"]
        version, _, suffix = key.partition("-")
        group = "development" if suffix else "previous"
        require(key in revisions and key not in hashes and entry["category"] == group
                and entry["version"] == version and entry["path"] == f"{group}/{key}/SOC-{version}.tar.gz"
                and type(entry["files"]) is int and 0 < entry["files"] <= 1000
                and type(entry["bytes"]) is int and 0 < entry["bytes"] < 12 * 1024**2
                and valid_hash(entry["sha256"]), HISTORY)
        hashes[key] = entry["sha256"]
    require(len(set(hashes.values()) | {history["current_sha256"]}) == len(revisions) + 1, HISTORY)
    require(digest(raw) == HISTORY_SHA256, "published archive catalog")
    return hashes


def counts(statuses):
    totals = Counter(statuses.values())
    return {state: totals[state] for state in STATES}


def prior(files, hashes):
    names = {path[len(PRIOR):] for path in files if path.startswith(PRIOR)}
    require(names == set(EXTRACTS) | {"README.md"}, "prior file set")
    expected = [["Протокол", "Проверки", *STATES, "Различных SHA-256 первичных файлов"]]
    outcomes = {}
    for name, checksum in EXTRACTS.items():
        raw = blob(files, PRIOR + name)
        doc = json.loads(raw, object_pairs_hook=unique)
        version = name.removesuffix(".json").split("-")[0]
        require(doc["version"] == version and doc["sha256"] == hashes[version]
                and valid_hash(doc["original_sha256"]) and isinstance(doc["checks"], list), name)
        statuses, references = {}, set()
        fields = ["name", "expected", "actual"]
        if name != "0.1.5-access.json":
            fields.append("class")
        for row in doc["checks"]:
            key = row["id"]
            require(re.fullmatch("[A-Z][A-Z0-9-]{2,46}", key) and key not in statuses
                    and row["version"] == version and row["sha256"] == hashes[version]
                    and row["status"] in STATES and datetime.fromisoformat(row["at"]).utcoffset() == timedelta(0)
                    and all(isinstance(row[k], str) and row[k].strip() for k in fields), name)
            if name == "0.1.5-operations.json":
                require(row["area"] and isinstance(row["replaces"], list)
                        and all(statuses[old] == "FAIL" and row["status"] == "PASS" for old in row["replaces"]), name)
            statuses[key] = row["status"]
            require(isinstance(row["references"], list) and row["references"], name)
            for ref in row["references"]:
                require(ref.keys() == {"type", "sha256"} and valid_hash(ref["sha256"])
                        and ref["type"] in ("log", "json", "jsonl", "png", "csv", "txt", "pdf", "md"), name)
                references.add(ref["sha256"])
        summary = counts(statuses)
        require(statuses and summary == doc["summary"], name)
        if name == "0.1.5-access.json":
            amended = outcomes["0.1.5.json"].copy()
            require(amended["W11-005"] == "BLOCKED" and statuses["W11-005-R1"] == "PASS", name)
            amended["W11-005"] = statuses["W11-005-R1"]
            require(counts(amended) == doc["effective_summary"], name)
        outcomes[name] = statuses
        expected.append([f"[{doc['heading']}]({name})", str(len(statuses)),
                         *(str(summary[s]) for s in STATES), str(len(references))])
        require(digest(raw) == checksum, "published extract " + name)
    readme = blob(files, PRIOR + "README.md").decode("utf-8")
    table = [[s.strip() for s in line.strip().strip("|").split("|")]
             for line in readme.splitlines() if line.strip().startswith("|")]
    require(len(table) == len(expected) + 1 and len(table[1]) == len(expected[0])
            and all(re.fullmatch(r":?-{3,}:?", cell) for cell in table[1])
            and table[:1] + table[2:] == expected and "(../history.json)" in readme, "prior README")


def check(files):
    """Check the {path: (bytes, executable)} mapping from archives.inputs without filesystem access."""
    require(isinstance(files, dict) and all(isinstance(k, str) for k in files), "archive input")
    try:
        stand(files)
        prior(files, archives(files))
    except (KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError):
        raise ValueError("Malformed laboratory inputs") from None
