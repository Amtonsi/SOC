"""Reconstruct and compare the two sets of frozen replies without a server or a model."""

from collections import Counter
from pathlib import Path
import json
import math
import statistics

import dialogue
import handover
import scenarios as sc
import shift
from pins import require

BASE = Path(__file__).resolve().parent
SUITES = (("scenarios", None), ("dialogue", dialogue), ("shift", shift), ("handover", handover))


def recover(host, suite, module):
    report = json.loads((BASE / (suite + "-" + host + ".json")).read_bytes())
    rows = sc.trial(report["rows"], **({suite: True} if module else {}))
    require(report == dict(sc.envelope(rows), utc=report["utc"]), "Invalid report")
    pos = 0
    for name, case, pairs, _ in sc.scenarios():
        if module:
            if name not in module.TURNS:
                continue
            pairs = module.TURNS[name]
        previous = "none"
        for turn, (_, question) in enumerate(pairs, 1):
            row = rows[pos]
            pos += 1
            request = dict(case=case, question=question, previous=previous)
            require(row["request_sha256"] == sc.sha(sc.encode(request)), "Request differs")
            for label in sc.LABELS:
                reply = sc.replay(request, label)
                if sc.sha(sc.encode(reply)) == row["response_sha256"]:
                    break
            else:
                raise ValueError("No matching response")
            previous = reply["intent"]
            yield (suite, name, turn), request, reply, row
    require(pos == len(rows), "Rows omitted")


def compare():
    results = dict(windows=[], centos=[])
    mismatches = []
    for suite, module in SUITES:
        runs = [recover(host, suite, module) for host in results]
        for left, right in zip(*runs, strict=True):
            label, request, x, w = left
            other, peer, y, c = right
            require(label == other and sc.encode(request) == sc.encode(peer), "Input mismatch")
            results["windows"].append(w)
            results["centos"].append(c)
            if sc.encode(x) != sc.encode(y):
                methods = (x.pop("via"), y.pop("via"))
                require(methods[0] != methods[1] and sc.encode(x) == sc.encode(y), "Content mismatch")
                mismatches.append((*label, *methods))
    for host, rows in results.items():
        times = sorted(r["ms"] for r in rows if r["via"] in ("guard", "model"))
        summary = sc.summary(rows)
        require(len(rows) == summary["correct"] == 224, "Topic mismatch")
        require(summary["blocked"] == 28 and summary["changes"] == 16, "Policy mismatch")
        require(summary["references"] == 6 and len(times) == 190, "Unexpected decoder count")
        print(host, "routes", dict(Counter(r["via"] for r in rows)))
        print(host, "median, p95 and max (ms)", statistics.median(times), times[math.ceil(.95 * len(times)) - 1], max(times))
    require(mismatches == [("dialogue", "switch", 3, "model", "guard")], "Routing evidence changed")
    print("Requests 224/224. Full responses 223/224. Content without via 224/224.")
    print("Only differing field: via", mismatches[0])


if __name__ == "__main__":
    compare()
