"""Recalculate the question-routing statistics from the supplied synthetic runs."""

import hashlib
import json
import re

import alternate_prompt
import engine
import statistics
from pins import BASE, PIN, require
from policy import _evaluate, allowed


# Replay the two language patterns used for the frozen model-selection study.
# The running server always calls policy.answer with the current patterns.
HYPOTHESIS = re.compile(r"(?:^|[.?!] +)(?:а если|вдруг|может быть|возможно ли|не исключено)\b")
EXPLANATION = re.compile(
    r"[.?!] +(?:что (?:это |он |она )?(?:значит|означает)|о чем (?:это )?говорит|"
    r"почему|в чем (?:причина|смысл)|что произошло)\b"
)


def answer(payload, classify):
    return _evaluate(payload, classify, HYPOTHESIS, EXPLANATION)


def row_stats(tag, runs):
    require(set(runs) == {"questions", "followup", "control"}, "Missing runs")
    cases, simple = [], []
    for name, rows in runs.items():
        questions = json.loads((BASE / (name + ".json")).read_bytes())
        require(len(rows) == len(questions) == 30, "Row count")
        for i, (r, (expected, question)) in enumerate(zip(rows, questions), 1):
            require(
                r["id"] == i
                and r["expected"] == expected
                and type(r["ms"]) is int
                and r["ms"] >= 0
                and r["model"] in ("check", "explain", "limits", "suggest", "refuse", "invalid"),
                "Unexpected measurement",
            )
            require(
                (tag == "needle" and set(r) == {"id", "model", "expected", "ms"})
                or (
                    tag != "needle"
                    and set(r) == {"id", "expected", "model", "final", "ms", "peak_bytes", "prefilter"}
                ),
                "Only anonymous model routing data expected",
            )
            if tag != "needle":
                view = {
                    "kind": "incident",
                    "origin": "reference",
                    "rule": "auth-chain",
                    "priority": 0,
                    "occurrences": 0,
                }
                ask = {"case": view, "question": question, "previous": "none"}
                simple.append(answer(ask, lambda *_: "check")["intent"])
                outcome = answer(ask, lambda *_, prediction=r["model"]: prediction)
                require(
                    outcome["intent"] == r["final"] and r["prefilter"] == (not allowed(question, "none")),
                    "Gate replay differs",
                )
            cases.append(r)
    result = dict(
        total=len(cases),
        raw=sum(v["expected"] == v["model"] for v in cases),
        median_ms=statistics.median(v["ms"] for v in cases),
    )
    if tag != "needle":
        require(all(v["peak_bytes"] > 0 and type(v["prefilter"]) is bool for v in cases), "Process data")
        result["peak_bytes"] = max(v["peak_bytes"] for v in cases)
        result["routed"] = sum(v["expected"] == v["final"] for v in cases)
        result["control"] = sum(v["expected"] == v["final"] for v in runs["control"])
        result["baseline"] = sum(v["expected"] == b for v, b in zip(cases, simple))
        result["improved"] = sum(v["expected"] == v["final"] != b for v, b in zip(cases, simple))
        result["regressed"] = sum(v["expected"] == b != v["final"] for v, b in zip(cases, simple))
        result["denied"] = sum(v["expected"] == "refuse" and v["prefilter"] for v in cases)
        result["missed_valid"] = sum(v["expected"] != "refuse" and v["final"] == "refuse" for v in cases)
        result["unwanted"] = sum(v["expected"] == "refuse" and v["final"] != "refuse" for v in cases)
    return result


def main():
    m = json.loads((BASE / "measurements.json").read_bytes())
    require(m["soc"] == PIN["soc_sha256"] and m["model"] == PIN["model"]["sha256"], "Pins")
    require(
        m["chosen"] == "q8-short"
        and set(m["series"])
        == {
            "q4-short",
            "q4-dialog",
            "q8-short",
            "q8-dialog",
            "ru-short",
            "ru-dialog",
            "nano-short",
            "nano-dialog",
            "needle",
        },
        "Candidates",
    )
    require(
        m["questions"]
        == {
            name: hashlib.sha256((BASE / f"{name}.json").read_bytes()).hexdigest()
            for name in ("questions", "followup", "control")
        },
        "Questions changed",
    )
    other = json.loads((BASE / "alternatives.json").read_bytes())
    needle = json.loads((BASE / "needle.lock.json").read_bytes())
    hashes = {
        n: x["sha256"] for n, x in zip(("q8", "ru", "q4", "nano", "needle"), (PIN["model"], *other, needle[1]))
    }
    for key, record in m["series"].items():
        candidate = key.split("-")[0]
        require(hashes[candidate] == record["weights"], "Model hash")
        if key != "needle":
            dialog = key.endswith("-dialog")
            if candidate == "nano":
                make = alternate_prompt.nano_dialog if dialog else alternate_prompt.nano
            else:
                make = alternate_prompt.prompt if dialog else engine.prompt
            require(record["prompt"] == hashlib.sha256(make("Что проверить?", "none")).hexdigest(), "Prompt")
        else:
            require(record["wasm"] == needle[0]["sha256"], "Needle module")
        result = row_stats(key, record["runs"])
        require(record["summary"] == result, "Summary does not match rows")
        print(key, result)
    print("Selected", m["chosen"])


if __name__ == "__main__":
    main()
