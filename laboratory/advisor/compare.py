"""Offline reproducibility run for an explicitly selected, pinned GGUF. No network."""

import argparse
import hashlib
import json
import os
import statistics
import time
from pathlib import Path

import engine
from media import download
from pins import BASE, PIN, require, verify
from policy import allowed
from score import answer

MORE = json.loads((BASE / "alternatives.json").read_bytes())
CANDIDATES = {"q8": PIN["model"], "ru": MORE[0], "q4": MORE[1], "nano": MORE[2]}
PRIMARY = "q8"


def measure_peak():
    # Sample PeakWorkingSetSize on the decoder process only, after process completion.
    # Run this measurement in a dedicated single-threaded benchmark process.
    if os.name != "nt":
        return
    import ctypes
    from ctypes import wintypes

    original = engine.subprocess.Popen

    class Decoder(original):
        def __exit__(self, *args):
            if self.poll() is not None:
                memory = (ctypes.c_uint64 * 10)()
                ctypes.cast(ctypes.byref(memory), ctypes.POINTER(ctypes.c_uint32))[0] = ctypes.sizeof(memory)
                ok = ctypes.windll.psapi.GetProcessMemoryInfo(
                    wintypes.HANDLE(int(self._handle)), ctypes.byref(memory), ctypes.sizeof(memory)
                )
                require(ok, "Cannot read working set")
                measure_peak.value = memory[1]
            return super().__exit__(*args)

    engine.subprocess.Popen = Decoder


def benchmark(media, folder, key, question_set):
    questions = BASE / (question_set + ".json")
    data = json.loads(questions.read_bytes())
    row = CANDIDATES[key]
    path = (media if key == PRIMARY else folder) / row["name"]
    verify(path, row)
    results = []
    measure_peak()
    with engine.verified_cpu(media) as baseline:
        classify = engine.CPU(baseline.executable, path)
        for i, (expected, question) in enumerate(data, 1):
            # This controlled test measures even the questions rejected in the UI.
            start = time.monotonic()
            prediction = classify(question, "none")
            duration = int((time.monotonic() - start) * 1000)
            payload = {
                "case": {
                    "kind": "incident",
                    "origin": "reference",
                    "rule": "auth-chain",
                    "priority": 0,
                    "occurrences": 0,
                },
                "question": question,
                "previous": "none",
            }
            applied = answer(payload, lambda q, p, tag=prediction: tag)
            actual = applied["intent"]
            print(key, i, expected, prediction, actual, duration, flush=True)
            results.append(
                dict(
                    id=i,
                    expected=expected,
                    model=prediction,
                    final=actual,
                    prefilter=not allowed(question, "none"),
                    ms=duration,
                    peak_bytes=getattr(measure_peak, "value", None),
                )
            )
    seconds = sorted(i["ms"] for i in results)
    return dict(
        candidate=key,
        size=row["size"],
        sha256=row["sha256"],
        engine=hashlib.sha256((BASE / "engine.py").read_bytes()).hexdigest(),
        classifier=hashlib.sha256((BASE / "policy.py").read_bytes()).hexdigest(),
        questions=hashlib.sha256(questions.read_bytes()).hexdigest(),
        model_correct=sum(r["expected"] == r["model"] for r in results),
        with_policy=sum(r["expected"] == r["final"] for r in results),
        total=len(results),
        median_ms=statistics.median(seconds),
        maximum_ms=max(seconds),
        peak_bytes=max(r["peak_bytes"] or 0 for r in results),
        rows=results,
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("command", choices=("fetch", "benchmark"))
    cli.add_argument("candidate", choices=CANDIDATES)
    cli.add_argument("media", type=Path)
    cli.add_argument("work", type=Path)
    cli.add_argument("--questions", choices=("questions", "followup", "control"), default="questions")
    cli.add_argument("--prompt", choices=("short", "dialog"), default="short")
    args = cli.parse_args()
    if args.candidate == "nano":
        from alternate_prompt import nano, nano_dialog

        engine.prompt = nano_dialog if args.prompt == "dialog" else nano
    elif args.prompt != "short":
        from alternate_prompt import prompt

        engine.prompt = prompt
    folder = args.work.absolute()
    media = args.media.absolute()
    require(
        folder == folder.resolve()
        and not folder.is_relative_to(BASE)
        and media == media.resolve()
        and not media.is_relative_to(BASE),
        "External folders required",
    )
    folder.mkdir(parents=True, exist_ok=True)
    if args.command == "fetch":
        download(media if args.candidate == PRIMARY else folder, CANDIDATES[args.candidate])
        return
    require(os.name == "nt", "Windows x64 benchmark")
    report = folder / (args.candidate + "-" + args.prompt + "-" + args.questions + ".json")
    require(not report.exists(), "Choose a clean benchmark directory")
    value = benchmark(media, folder, args.candidate, args.questions)
    value["prompt"] = args.prompt
    value["prompt_fingerprint"] = hashlib.sha256(engine.prompt("Что проверить?", "none")).hexdigest()
    with report.open("x", encoding="utf-8", newline="\n") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print({k: v for k, v in value.items() if k != "rows"})


if __name__ == "__main__":
    main()
