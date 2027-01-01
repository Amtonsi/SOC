"""Purely synthetic unit tests for the offline chart. No lab records or browser required."""

from datetime import datetime, timedelta, timezone
import hashlib
import json
import unittest

if __package__:
    from . import report
else:
    import report

perf = report.performance


def sample(minutes=perf.MINUTES):
    def n(repeated):
        return dict.fromkeys(("p50", "p95", "p99", "max"), repeated)
    return {
        "release": "0" * 64,
        "synthetic": True,
        "seconds": minutes * 60.0,
        **({"measured_eps": 20.0} if minutes == perf.MINUTES else {}),
        "source_sha256": {k: hashlib.sha256(k.encode()).hexdigest() for k in perf.SOURCES},
        "index_ack_ms": n(600),
        "minutes": [
            {
                "minute": i, "counts": dict.fromkeys(perf.COUNTS, 1200),
                "http_ms": ([23.25] * 60 if i < minutes else [23.25] * 55 + [555] * 5),
                "index_ack_ms": n(600), "repeat_exported": 1200,
            }
            for i in range(1, minutes + 1)
        ],
        "resources": [
            {
                "elapsed": i * 5, "interval_s": 5, "cpu_percent": 55 if i == 5 else 1,
                "available_mib": 8950, "containers_mib": 4000 + i % 90,
                "data_mib": 800 + i // 12 if i % 12 == 0 else None,
            }
            for i in range(minutes * 12 + 1)
        ],
    }


def extracts(data, partial=False):
    """Exercise the real public projection with synthetic records, without writing files."""
    records = dict(version=report.release.VERSION, sha256=data["release"], offline_sha256="f" * 64,
                   versions={"test": "1"}, checks=[])
    files = {}
    for i in range(1, 2 if partial else 7):
        check = f"BENCH-{i:03d}"
        proof = []
        for name, case in perf.SOURCES.items():
            if case == check:
                path = "proof/long-" + name + (".log" if name.endswith(".jsonl") else "")
                files[path] = data["source_sha256"][name]
                proof.append(path)
        if i == 4:
            files["proof/long-other.json"] = "e" * 64
            proof.append("proof/long-other.json")
        records["checks"].append({
            "id": check, "at": "2026-01-01T00:00:00Z", "name": "Test", "class": "Lab", "status": "PASS",
            "expected": "OK", "actual": "OK", "proof": proof, "version": records["version"],
            "sha256": data["release"],
        })
    docs, _ = report.references(records, files)
    return [json.loads(body) for body in docs.values()]


class TestPerformance(unittest.TestCase):
    def test_ten_minute_projection_and_charts(self):
        data = sample()
        data["release"] = report.matrix.RELEASE
        self.assertEqual(data["release"], perf.CURRENT_RELEASE)
        files = self.sources(data)
        series = perf.extract(files.__getitem__, data["release"])
        self.assertEqual(series["minutes"], data["minutes"])
        self.assertEqual(sum(m["repeat_exported"] for m in series["minutes"]), 12000)
        board = perf.summarize(series, data["release"])
        self.assertEqual((len(board["series"]), board["frames"], board["measured_eps"]), (10, 600, 20))
        self.assertEqual(board["counts"], dict.fromkeys(perf.COUNTS, 12000))
        self.assertEqual(board["resource"]["samples"], 121)
        self.assertEqual(board["resource"]["data_delta_mib"], 10)
        self.assertEqual(board["series"][-1]["http"]["p95"], 555)
        self.assertEqual(board["http_ms"]["p95"], 23.25)
        page = perf.html(series, data["release"])
        for value in ('data-minutes="10"', "Десять минут под нагрузкой", "600 пакетов по 20 событий",
                      "10 выгрузок CSV", 'max="10"', "Все 10 минут в таблице", "12 000", "Синтетический поток"):
            self.assertIn(value, page)
        self.assertEqual(page.count("<tr><td>"), 10)
        self.assertEqual(page.count("".join(f"<span>{n}</span>" for n in (1, 3, 5, 8, 10))), 4)

    def test_release_cannot_swap_short_and_historical_profiles(self):
        short, long = sample(10), sample(120)
        long["measured_eps"] = 20
        for release in perf.HISTORICAL_RELEASES:
            with self.subTest(release=release):
                long["release"] = short["release"] = release
                page = perf.html(long, release)
                self.assertIn("Два часа под нагрузкой", page)
                self.assertIn("120 выгрузок CSV", page)
                self.assertIn('max="120"', page)
                self.assertEqual(page.count("<tr><td>"), 120)
                with self.assertRaisesRegex(ValueError, "Historical trial duration"):
                    perf.summarize(short, release)
                with self.assertRaisesRegex(ValueError, "Historical trial duration"):
                    perf.extract(self.sources(short).__getitem__, release)
        long["release"] = perf.CURRENT_RELEASE
        with self.assertRaisesRegex(ValueError, "Current trial duration"):
            perf.summarize(long, long["release"])
        with self.assertRaisesRegex(ValueError, "Current trial duration"):
            perf.extract(self.sources(long).__getitem__, long["release"])

    def test_profile_length_and_resource_coverage(self):
        for length in (9, 11, 60, 119, 121):
            with self.subTest(length=length), self.assertRaisesRegex(ValueError, "Minute coverage"):
                perf.summarize(sample(length), "0" * 64)
        data = sample()
        long = sample(120)
        for series, rows in ((data, long["resources"]), (long, data["resources"]),
                             (data, data["resources"][:-1]), (data, data["resources"][1:])):
            with self.subTest(length=len(rows)), self.assertRaises(ValueError):
                perf.summarize({**series, "resources": rows}, series["release"])
        del data["measured_eps"]
        with self.assertRaisesRegex(ValueError, "EPS"):
            perf.summarize(data, data["release"])

    def test_short_duration_and_eps_boundaries(self):
        data = sample()
        for elapsed, expected in ((600.0149, 20.0), (600.0151, 19.999), (590, 20.339), (610, 19.672)):
            with self.subTest(elapsed=elapsed):
                data.update(seconds=round(elapsed, 3), measured_eps=round(12000 / elapsed, 3))
                self.assertEqual(perf.summarize(data, data["release"])["measured_eps"], expected)
        for seconds, rate in ((600.014, 19.999), (600.016, 20.0), (589.999, 20.339),
                              (610.001, 19.672), (7200.0, 1.667)):
            with self.subTest(seconds=seconds), self.assertRaisesRegex(ValueError, "EPS|duration"):
                data.update(seconds=seconds, measured_eps=rate)
                perf.summarize(data, data["release"])

    def test_inconsistent_trial_sources(self):
        data = sample()
        files = self.sources(data)
        for name, field, value in (
            ("metrics.json", "minutes", 120), ("metrics.json", "frames", 7200),
            ("metrics.json", "counts", dict.fromkeys(perf.COUNTS, 144000)),
            ("metrics.json", "counts", dict.fromkeys(perf.COUNTS, 12000.0)),
            ("repeat-exports.json", "identical", 120), ("repeat-exports.json", "events", 144000),
        ):
            with self.subTest(name=name, field=field), self.assertRaises(ValueError):
                changed = json.dumps({**json.loads(files[name]), field: value}).encode()
                perf.extract({**files, name: changed}.__getitem__, data["release"])
        for name in ("index-final.json", "index-after-reboot.json", "repeat-exports.json"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Incomplete checks"):
                stage = json.loads(files[name])
                stage["series"].pop()
                perf.extract({**files, name: json.dumps(stage).encode()}.__getitem__, data["release"])
        repeat = json.loads(files["repeat-exports.json"])
        repeat["series"][-1]["events"] = 1199
        with self.assertRaisesRegex(ValueError, "Trial count events"):
            perf.extract({**files, "repeat-exports.json": json.dumps(repeat).encode()}.__getitem__, data["release"])
        index = json.loads(files["index-final.json"])
        index["total"]["received"] = 144000
        files["index-final.json"] = json.dumps(index).encode()
        files["index-after-reboot.json"] = json.dumps(index, sort_keys=True).encode()
        with self.assertRaisesRegex(ValueError, "Trial count received"):
            perf.extract(files.__getitem__, data["release"])

    def test_duplicate_minute_even_when_both_exports_agree(self):
        data = sample()
        files = self.sources(data)
        rows = [json.loads(line) for line in files["minutes.jsonl"].splitlines()]
        repeated = json.loads(files["repeat-exports.json"])
        rows[-1]["export_sha256"] = repeated["series"][-1]["sha256"] = rows[0]["export_sha256"]
        files["minutes.jsonl"] = "\n".join(map(json.dumps, rows)).encode()
        files["repeat-exports.json"] = json.dumps(repeated).encode()
        with self.assertRaisesRegex(ValueError, "Distinct minute records"):
            perf.extract(files.__getitem__, data["release"])

    def test_missing_aggregate_counts_only_in_legacy_exports(self):
        for count in (10, 120):
            data = sample(count)
            data["measured_eps"] = 20
            files = self.sources(data)
            repeated = json.loads(files["repeat-exports.json"])
            del repeated["events"], repeated["identical"]
            for row in repeated["series"]:
                del row["events"]
            files["repeat-exports.json"] = json.dumps(repeated).encode()
            if count == 10:
                with self.assertRaisesRegex(ValueError, "Trial count"):
                    perf.extract(files.__getitem__, data["release"])
            else:
                result = perf.extract(files.__getitem__, data["release"])
                self.assertEqual(len(result["minutes"]), 120)

    def test_distinguish_run_percentiles_from_minute_percentiles(self):
        board = perf.summarize(sample(120), "0" * 64)
        self.assertEqual(len(board["series"]), 120)
        self.assertEqual(board["series"][-1]["http"]["p95"], 555)
        self.assertEqual(board["http_ms"]["p95"], 23.25)
        self.assertEqual(board["http_ms"]["max"], 555)
        self.assertEqual(board["index_ack_ms"]["max"], 600)
        self.assertEqual(board["series"][0]["cpu_peak"], 55)
        self.assertEqual(board["resource"]["cpu_peak"], 55)
        self.assertEqual(board["resource"]["data_delta_mib"], 120)
        self.assertEqual(board["resource"]["samples"], 1441)
        self.assertEqual(board["measured_eps"], 20)
        self.assertEqual(board["frames"], 7200)
        self.assertEqual(board["counts"]["found"], 144000)

    def test_variable_intervals(self):
        data = sample()
        data["resources"][5]["interval_s"] = 6
        data["resources"][6]["interval_s"] = 4
        board = perf.summarize(data, "0" * 64)
        self.assertEqual(board["resource"]["cpu_average"], round(1 + 54 * 6 / 605, 3))

    def test_client_rounds_elapsed_and_rate_independently(self):
        for elapsed, expected in (
            (7200.1799, 20.000), (7200.1801, 19.999),
            (7202.3407, 19.994), (7202.3413, 19.993),
        ):
            with self.subTest(elapsed=elapsed):
                data = sample(120)
                data.update(seconds=round(elapsed, 3), measured_eps=round(144000 / elapsed, 3))
                board = perf.summarize(data, data["release"])
                self.assertEqual(board["measured_eps"], expected)
                self.assertEqual(board["series"][-1]["http"]["p95"], 555)
                self.assertEqual(board["http_ms"]["p95"], 23.25)

    def test_incompatible_rates_and_precision(self):
        for seconds, rate in (
            (7200.179, 19.999), (7200.181, 20.000), (7202.340, 19.993), (7202.342, 19.994),
            (7200.180, 19.998), (7200.180, 20.001), (7200.180, 19.9995),
            (7200.1801, 19.999), (7200.180, "19.999"), (7200.180, None),
        ):
            with self.subTest(seconds=seconds, rate=rate), self.assertRaisesRegex(ValueError, "EPS|duration"):
                data = sample(120)
                data.update(seconds=seconds, measured_eps=rate)
                perf.summarize(data, data["release"])

    def test_older_series_without_measured_rate(self):
        data = sample(120)
        data["seconds"] = 7202.341
        self.assertEqual(perf.summarize(data, data["release"])["measured_eps"], 19.993)

    @staticmethod
    def sources(data):
        count = len(data["minutes"])
        start = datetime(2026, 1, 1, tzinfo=timezone.utc)
        metrics = dict(
            release=data["release"], synthetic=True, status="PASS", identical_after_boot=True,
            start=start.isoformat(), seconds=data["seconds"], measured_eps=data["measured_eps"],
            minutes=count, frames=count * 60, counts=dict.fromkeys(perf.COUNTS, count * 1200),
            resource=perf.resource_summary(data["resources"], count)[0],
            http_ms=dict(p50=23.25, p95=23.25, p99=23.25, max=555), index_ack_ms=data["index_ack_ms"],
        )
        minutes, indexed, repeated = [], [], []
        for row in data["minutes"]:
            m = row["minute"]
            label = f"load-{m:010x}"
            digest = hashlib.sha256(label.encode()).hexdigest()
            minutes.append(dict(minute=m, subject=label, synthetic=True, export_sha256=digest,
                                http_ms=row["http_ms"], sent=1200, accepted=1200, dashboard=1200, exported=1200))
            indexed.append(dict(subject=label, ok=True, id_sha256=digest, index_id_sha256=digest,
                                ack_ms=row["index_ack_ms"], received=1200, indexed=1200,
                                found=1200, raw=1200, uids=1200))
            repeated.append(dict(minute=m, identical=True, sha256=digest, exported=1200, events=1200))
        resources = [
            dict(at=(start + timedelta(seconds=r["elapsed"])).isoformat(), containers=11, vcpu=6,
                 interval_s=r["interval_s"], cpu_percent=r["cpu_percent"], MemAvailable=r["available_mib"],
                 working_set_mib=r["containers_mib"], data_mib=r["data_mib"])
            for r in data["resources"]
        ]
        index = dict(status="PASS", series=indexed, total=dict(ack_ms=data["index_ack_ms"], received=count * 1200))
        return {
            "metrics.json": json.dumps(metrics).encode(),
            "minutes.jsonl": "\n".join(map(json.dumps, minutes)).encode(),
            "resources.jsonl": "\n".join(map(json.dumps, resources)).encode(),
            "index-final.json": json.dumps(index).encode(),
            "index-after-reboot.json": json.dumps(index, sort_keys=True).encode(),
            "repeat-exports.json": json.dumps(dict(
                status="PASS", release=data["release"], synthetic=True, series=repeated,
                identical=count, events=count * 1200,
            )).encode(),
        }

    def test_extract_preserves_client_eps_in_html(self):
        data = sample(120)
        data.update(seconds=7200.180, measured_eps=19.999)
        files = self.sources(data)
        series = perf.extract(files.__getitem__, data["release"])
        self.assertEqual(series["measured_eps"], 19.999)
        self.assertIn("19,999 EPS", perf.html(series, data["release"]))
        metrics = json.loads(files["metrics.json"])
        files["metrics.json"] = json.dumps({**metrics, "measured_eps": 19.998}).encode()
        with self.assertRaisesRegex(ValueError, "EPS"):
            perf.extract(files.__getitem__, data["release"])

    def test_release_and_shape(self):
        for name, value in (("release", "1" * 64), ("synthetic", False), ("seconds", 0),
                            ("source_sha256", {}), ("other", 2), ("minutes", []), ("resources", [])):
            with self.subTest(field=name), self.assertRaises(ValueError):
                perf.summarize({**sample(), name: value}, "0" * 64)

    def test_invalid_measurements(self):
        for key, index, field, value in (
            ("minutes", 5, "minute", 1), ("minutes", 5, "repeat_exported", 1199),
            ("minutes", 5, "http_ms", [40] * 59), ("minutes", 5, "http_ms", [False] * 60),
            ("minutes", 2, "http_ms", [float("nan")] * 60), ("minutes", 5, "text", "ej"),
            ("resources", 2, "address", "example"), ("resources", 2, "elapsed", 1),
            ("resources", 1, "cpu_percent", 101), ("resources", 5, "containers_mib", -1),
            ("resources", 1, "available_mib", float("inf")), ("resources", 3, "interval_s", 25),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                data = sample()
                data[key][index][field] = value
                perf.summarize(data, "0" * 64)

    def test_count_difference_and_non_monotonic_delay(self):
        a = sample()
        a["minutes"][9]["counts"]["found"] = 1199
        b = sample()
        b["minutes"][9]["index_ack_ms"]["p95"] = 999
        c = sample()
        c["index_ack_ms"]["max"] = 730
        for obj in (a, b, c):
            with self.assertRaises(ValueError):
                perf.summarize(obj, "0" * 64)

    def test_source_coverage(self):
        data = sample()
        docs = extracts(data)
        refs = [doc for doc in docs if "original_source" in doc]
        self.assertEqual((len(docs), len(refs)), (7, 6))
        self.assertEqual({r["original_source"] for r in refs if r["original_format"] == "log"},
                         {"minutes.jsonl", "resources.jsonl"})
        perf.bind(data, refs)
        for i, ref in enumerate(refs):
            with self.subTest(name=ref["original_source"]), self.assertRaises(ValueError):
                perf.bind(data, refs[:i] + refs[i + 1:])
        with self.assertRaises(ValueError):
            perf.bind(data, refs + refs[:1])
        self.assertTrue(all("original_source" not in doc for doc in extracts(data, partial=True)))

    def test_swapped_hashes_in_same_check(self):
        data = sample()
        refs = [doc for doc in extracts(data) if "original_source" in doc]
        hashes = data["source_sha256"]
        hashes["metrics.json"], hashes["minutes.jsonl"] = hashes["minutes.jsonl"], hashes["metrics.json"]
        with self.assertRaisesRegex(ValueError, "Source digest"):
            perf.bind(data, refs)

    def test_source_metadata(self):
        data = sample()
        refs = [doc for doc in extracts(data) if "original_source" in doc]
        for field, value in (("original_source", "other.json"), ("original_format", "csv"),
                             ("checks", [{"id": "BENCH-004", "status": "PASS"}]),
                             ("checks", [{**refs[0]["checks"][0], "status": "BLOCKED"}])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                perf.bind(data, [{**refs[0], field: value}, *refs[1:]])


if __name__ == "__main__":
    unittest.main()
