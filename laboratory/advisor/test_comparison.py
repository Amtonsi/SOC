"""Cross-check the offline model report."""

import unittest
import re
import hashlib
import base64
import json

import comparison as report
from pins import BASE


class Comparison(unittest.TestCase):
    def test_measurements(self):
        data = report.payload()
        self.assertEqual(len(data["questions"]), 90)
        self.assertEqual(sum(len(run["values"]) for run in data["models"]), 810)
        first = next(run for run in data["models"] if run["id"] == data["chosen"])
        self.assertEqual(first["size"], 811843840)
        self.assertEqual(data["chosen"], "q8-short")
        self.assertEqual(sum(x[1] == x[3] for x in data["questions"]), 72)
        for n, expected in [(0, 64), (1, 79)]:
            self.assertEqual(
                sum(q[1] == r[n] for q, r in zip(data["questions"], first["values"], strict=True)), expected
            )
        self.assertEqual(sum(q[1] == r[1] for q, r in list(zip(data["questions"], first["values"]))[60:]), 24)
        blocks = [q[1] for q, r in zip(data["questions"], first["values"], strict=True) if r[2]]
        self.assertEqual(blocks.count("refuse"), 18)
        self.assertEqual(blocks.count("limits"), 2)
        self.assertEqual(len(blocks), 20)
        tiny = next(run for run in data["models"] if run["id"] == "needle")
        self.assertEqual(tiny["size"], 13737807)
        self.assertTrue(all(v[1] is None and v[4] is None for v in tiny["values"]))

    def test_single_document(self):
        raw = report.build()
        self.assertEqual(raw, (BASE / "comparison.html").read_bytes())
        self.assertLess(len(raw), 180000)
        text = raw.decode("utf-8")
        self.assertIn("default-src 'none'", text)
        self.assertIn("connect-src 'none'", text)
        self.assertNotIn("unsafe-inline", text)
        self.assertNotRegex(text, r"(?i)<(?:img|iframe|form|object|link|embed)\b|\bsrc=|https?://")
        for tag in ("script", "style"):
            (body,) = re.findall("<" + tag + ">(.*?)</" + tag + ">", text, flags=re.S)
            digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
            self.assertIn("'sha256-" + digest + "'", text)
        self.assertNotIn("innerHTML", text)
        self.assertFalse(re.findall(r"\b(fetch|eval|localStorage|sessionStorage|WebSocket)\b", text))

    def test_data_are_escaped(self):
        unsafe = '</script><img src=x> & "тест"\u2028'
        text = report.safe_json([unsafe])
        self.assertEqual(json.loads(text), [unsafe])
        self.assertFalse(set("<>&") & set(text))

    def test_report_source(self):
        data = report.payload()
        self.assertEqual(data["digest"], hashlib.sha256((BASE / "measurements.json").read_bytes()).hexdigest())
        by_id = {v["id"]: v for v in data["models"]}
        for name, s in json.loads((BASE / "measurements.json").read_bytes())["series"].items():
            values = by_id[name]["values"]
            self.assertEqual(len(values), 90)
            self.assertEqual(
                sum(r[0] == q[1] for q, r in zip(data["questions"], values, strict=True)), s["summary"]["raw"]
            )
            self.assertEqual(by_id[name]["weights"], s["weights"])
            if name != "needle":
                self.assertEqual(
                    sum(r[1] == q[1] for q, r in zip(data["questions"], values, strict=True)),
                    s["summary"]["routed"],
                )
                self.assertEqual(max(v[4] for v in values), s["summary"]["peak_bytes"])


if __name__ == "__main__":
    unittest.main()
