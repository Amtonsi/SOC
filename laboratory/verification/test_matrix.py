"""Regression checks for the links from the five projects to this release's evidence."""

from pathlib import Path
import sys
import unittest
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from laboratory.verification import matrix
from tools import guide


class MatrixTests(unittest.TestCase):
    def setUp(self):
        self.files = {k: (ROOT / k).read_bytes() for k in matrix.PINS}
        names = sorted({k for keys, _ in matrix.PLAN for k in keys.split()})
        self.data = {
            "sha256": matrix.RELEASE,
            "checks": [
                dict(id=key, name="Пример <A>", status="PASS", proof=[f"proof/record-{i:04}.json"])
                for i, key in enumerate(names, 1)
            ],
        }

    def test_coverage_and_observed_status(self):
        item = self.data["checks"][0]
        item["status"] = "FAIL"
        self.assertTrue(matrix.complete(self.data))
        html = matrix.extend(guide.trace(self.files), self.data, self.files)
        self.assertEqual(html.count('class="matrix-checks"'), 26)
        self.assertEqual(html.count('id="feature-'), 26)
        self.assertIn('href="#check-' + item["id"] + '"', html)
        self.assertIn('<span class="status fail">FAIL</span>', html)
        self.assertNotIn("Пример <A>", html)
        text = matrix.markdown(self.data, self.files)
        self.assertIn(item["id"] + " · FAIL](" + item["proof"][0] + ")", text)
        self.assertEqual(text.count("/tree/"), 5)

    def test_optional_transfer_index(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            matrix.check_optional(root, self.data, self.files)
            path = root / "transfer.md"
            path.write_bytes(matrix.markdown(self.data, self.files).encode())
            matrix.check_optional(root, self.data, self.files)
            self.data["checks"][0]["status"] = "BLOCKED"
            with self.assertRaisesRegex(ValueError, "transfer.md"):
                matrix.check_optional(root, self.data, self.files)
            path.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "transfer.md"):
                matrix.check_optional(root, self.data, self.files)

    def test_manifest_drift(self):
        for name in matrix.PINS:
            with self.subTest(name=name):
                files = {**self.files, name: self.files[name] + b" "}
                with self.assertRaises(ValueError):
                    matrix.markdown(self.data, files)

    def test_missing_duplicate_and_bad_reference(self):
        rows = self.data["checks"]
        for altered in (rows[1:], rows + [rows[0]], [{**rows[0], "proof": ["../data"]}, *rows[1:]]):
            with self.assertRaises(ValueError):
                matrix.markdown({**self.data, "checks": altered}, self.files)

    def test_release_and_structure(self):
        with self.assertRaises(ValueError):
            matrix.markdown({**self.data, "sha256": "0" * 64}, self.files)
        with self.assertRaises(ValueError):
            matrix.extend("missing", self.data, self.files)

    def test_no_claim_for_a_partial_journal(self):
        for key in ("BENCH-006", "KSC-LIVE", "PP-ACTIVE", "SOAK-LONG"):
            self.assertFalse(matrix.complete({"checks": [{"id": key}]}))
        self.assertFalse(matrix.complete({"checks": self.data["checks"][1:]}))


if __name__ == "__main__":
    unittest.main()
