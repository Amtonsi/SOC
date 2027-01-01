"""Offline packaging checks with public history and an in-memory laboratory fixture."""

import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from . import pack_inputs


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = "laboratory/stand/bench/example.py"
CATALOG = "laboratory/stand/files.json"
README = "laboratory/prior/README.md"
EXTRACT = "laboratory/prior/0.1.5-operations.json"


def fixture(source=b'raise RuntimeError("must not execute")\n'):
    public = [pack_inputs.HISTORY, README, *(pack_inputs.PRIOR + name for name in pack_inputs.EXTRACTS)]
    files = {name: ((ROOT / name).read_bytes(), False) for name in public}
    record = dict(template=True, bytes=len(source), sha256=hashlib.sha256(source).hexdigest())
    files[SCRIPT] = (source, True)
    files[CATALOG] = (json.dumps({"bench/example.py": record}).encode(), False)
    return files


class TestPackInputs(unittest.TestCase):
    def setUp(self):
        self.files = fixture()

    def test_valid_snapshot_is_read_only(self):
        before = self.files.copy()
        with patch.object(Path, "open", side_effect=AssertionError("Unexpected file access")):
            self.assertIsNone(pack_inputs.check(self.files))
        self.assertEqual(self.files, before)

    def test_missing_file(self):
        for name in (SCRIPT, CATALOG, EXTRACT, README, "laboratory/history.json"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                pack_inputs.check({k: v for k, v in self.files.items() if k != name})

    def test_duplicate_json_key(self):
        # A last-key-wins parser would accept the valid second record.
        data = b'{"bench/example.py": {}, ' + self.files[CATALOG][0][1:]
        self.files[CATALOG] = (data, False)
        with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
            pack_inputs.check(self.files)

    def test_same_size_changed_bytes(self):
        source, executable = self.files[SCRIPT]
        self.files[SCRIPT] = (source.replace(b"must", b"will"), executable)
        with self.assertRaises(ValueError):
            pack_inputs.check(self.files)

    def test_invalid_python_with_matching_digest(self):
        with self.assertRaisesRegex(ValueError, "Invalid Python source"):
            pack_inputs.check(fixture(b"def example(:\n"))

    def test_altered_prior_reference(self):
        raw, executable = self.files[EXTRACT]
        ref = json.loads(raw)["checks"][0]["references"][0]["sha256"].encode()
        self.files[EXTRACT] = (raw.replace(ref, b"0" * 64, 1), executable)
        with self.assertRaises(ValueError):
            pack_inputs.check(self.files)

    def test_readme_counts_distinct_digests(self):
        raw, executable = self.files[README]
        self.files[README] = (raw.replace(b"| 62 |", b"| 63 |", 1), executable)
        with self.assertRaisesRegex(ValueError, "prior README"):
            pack_inputs.check(self.files)
