"""No Docker or downloads. The two inputs are deliberately tiny fixtures."""

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, ExitStack
from pathlib import Path
from unittest.mock import patch

import ready


def row(path):
    return dict(name=path.name, size=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())


class Ready(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        base = Path(self.stack.enter_context(tempfile.TemporaryDirectory())).resolve()
        self.code, self.media, self.output = (base / n for n in ("src", "media", "fresh"))
        self.code.mkdir()
        self.media.mkdir()
        self.image = self.media / "SOC-Advisor-0.1.0-linux-amd64.tar.gz"
        self.image.write_bytes(b"test-only-archive")
        self.model = self.media / "sample.gguf"
        self.model.write_bytes(b"test-only-model")
        self.compose = self.code / "compose.yaml"
        self.compose.write_bytes(b"test-only-compose")
        self.lock = dict(image=row(self.image), compose=row(self.compose), imageId="sha256:" + "a" * 64,
                         configId="sha256:" + "b" * 64, tag="soc/advisor:0.1.0", platform="linux/amd64")
        self.pin = {"version": "0.1.0", "model": row(self.model)}
        self.stack.enter_context(patch.object(ready, "BASE", self.code))
        self.stack.enter_context(patch.object(ready, "PIN", self.pin))
        self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.save_lock()

    def save_lock(self):
        (self.code / "image.lock.json").write_text(json.dumps(self.lock), encoding="utf-8")

    def test_check_has_no_docker_or_filesystem_effect(self):
        with patch("subprocess.Popen", side_effect=AssertionError):
            info = ready.prepare(self.media)
        self.assertEqual(info, self.lock["imageId"])
        self.assertEqual(sorted(self.media.iterdir()), sorted([self.model, self.image]))
        self.assertFalse(self.output.exists())

    def test_prepare_is_minimal_and_never_reuses_output(self):
        self.model.with_suffix(".bak").write_bytes(b"unrelated")
        ready.prepare(self.media, self.output)
        self.assertEqual({p.name for p in self.output.iterdir()}, {"compose.yaml", "model"})
        self.assertEqual(list((self.output / "model").iterdir()), [self.output / "model" / self.model.name])
        self.assertEqual((self.output / "model" / self.model.name).read_bytes(), self.model.read_bytes())
        self.assertEqual((self.output / "compose.yaml").read_bytes(), self.compose.read_bytes())
        with self.assertRaises(ValueError):
            ready.prepare(self.media, self.output)
        with self.assertRaises(ValueError):
            ready.prepare(self.media, self.code / "nested")
        with self.assertRaises(ValueError):
            ready.prepare(self.media, self.media / "nested")

    def test_substitution_or_truncation_stops_before_staging(self):
        for target in (self.image, self.model, self.compose):
            data = target.read_bytes()
            for wrong in (data[:-1], data[::-1]):
                target.write_bytes(wrong)
                with self.assertRaises(ValueError):
                    ready.prepare(self.media, self.output)
                self.assertFalse(self.output.exists())
            target.write_bytes(data)

    def test_wrong_platform_tag_filename_or_identifier(self):
        for field, bad in (("platform", "linux/arm64"), ("tag", "soc/advisor:latest"),
                           ("imageId", "unchecked"), ("configId", "truncated"), ("image", dict(row(self.image), name="../other"))):
            old, self.lock[field] = self.lock[field], bad
            self.save_lock()
            with self.assertRaises(ValueError):
                ready.prepare(self.media)
            self.lock[field] = old

    def test_declared_configuration_must_match_the_checked_manifest(self):
        with patch.object(ready, "inspect_image", return_value={"configId": "sha256:" + "c" * 64}):
            with self.assertRaisesRegex(ValueError, "Configuration digest"):
                ready.prepare(self.media, self.output, audit=True)
        self.assertFalse(self.output.exists())

    def test_deep_audit_precedes_any_copy(self):
        with patch.object(ready, "inspect_image", side_effect=ValueError("Invalid layer")) as audit:
            with self.assertRaisesRegex(ValueError, "Invalid layer"):
                ready.prepare(self.media, self.output, audit=True)
        audit.assert_called_once_with(self.image, self.lock["imageId"], row(self.image)["sha256"])
        self.assertFalse(self.output.exists())


class Components(unittest.TestCase):
    def test_known_executable_links_and_files_only(self):
        import tarfile
        from image_audit import check_component

        class Archive:
            def extractfile(self, member):
                return io.BytesIO(b"example")

        ref = {"lib.so": {"size": 7, "sha256": hashlib.sha256(b"example").hexdigest()},
               "link": {"link": "lib.so"}}
        def file(name="lib.so"):
            m = tarfile.TarInfo("opt/cpu/" + name)
            m.size = 7
            return m

        seen = set()
        check_component(Archive(), file(), "lib.so", ref, seen)
        with self.assertRaises(ValueError):
            check_component(Archive(), file(), "lib.so", ref, seen)
        with self.assertRaises(ValueError):
            check_component(Archive(), file("rogue"), "rogue", ref, set())
        ref["lib.so"]["sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            check_component(Archive(), file(), "lib.so", ref, set())
        link = file("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../lib.so"
        with self.assertRaises(ValueError):
            check_component(Archive(), link, "link", ref, set())
        link.linkname = "lib.so"
        check_component(Archive(), link, "link", ref, seen)
        self.assertEqual(seen, set(ref))

    def test_cpu_ledger(self):
        from image_audit import runtime_reference
        ledger = runtime_reference()
        self.assertEqual(len(ledger["diff_ids"]), 4)
        self.assertEqual(len(ledger["cpu"]), 39)
        self.assertEqual(sum("link" in row for row in ledger["cpu"].values()), 13)
        self.assertIn("doc/gcc-12-base/copyright", ledger["cpu"])
        self.assertIn("llama-completion", ledger["cpu"])
