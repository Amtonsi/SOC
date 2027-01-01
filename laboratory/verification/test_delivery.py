"""Offline tests with small fixtures. No customer data or model are needed."""

import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import delivery
else:
    import delivery

ARCHIVE = "SOC-0.1.6.tar.gz"


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


class TestDelivery(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory(prefix="delivery-")
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name).resolve()
        self.raw = {name: name.encode("ascii") for name in sorted(delivery.ASSETS)}
        self.raw[ARCHIVE + ".sha256"] = (digest(self.raw[ARCHIVE]) + "  " + ARCHIVE + "\n").encode("ascii")
        self.ready = {
            name: (len(self.raw[name]), digest(self.raw[name])) for name in delivery.READY
        }
        self.checks = "".join(digest(raw) + "  " + name + "\n" for name, raw in self.raw.items()).encode()
        self.manifest = self.root / "SHA256SUMS"
        self.model = self.root / "Qwen3.5-0.8B-Q8_0.gguf"
        for key, value in self.raw.items():
            (self.root / key).write_bytes(value)
        self.manifest.write_bytes(self.checks)
        substitute = patch.object(delivery, "READY", self.ready)
        substitute.start()
        self.addCleanup(substitute.stop)

    def test_ready_only(self):
        self.manifest.unlink()
        for name in self.raw.keys() - self.ready.keys():
            (self.root / name).unlink()
        result = delivery.verify(self.root)
        self.assertEqual(len(result), 3)
        self.assertEqual(set(result), set(self.ready))

    def test_all_with_separate_digest(self):
        result = delivery.verify(self.root, digest(self.checks).upper())
        self.assertEqual(len(result), 17)
        self.assertEqual(result, {n: (len(b), digest(b)) for n, b in self.raw.items()})
        self.assertEqual(self.checks, self.manifest.read_bytes())

    def test_all_opens_each_file_once(self):
        opened = []
        original = Path.open

        def track(path, *args, **kwargs):
            opened.append(path.name)
            return original(path, *args, **kwargs)

        with patch.object(Path, "open", track):
            delivery.verify(self.root, digest(self.checks))
        self.assertCountEqual(opened, [*delivery.ASSETS, "SHA256SUMS"])

    def test_sidecar_even_if_listed_in_trusted_manifest(self):
        name = ARCHIVE + ".sha256"
        line = self.raw[name]
        for case, changed in (
            ("old digest", digest(b"previous").encode() + line[64:]),
            ("wrong name", line.replace(b"0.1.6", b"0.1.5")),
            ("one space", line.replace(b"  ", b" ")),
            ("missing LF", line[:-1]),
            ("CRLF", line[:-1] + b"\r\n"),
        ):
            with self.subTest(case=case):
                (self.root / name).write_bytes(changed)
                manifest = self.checks.replace(digest(line).encode(), digest(changed).encode())
                self.manifest.write_bytes(manifest)
                with self.assertRaisesRegex(ValueError, r"\.tar\.gz\.sha256"):
                    delivery.verify(self.root, digest(manifest))

    def test_short_and_same_size_damage(self):
        for blob in (b"x", b"x" * self.model.stat().st_size):
            self.model.write_bytes(blob)
            with self.assertRaisesRegex(ValueError, "gguf"):
                delivery.verify(self.root)

    def test_other_files_outside_scope(self):
        other = self.root / "unlisted.txt"
        other.write_bytes(b"additional")
        self.assertEqual(set(delivery.verify(self.root)), set(self.ready))
        self.assertEqual(set(delivery.verify(self.root, digest(self.checks))), delivery.ASSETS)
        self.assertEqual(other.read_bytes(), b"additional")

    def test_missing_or_directory(self):
        self.model.unlink()
        with self.assertRaises((ValueError, OSError)):
            delivery.verify(self.root)
        self.model.mkdir()
        with self.assertRaises((ValueError, OSError)):
            delivery.verify(self.root)

    def test_tampered_manifest(self):
        self.manifest.write_bytes(self.checks + b"\n")
        with self.assertRaises(ValueError):
            delivery.verify(self.root, digest(self.checks))
        for value in ("", "a" * 63, "z" * 64, "0" * 65):
            with self.assertRaises(ValueError):
                delivery.verify(self.root, value)

    def test_unapproved_records(self):
        first, rest = self.checks.split(b"\n", 1)
        for text in (rest, first + b"\n" + self.checks, self.checks.replace(b"  LICENSE\n", b"  ../other\n"),
                     self.checks.replace(b"  LICENSE\n", b"  license\n"), b"0" * 16385,
                     self.checks.replace(b"  ", b"\t"), self.checks[::-1]):
            self.manifest.write_bytes(text)
            with self.assertRaises(ValueError):
                delivery.verify(self.root, digest(text))

    def test_wrong_model_even_if_listed(self):
        replacement = b"x" * self.model.stat().st_size
        self.model.write_bytes(replacement)
        new = self.checks.replace(self.ready[self.model.name][1].encode(), digest(replacement).encode())
        self.manifest.write_bytes(new)
        with self.assertRaisesRegex(ValueError, "gguf"):
            delivery.verify(self.root, digest(new))

    def test_wrong_non_model_file(self):
        (self.root / "NOTICE.md").write_bytes(b"damaged")
        with self.assertRaisesRegex(ValueError, "NOTICE"):
            delivery.verify(self.root, digest(self.checks))

    def test_link(self):
        target = self.root / "elsewhere"
        self.model.rename(target)
        try:
            self.model.symlink_to(target)
        except OSError:
            self.skipTest("Local account cannot create symlinks")
        with self.assertRaises(ValueError):
            delivery.verify(self.root)


if __name__ == "__main__":
    unittest.main()
