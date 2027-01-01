"""Python 3.14. Only exercise fixture() and run() under a fresh temporary root."""

from compression import zstd
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "eve_storage_qa", Path(__file__).with_name("eve-qa-storage-n.py")
)
qa = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = qa
spec.loader.exec_module(qa)


def stamp(file):
    info = file.stat()
    return info.st_ino, info.st_mtime_ns, file.read_bytes()


class StorageTests(unittest.TestCase):
    def setUp(self):
        base = self.enterContext(tempfile.TemporaryDirectory(prefix="eve-storage-test-"))
        self.root = Path(base).resolve()
        self.layout = qa.fixture(self.root)
        for path in self.layout:
            self.assertTrue(path.resolve().is_relative_to(self.root))
        self.store = self.layout.store
        self.manifest = self.store / "manifest.json"
        self.sources = [self.layout.disks / name for name in qa.NAMES]
        self.assertEqual(len(self.sources), 26)
        self.original = {p: stamp(p) for p in self.sources}

    def success(self, mode):
        result = qa.run(mode, self.root)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["files"], 26)
        return result

    def reject(self, mode):
        with self.assertRaises((ValueError, OSError, zstd.ZstdError, EOFError)):
            qa.run(mode, self.root)

    def test_rotated_vmware_scoreboard_and_clean_shutdown(self):
        board = self.layout.vmx.parent / "soc-eve-0.scoreboard"
        board.write_bytes(b"previous session")
        self.success("pack")
        self.assertEqual(self.success("check")["sources_checked"], 26)
        self.assertEqual(board.read_bytes(), b"previous session")

    def test_unclean_shutdown(self):
        path = self.layout.vmx
        path.write_bytes(path.read_bytes().replace(b'cleanShutdown = "TRUE"', b'cleanShutdown = "FALSE"'))
        self.reject("pack")
        self.assertFalse(self.store.exists())

    def test_check_and_restore_partial_and_complete(self):
        result = self.success("pack")
        self.assertEqual(result["original_bytes"], sum(len(s[2]) for s in self.original.values()))
        self.assertEqual(self.success("check")["sources_checked"], 26)
        self.assertEqual(self.success("restore")["restored"], 0)
        self.assertEqual({p: stamp(p) for p in self.sources}, self.original)
        missing = self.sources[::2]
        for file in missing:
            file.unlink()
        self.assertEqual(self.success("check")["sources_checked"], 13)
        self.assertTrue(all(not p.exists() for p in missing))
        result = self.success("restore")
        self.assertEqual((result["sources_checked"], result["restored"]), (13, 13))
        for file in self.sources:
            if file in missing:
                self.assertEqual(file.read_bytes(), self.original[file][2])
            else:
                self.assertEqual(stamp(file), self.original[file])

    def test_restore_all_with_only_descriptor_left(self):
        self.success("pack")
        for file in self.sources:
            file.unlink()
        self.assertEqual(self.success("check")["sources_checked"], 0)
        self.assertEqual(self.success("restore")["restored"], 26)
        for file in self.sources:
            self.assertEqual(file.read_bytes(), self.original[file][2])

    def test_pack_refuses_existing_store(self):
        self.success("pack")
        before = {p: stamp(p) for p in self.store.iterdir()}
        self.reject("pack")
        self.assertEqual({p: stamp(p) for p in self.store.iterdir()}, before)

    def test_restore_never_replaces_existing_mismatch(self):
        self.success("pack")
        self.sources[0].unlink()
        last = self.sources[-1]
        last.write_bytes(bytes(b ^ 1 for b in last.read_bytes()))
        before = stamp(last)
        self.reject("check")
        self.reject("restore")
        self.assertEqual(stamp(last), before)
        self.assertFalse(self.sources[0].exists())

    def test_missing_source_blocks_pack(self):
        self.sources[0].unlink()
        self.reject("pack")
        self.assertFalse(self.store.exists())

    def test_corruption_of_archive_or_descriptor(self):
        self.success("pack")
        for file in (self.store / (self.sources[0].name + ".zst"),
                     self.layout.disks / qa.DESCRIPTOR, self.layout.vmx):
            with self.subTest(file=file.name):
                before = file.read_bytes()
                file.write_bytes(before[:-1])
                self.reject("check")
                self.reject("restore")
                file.write_bytes(before)
        self.assertEqual(self.success("check")["sources_checked"], 26)

    def test_manifest_rejects_redirected_name(self):
        self.success("pack")
        value = json.loads(self.manifest.read_bytes())
        value["extents"][0]["name"] = "../" + self.sources[0].name
        self.manifest.write_text(json.dumps(value), encoding="utf-8")
        self.reject("check")
        self.reject("restore")

    def test_bad_stream_with_matching_outer_digest(self):
        self.success("pack")
        stream = self.store / (self.sources[-1].name + ".zst")
        compressed = stream.read_bytes()
        other = zstd.compress(bytes(b ^ 1 for b in self.sources[-1].read_bytes()))
        value = json.loads(self.manifest.read_bytes())
        for file in self.sources:
            file.unlink()
        for name, wrong in [("truncated", compressed[:-1]), ("substituted", other),
                            ("second frame", compressed + zstd.compress(b"")),
                            ("trailing bytes", compressed + b"garbage")]:
            with self.subTest(stream=name):
                stream.write_bytes(wrong)
                value["extents"][-1].update(zstd_bytes=len(wrong),
                                            zstd_sha256=hashlib.sha256(wrong).hexdigest())
                self.manifest.write_text(json.dumps(value), encoding="utf-8")
                self.reject("check")
                self.reject("restore")
                self.assertTrue(all(not file.exists() for file in self.sources))
                self.assertEqual({p.name for p in self.layout.disks.iterdir()}, {qa.DESCRIPTOR})

    def test_destination_appears_during_rename(self):
        self.success("pack")
        wanted = self.sources[0]
        wanted.unlink()
        sentinel = b"already present"
        original_rename = Path.rename

        def concurrent_create(path, target):
            self.assertEqual(target, wanted)
            with target.open("xb") as f:
                f.write(sentinel)
            return original_rename(path, target)

        with patch.object(Path, "rename", concurrent_create):
            self.reject("restore")
        self.assertEqual(wanted.read_bytes(), sentinel)

    def test_busy_original_refuses_pack(self):
        with self.sources[0].open("rb"):
            self.reject("pack")
        self.assertFalse(self.store.exists())

    def test_multiple_decompressed_blocks(self):
        wanted = self.sources[0]
        data = b"Q" * (qa.BLOCK * 3 + 31)
        wanted.write_bytes(data)
        self.success("pack")
        wanted.unlink()
        self.assertEqual(self.success("restore")["restored"], 1)
        self.assertEqual(wanted.read_bytes(), data)

    def test_extra_archive_and_vm_lock(self):
        self.success("pack")
        extra = self.store / "unexpected.zst"
        extra.write_bytes(b"extra")
        self.reject("check")
        extra.unlink()
        (self.layout.vmx.parent / "test.vmx.lck").mkdir()
        self.reject("restore")

    def test_missing_archive_refuses_before_writing(self):
        self.success("pack")
        self.sources[0].unlink()
        (self.store / (self.sources[-1].name + ".zst")).unlink()
        for mode in ("check", "restore"):
            with self.assertRaisesRegex(qa.Refusal, "^store_contents$"):
                qa.run(mode, self.root)
        self.assertFalse(self.sources[0].exists())

    def test_insufficient_space_no_staged_files(self):
        self.success("pack")
        self.sources[0].unlink()
        before = set(self.layout.disks.iterdir())
        with patch.object(qa.shutil, "disk_usage", return_value=SimpleNamespace(free=0)):
            with self.assertRaisesRegex(qa.Refusal, "^free_space$"):
                qa.run("restore", self.root)
        self.assertEqual(set(self.layout.disks.iterdir()), before)

    def test_source_hardlink(self):
        alias = self.root / "outside"
        alias.hardlink_to(self.sources[0])
        self.reject("pack")
        self.assertEqual(stamp(alias), self.original[self.sources[0]])

    def test_archived_hardlink(self):
        self.success("pack")
        alias = self.root / "outside"
        alias.hardlink_to(self.store / (self.sources[0].name + ".zst"))
        self.reject("check")

    def test_redirected_archive_directory(self):
        self.success("pack")
        outside = self.root / "moved"
        self.store.rename(outside)
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(outside), str(self.store))
        else:
            self.store.symlink_to(outside, target_is_directory=True)
        try:
            self.reject("check")
            self.reject("restore")
        finally:
            if self.store.is_symlink():
                self.store.unlink()
            else:
                self.store.rmdir()


if __name__ == "__main__":
    unittest.main()
