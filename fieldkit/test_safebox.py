"""Acceptance contract for the encrypted copy on a separate Windows disk."""

import hashlib
import io
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

from fieldkit.safebox import (
    digest,
    inspect_snapshot,
    seal,
    store,
    unseal,
    valid_name,
    verify,
)


def example(version="0.1.5"):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as archive:
        desc = {
            "format": 1,
            "home": "/etc/soc",
            "data": "/var/lib/soc",
            "version": version,
            "created": "2026-12-01T10:30:00+00:00",
            "size": 1412,
        }
        data = json.dumps(desc).encode()
        for name, payload in (
            ("snapshot.json", data),
            ("settings/installed.json", b"{}"),
            ("settings/config/site.json", b"{}"),
            ("storage/pg/PG_VERSION", b"16"),
        ):
            item = tarfile.TarInfo(name)
            item.size = len(payload)
            archive.addfile(item, io.BytesIO(payload))
    return stream.getvalue()


class Box(unittest.TestCase):
    def test_only_known_snapshot_names(self):
        name = "soc-20261229T024002Z-5119c6.tar.gz"
        self.assertEqual(valid_name(name), name)
        for bad in ("../" + name, name + "\n", "", name + ".part", "/tmp/" + name):
            with self.assertRaises(ValueError):
                valid_name(bad)

    def test_cold_copy_includes_new_release_and_rejects_unknown_versions(self):
        for version in ("0.1.5", "0.1.6", "0.1.7"):
            blob = example(version)
            self.assertEqual(inspect_snapshot(blob, digest(blob))["version"], version)
        for version in ("0.1.8", "0.1.7-extra", "1.6", None):
            with self.assertRaises(ValueError):
                blob = example(version)
                inspect_snapshot(blob, digest(blob))

    def test_staging_checks_target_version_before_sending_any_data(self):
        from unittest.mock import patch

        from fieldkit.safebox import stage

        blob = example("0.1.7")
        with (
            patch("fieldkit.safebox.channel") as gate,
            patch("fieldkit.safebox.transfer") as push,
        ):
            stage(None, "soc-dr", blob, digest(blob))
        self.assertIn('test "$(cat /opt/soc/VERSION)" = 0.1.7', gate.call_args.args[2])
        push.assert_called_once()

    def test_source_digest_and_archive_format_are_checked(self):
        data = example()
        self.assertEqual(inspect_snapshot(data, digest(data))["version"], "0.1.5")
        with self.assertRaises(ValueError):
            inspect_snapshot(data, hashlib.sha256(b"other").hexdigest())
        with self.assertRaises(ValueError):
            inspect_snapshot(b"invalid", digest(b"invalid"))

    @unittest.skipUnless(os.name == "nt", "requires Windows DPAPI")
    def test_round_trip_uses_current_windows_identity(self):
        data = example()
        sealed = seal(data, digest(data))
        self.assertNotIn(data, sealed)
        self.assertEqual(unseal(sealed, digest(sealed), digest(data)), data)
        with self.assertRaises(ValueError):
            unseal(sealed, "0" * 64, digest(data))
        with self.assertRaises(ValueError):
            unseal(sealed, digest(sealed), "0" * 64)

    @unittest.skipUnless(os.name == "nt", "requires Windows DPAPI")
    def test_cannot_replace_any_existing_copy(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.socbox"
            data = example()
            info = store(path, data, digest(data))
            self.assertEqual(info["source_bytes"], len(data))
            self.assertEqual(verify(path, info["sealed_sha256"], digest(data)), data)
            before = path.read_bytes()
            with self.assertRaises(FileExistsError):
                store(path, data, digest(data))
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_target_must_have_a_private_ip_and_single_host_label(self):
        from fieldkit.safebox import endpoint

        self.assertEqual(endpoint("10.77.40.51", "soc51"), "10.77.40.51")
        for ip, host in (
            ("10.77.40.51", "foo bar"),
            ("10.77.40.51", "foo\n"),
            ("127.0.0.1", "soc51"),
            ("8.8.8.8", "soc51"),
        ):
            with self.assertRaises(ValueError):
                endpoint(ip, host)

    def test_transfer_denies_invalid_descriptor_and_wrong_confirmation(self):
        from fieldkit.safebox import transfer

        data = example()

        class Link:
            def __init__(self):
                self.sent = 0

            def makefile(self, mode):
                return io.BytesIO(b"REFUSED\n")

            def sendall(self, part):
                self.sent += len(part)

        c = Link()
        with self.assertRaises(RuntimeError):
            transfer(c, data, digest(data))
        self.assertEqual(c.sent, 0)
        with self.assertRaises(ValueError):
            transfer(c, data, "0" * 64)
        self.assertEqual(c.sent, 0)

    def test_input_is_bounded_even_over_short_ssh_reads(self):
        from fieldkit.safebox import read_limited

        class Link:
            def __init__(self, data):
                self.file = io.BytesIO(data)

            def recv(self, limit):
                return self.file.read(min(3, limit))

        self.assertEqual(read_limited(Link(b"1234567"), 7), b"1234567")
        with self.assertRaises(ValueError):
            read_limited(Link(b"12345678"), 7)
