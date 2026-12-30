"""Synthetic image archives. No Docker daemon, writes to the host or archive extraction."""

from contextlib import contextmanager
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from image_audit import APP, ENTRYPOINT, TAG, inspect_image
from pins import BASE


def blob(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def pack(files):
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as archive:
        for name, x in files:
            info = tarfile.TarInfo(name)
            info.size = len(x)
            if name == 'opt/cpu/llama-completion':
                info.mode = 0o555
            archive.addfile(info, io.BytesIO(x))
    return raw.getvalue()


@contextmanager
def image(*, extras=(), owner="11010:11010", modify=False, break_layer=False, tag=TAG, outer=(), other_base=False, other_decoder=False,
          oci=False, mismatch=None):
    files = [("opt/advisor/" + name, (BASE / name).read_bytes()) for name in sorted(APP)]
    if modify:
        files[0] = (files[0][0], b"modified")
    decoder = b"stub for parser only"
    base = pack([("etc/test", b"known base")])
    layer = pack(files + [("opt/cpu/llama-completion", decoder[::-1] if other_decoder else decoder), *extras])
    reference = dict(diff_ids=[blob(base)], cpu={
        "llama-completion": {"size": len(decoder), "sha256": hashlib.sha256(decoder).hexdigest()}
    })
    if other_base:
        base = pack([("etc/test", b"unknown base")])
    config = dict(
        os="linux",
        architecture="amd64",
        rootfs=dict(diff_ids=[blob(base), blob(layer)]),
        config=dict(User=owner, Entrypoint=ENTRYPOINT, WorkingDir="/opt/advisor"),
    )
    c = json.dumps(config).encode()
    stored = gzip.compress(layer + (b"x" if break_layer else b""))
    extras = []
    expected = blob(c)

    def desc(buf):
        return {"size": len(buf), "digest": blob(buf)}

    def path(buf):
        return "blobs/sha256/" + blob(buf)[7:]

    if oci:
        media = "application/vnd.oci.image.manifest.v1+json"
        content = dict(schemaVersion=2, mediaType=media, config=desc(c), layers=[desc(base), desc(stored)])
        if mismatch == "config":
            content["config"]["digest"] = blob(b"alternate")
        if mismatch == "layers":
            content["layers"].reverse()
        if mismatch == "length":
            content["layers"][1]["size"] += 1
        raw = json.dumps(content).encode()
        expected = blob(raw)
        descriptor = dict(desc(raw), mediaType=media)
        if mismatch == "index":
            descriptor["digest"] = blob(b"stray")
        idx = json.dumps(dict(schemaVersion=2, manifests=[descriptor])).encode()
        extras = [("index.json", idx), (path(raw), raw)]
    m = json.dumps([dict(Config=path(c), RepoTags=[tag], Layers=[path(base), path(stored)])]).encode()
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp).resolve() / "image.tar.gz"
        items = [("manifest.json", m), (path(c), c), (path(base), base), (path(stored), stored)]
        f.write_bytes(gzip.compress(pack(items + extras + list(outer))))
        with patch("image_audit.runtime_reference", return_value=reference):
            yield f, expected


class ImageTests(unittest.TestCase):
    def test_records_without_unpacking(self):
        with image() as (f, i):
            self.assertEqual(inspect_image(f, i)["files"], len(APP))
            self.assertEqual(list(f.parent.iterdir()), [f])

    def test_oci_descriptor_links_to_config_and_compressed_layers(self):
        with image(oci=True) as (f, i):
            report = inspect_image(f, i)
            self.assertEqual(report["imageId"], i)
            self.assertNotEqual(report["configId"], i)
            self.assertEqual(report["files"], len(APP))
        for bad in ("config", "layers", "length", "index"):
            with self.subTest(bad=bad), image(oci=True, mismatch=bad) as (f, i):
                with self.assertRaises(ValueError):
                    inspect_image(f, i)

    def test_pins_and_members(self):
        with image() as (f, i):
            with self.assertRaises(ValueError):
                inspect_image(f, blob(b"another image"))
            with self.assertRaises(ValueError):
                inspect_image(f, i, hashlib.sha256(b"another file").hexdigest())
        for change in (
            dict(modify=True),
            dict(other_base=True),
            dict(other_decoder=True),
            dict(extras=[("etc/unexpected", b"outside")]),
            dict(extras=[("opt/cpu/unexpected", b"other library")]),
            dict(owner="0"),
            dict(break_layer=True),
            dict(tag="another"),
            dict(outer=[("../outside", b"no")]),
            dict(extras=[("opt/advisor/new.py", b"unexpected")]),
            dict(extras=[("opt/model/other.gguf", b"stray")]),
            dict(extras=[("opt/advisor/.wh.server.py", b"noise")]),
            dict(extras=[("etc/soc/never", b"control")]),
        ):
            with self.subTest(fields=list(change)), image(**change) as (f, i):
                with self.assertRaises(ValueError):
                    inspect_image(f, i)


if __name__ == "__main__":
    unittest.main()
