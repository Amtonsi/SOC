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
            archive.addfile(info, io.BytesIO(x))
    return raw.getvalue()


@contextmanager
def image(*, extras=(), owner="11010:11010", modify=False, break_layer=False, tag=TAG, outer=()):
    files = [("opt/advisor/" + name, (BASE / name).read_bytes()) for name in sorted(APP)]
    if modify:
        files[0] = (files[0][0], b"modified")
    layer = pack(files + [("opt/cpu/llama-completion", b"stub for parser only"), *extras])
    config = dict(
        os="linux",
        architecture="amd64",
        rootfs=dict(diff_ids=[blob(layer)]),
        config=dict(User=owner, Entrypoint=ENTRYPOINT, WorkingDir="/opt/advisor"),
    )
    c = json.dumps(config).encode()
    m = json.dumps([dict(Config="cfg", RepoTags=[tag], Layers=["test/layer"])]).encode()
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp).resolve() / "image.tar.gz"
        stored = layer + (b"x" if break_layer else b"")
        f.write_bytes(
            gzip.compress(
                pack([("manifest.json", m), ("cfg", c), ("test/layer", gzip.compress(stored)), *outer])
            )
        )
        yield f, blob(c)


class ImageTests(unittest.TestCase):
    def test_records_without_unpacking(self):
        with image() as (f, i):
            self.assertEqual(inspect_image(f, i)["files"], len(APP))
            self.assertEqual(list(f.parent.iterdir()), [f])

    def test_pins_and_members(self):
        with image() as (f, i):
            with self.assertRaises(ValueError):
                inspect_image(f, blob(b"another image"))
            with self.assertRaises(ValueError):
                inspect_image(f, i, hashlib.sha256(b"another file").hexdigest())
        for change in (
            dict(modify=True),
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
