"""Local, append-only storage for the stopped EVE-NG QA copy. Requires Windows, Python 3.14+.

Only pack/check/restore use the fixed QA paths. No command removes source files.
An interrupted write is left for review. Never reuse a partial destination.
"""
from compression import zstd
from contextlib import ExitStack
import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
from typing import NamedTuple


DESCRIPTOR = "EVE-NG-LAB.vmdk"
NAMES = tuple(f"EVE-NG-LAB-s{i:03d}.vmdk" for i in range(1, 27))
SECTORS = (8323072,) * 25 + (1638400,)
VMX = "soc-eve.vmx"
MANIFEST = "manifest.json"
FORMAT = "eve-qa-016n-zstd-1"
BLOCK = 1024 * 1024
META_LIMIT = 64 * 1024
ARCHIVES = {name + ".zst" for name in NAMES}
WORK_FILES = {VMX, "soc-eve.vmxf", "soc-eve.vmsd", "nvram", "soc-eve.nvram", "soc-eve.scoreboard", "soc-eve-0.scoreboard"}


class Layout(NamedTuple):
    disks: Path
    vmx: Path
    store: Path


class Refusal(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Refusal(reason)


def locations(root=None):
    """No path arguments are accepted on the command line. Tests get a new local sandbox."""
    require(os.name == "nt", "windows_required")
    if root is None:
        local = Path(os.environ["LOCALAPPDATA"])
        require(local == Path.home() / "AppData/Local" and local.drive.upper() == "C:", "local_profile")
        qa = Path("F:/SOC-QA-016")
    else:
        root = Path(root)
        require(root.drive.upper() != "D:" and root.parent == Path(tempfile.gettempdir())
                and root.name.startswith("eve-storage-test-"), "sandbox")
        local = qa = root
    return Layout(local / "SOC-QA-016eve", qa / "eve-work" / VMX, qa / "storage/eve-n")


def regular(p, directory=False):
    st = p.lstat()
    require(not st.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT, "reparse_point")
    require(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1,
            "not_plain")
    return st


def directory(p):
    require(p.is_absolute() and p.drive.upper() not in ("D:", "") and len(p.drive) == 2
            and ".." not in p.parts and ctypes.windll.kernel32.GetDriveTypeW(p.anchor) == 3, "path")
    for ancestor in reversed(p.parents):
        regular(ancestor, True)
    regular(p, True)
    require(p.resolve(strict=True) == p, "redirected_path")


def exclusive(path, new=False):
    """Use Windows no-sharing handles. Reject an existing name on every write."""
    import msvcrt
    from ctypes import wintypes as w

    before = None if new else regular(path)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE)
    create.restype = w.HANDLE
    handle = create(str(path), 0xC0000000 if new else 0x80000000, 0, None,
                    1 if new else 3, 0x00200000 | 0x08000000, None)
    if handle == w.HANDLE(-1).value:
        raise Refusal("busy_or_unavailable" if not new else "create_failed")
    try:
        flags = os.O_BINARY | (os.O_RDWR if new else os.O_RDONLY)
        fd = msvcrt.open_osfhandle(handle, flags)
    except BaseException:
        kernel.CloseHandle(w.HANDLE(handle))
        raise
    stream = os.fdopen(fd, "r+b" if new else "rb")
    try:
        current = os.fstat(fd)
        require(stat.S_ISREG(current.st_mode) and current.st_nlink == 1
                and not current.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                and (new or os.path.samestat(before, current)), "file_changed")
        return stream
    except BaseException:
        stream.close()
        raise


def names(folder):
    directory(folder)
    entries = set()
    for p in folder.iterdir():
        require(not p.name.lower().endswith((".lck", ".lock", ".vmss", ".vmsn", ".vmem")), "vm_locked")
        regular(p)
        entries.add(p.name)
    return entries


def stopped(layout, staged=()):
    work = names(layout.vmx.parent)
    require(VMX in work and all(n in WORK_FILES or re.fullmatch(r"vmware(?:-\d+)?\.log", n)
                                for n in work), "vm_directory")
    disks = names(layout.disks) - set(staged)
    require(DESCRIPTOR in disks and disks <= set(NAMES) | {DESCRIPTOR}, "disk_directory")
    return disks - {DESCRIPTOR}


def metadata(f):
    f.seek(0)
    raw = f.read(META_LIMIT + 1)
    require(0 < len(raw) <= META_LIMIT, "metadata_size")
    return raw


def validate_vmx(raw, descriptor):
    pairs = {}
    for line in raw.decode("utf-8-sig").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.fullmatch(r'\s*([A-Za-z0-9_.:-]+)\s*=\s*"([^"]*)"\s*', line)
        require(m and m[1].lower() not in pairs, "vmx_syntax")
        key, value = m[1].lower(), m[2]
        pairs[key] = value
        if key == "scsi0:0.filename":
            require(value == str(descriptor), "vmx_disk")
        else:
            require(not any(c in value for c in ("\\", "/", "|", ".."))
                    and ".vmdk" not in value.lower(), "vmx_reference")
        if key.endswith(".filename"):
            require(key == "scsi0:0.filename"
                    or key == "vmxstats.filename" and value == "soc-eve.scoreboard", "vmx_attachment")
        if key in ("checkpoint.vmstate", "workingdir", "snapshot.directory") or key.endswith(".redo"):
            require(not value, "vmx_state")
    require(pairs.get("cleanshutdown") == "TRUE", "not_cleanly_stopped")
    require(pairs.get("scsi0.present") == pairs.get("scsi0:0.present") == "TRUE"
            and "scsi0:0.filename" in pairs, "vmx_controller")


def validate_descriptor(raw):
    fields, extents = {}, []
    for line in raw.decode("ascii").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("RW "):
            extents.append(line)
            continue
        m = re.fullmatch(r'(version|encoding|CID|parentCID|createType|ddb\.[A-Za-z.]+)\s*=\s*'
                         r'("[a-zA-Z0-9._ -]*"|[a-zA-Z0-9]+)', line)
        require(m and m[1] not in fields, "descriptor_syntax")
        fields[m[1]] = m[2]
    require(fields.get("version") == "1" and fields.get("parentCID") == "ffffffff"
            and fields.get("createType") == '"twoGbMaxExtentSparse"'
            and re.fullmatch("[a-fA-F0-9]{8}", fields.get("CID", "")), "descriptor_type")
    require(extents == [f'RW {n} SPARSE "{name}"' for name, n in zip(NAMES, SECTORS)], "descriptor_layout")


def write(f, chunk):
    require(f.write(chunk) == len(chunk), "short_write")


def sync(f):
    f.flush()
    os.fsync(f.fileno())


def compress(name, src, dest):
    size = os.fstat(src.fileno()).st_size
    require(0 < size <= 5 * 2**30, "extent_size")
    plain, packed = sha256(), sha256()
    param = zstd.CompressionParameter
    encoder = zstd.ZstdCompressor(options={param.compression_level: 3, param.checksum_flag: 1})
    encoder.set_pledged_input_size(size)
    src.seek(0)
    while block := src.read(BLOCK):
        plain.update(block)
        chunk = encoder.compress(block)
        write(dest, chunk)
        packed.update(chunk)
    chunk = encoder.flush()
    write(dest, chunk)
    packed.update(chunk)
    sync(dest)
    return dict(name=name, bytes=size, sha256=plain.hexdigest(),
                zstd_bytes=dest.tell(), zstd_sha256=packed.hexdigest())


def verify(row, archive, source=None, sink=None):
    """Require one complete frame and compare it directly to every available source."""
    archive.seek(0)
    require(os.fstat(archive.fileno()).st_size == row["zstd_bytes"], "archive_size")
    if source is not None:
        source.seek(0)
        require(os.fstat(source.fileno()).st_size == row["bytes"], "source_size")
    decoder = zstd.ZstdDecompressor(options={zstd.DecompressionParameter.window_log_max: 25})
    packed, plain, total = sha256(), sha256(), 0
    while chunk := archive.read(BLOCK):
        require(not decoder.eof, "trailing_data")
        packed.update(chunk)
        while True:
            block = decoder.decompress(chunk, BLOCK)
            chunk = b""
            total += len(block)
            require(total <= row["bytes"], "unpacked_size")
            plain.update(block)
            if source is not None:
                require(source.read(len(block)) == block, "source_mismatch")
            if sink is not None:
                write(sink, block)
            if decoder.eof or decoder.needs_input:
                break
    require(decoder.eof and not decoder.unused_data and total == row["bytes"]
            and packed.hexdigest() == row["zstd_sha256"] and plain.hexdigest() == row["sha256"],
            "archive_mismatch")
    if sink is not None:
        sync(sink)
        sink.seek(0)
        require(os.fstat(sink.fileno()).st_size == total and sha256_stream(sink) == row["sha256"],
                "restored_hash")


def sha256_stream(f):
    result = sha256()
    while block := f.read(BLOCK):
        result.update(block)
    return result.hexdigest()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate_key")
    return obj


def read_manifest(raw, header):
    doc = json.loads(raw.decode("ascii"), object_pairs_hook=unique)
    require(isinstance(doc, dict) and set(doc) == set(header) | {"extents"}
            and all(doc[k] == v for k, v in header.items()), "manifest_header")
    rows = doc["extents"]
    require(isinstance(rows, list) and len(rows) == len(NAMES), "manifest_count")
    for name, row in zip(NAMES, rows):
        require(isinstance(row, dict) and set(row) == {"name", "bytes", "sha256", "zstd_bytes", "zstd_sha256"}
                and row["name"] == name, "manifest_entry")
        for key in ("bytes", "zstd_bytes"):
            require(type(row[key]) is int and 0 < row[key] <= (5 if key == "bytes" else 6) * 2**30,
                    "manifest_size")
        for key in ("sha256", "zstd_sha256"):
            require(isinstance(row[key], str) and re.fullmatch(r"[0-9a-f]{64}", row[key]), "manifest_hash")
    return rows


def run(mode, root=None):
    require(mode in ("pack", "check", "restore"), "mode")
    layout = locations(root)
    disks, vmx, store = layout
    directory(store.parent)
    present = stopped(layout)
    if mode == "pack":
        require(present == set(NAMES), "missing_source")
        require(not os.path.lexists(store), "destination_exists")
    else:
        require(names(store) == ARCHIVES | {MANIFEST}, "store_contents")

    with ExitStack() as stack:
        def hold(p, new=False):
            return stack.enter_context(exclusive(p, new))

        vm = hold(vmx)
        desc = hold(disks / DESCRIPTOR)
        config, table = metadata(vm), metadata(desc)
        validate_vmx(config, disks / DESCRIPTOR)
        validate_descriptor(table)
        header = dict(format=FORMAT, descriptor_sha256=sha256(table).hexdigest(),
                      vmx_sha256=sha256(config).hexdigest())
        sources = {n: hold(disks / n) for n in NAMES if n in present}
        require(stopped(layout) == present, "source_changed")
        if mode == "pack":
            store.mkdir()
            directory(store)
            archives, rows = {}, []
            for n in NAMES:
                archive = hold(store / (n + ".zst"), True)
                archives[n] = archive
                row = compress(n, sources[n], archive)
                verify(row, archive, sources[n])
                rows.append(row)
            require(stopped(layout) == present and names(store) == ARCHIVES, "changed_before_manifest")
            manifest = hold(store / MANIFEST, True)
            raw = (json.dumps(dict(header, extents=rows), indent=2) + "\n").encode("ascii")
            write(manifest, raw)
            sync(manifest)
            require(metadata(manifest) == raw and read_manifest(raw, header) == rows, "manifest_write")
        else:
            manifest = hold(store / MANIFEST)
            raw = metadata(manifest)
            rows = read_manifest(raw, header)
            archives = {n: hold(store / (n + ".zst")) for n in NAMES}
            for n, row in zip(NAMES, rows):
                verify(row, archives[n], sources.get(n))

        restored = 0
        if mode == "restore":
            missing = [(n, row) for n, row in zip(NAMES, rows) if n not in present]
            require(shutil.disk_usage(disks).free >= sum(row["bytes"] for _, row in missing), "free_space")
            require(stopped(layout) == present, "changed_before_restore")
            staged = {}
            for n, row in missing:
                temporary = disks / (n + ".restore-new")
                f = hold(temporary, True)
                verify(row, archives[n], sink=f)
                staged[temporary.name] = f
            for n, row in missing:
                temporary = disks / (n + ".restore-new")
                require(stopped(layout, staged) == set(sources), "changed_during_restore")
                ready = staged.pop(temporary.name)
                checked = os.fstat(ready.fileno())
                ready.close()
                require(os.path.samestat(checked, regular(temporary)), "changed_staging_file")
                # Windows rename fails if the destination exists. Never use replace or overwrite.
                temporary.rename(disks / n)
                source = hold(disks / n)
                require(os.path.samestat(checked, os.fstat(source.fileno())), "changed_after_rename")
                sources[n] = source
                restored += 1
        require(stopped(layout) == set(sources) and names(store) == ARCHIVES | {MANIFEST}
                and metadata(vm) == config and metadata(desc) == table and metadata(manifest) == raw,
                "changed_on_disk")
        return dict(ok=True, mode=mode, files=len(rows), original_bytes=sum(r["bytes"] for r in rows),
                    zstd_bytes=sum(r["zstd_bytes"] for r in rows), restored=restored,
                    sources_checked=len(present), manifest_sha256=sha256(raw).hexdigest())


def fixture(root):
    """Create a tiny, deliberately non-bootable synthetic tree in a new test directory."""
    layout = locations(root)
    directory(Path(root))
    require(not any(Path(root).iterdir()), "sandbox_not_empty")
    for p in (layout.disks, layout.vmx.parent, layout.store.parent):
        p.mkdir()
    desc = layout.disks / DESCRIPTOR
    head = 'version=1\nCID=12345678\nparentCID=ffffffff\ncreateType="twoGbMaxExtentSparse"\n'
    body = "".join(f'RW {n} SPARSE "{name}"\n' for name, n in zip(NAMES, SECTORS))
    with desc.open("xb") as f:
        write(f, (head + body).encode("ascii"))
    with layout.vmx.open("xb") as f:
        write(f, ('cleanShutdown = "TRUE"\nscsi0.present = "TRUE"\nscsi0:0.present = "TRUE"\n'
                  f'scsi0:0.fileName = "{desc}"\n').encode("utf-8"))
    for i, name in enumerate(NAMES):
        with (layout.disks / name).open("xb") as f:
            write(f, os.urandom(BLOCK + 17) if not i else name.encode("ascii") * (30 + i))
    return layout


def selftest():
    with tempfile.TemporaryDirectory(prefix="eve-storage-test-") as temp:
        root = Path(temp)
        layout = fixture(root)
        packed = run("pack", root)
        require(run("check", root)["sources_checked"] == 26, "source_test")
        try:
            run("pack", root)
        except Refusal as err:
            require(str(err) == "destination_exists", "repeat_pack")
        else:
            raise Refusal("repeat_pack")
        # Only files just created in this temporary sandbox are moved for the test.
        for i, name in enumerate(NAMES):
            (layout.disks / name).rename(root / name)
            if i == 0:
                require(run("check", root)["sources_checked"] == 25, "partial_test")
        require(run("check", root)["sources_checked"] == 0, "archive_test")
        require(run("restore", root)["restored"] == 26, "restore_test")
        require(run("restore", root)["restored"] == 0, "existing_test")
        result = run("check", root)
        require(result["manifest_sha256"] == packed["manifest_sha256"]
                and all((root / n).read_bytes() == (layout.disks / n).read_bytes() for n in NAMES),
                "roundtrip")
        return dict(result, mode="selftest", restored=26)


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ("pack", "check", "restore", "selftest"):
        print(json.dumps(dict(ok=False, mode=None, error="usage: pack|check|restore|selftest")))
        return 2
    mode = args[0]
    try:
        result = selftest() if mode == "selftest" else run(mode)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
        print(json.dumps(dict(ok=False, mode=mode, error=reason)))
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
