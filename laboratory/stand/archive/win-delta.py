"""Lossless 64 KiB changes for the disposable SOC Windows QA copies on F:.

The earlier compressed laboratory disk (-i) and its catalog are required.
No source disk is removed by this tool. Run check before reclaiming the
space of an inactive disposable copy. Restore checks size and two hashes.
"""
import datetime as dt
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
from compression import zstd
from pathlib import Path

ROOT = Path("F:/SOC-QA-016")
HOME = ROOT / "storage"
WINDOWS = ROOT / "windows"
VMRUN = r"C:\Program Files\VMware\VMware Workstation\vmrun.exe"
BLOCK = 65536
MAGIC = b"SOCQA16-DELTA1\n"


def require(ok, message="Unexpected QA storage state"):
    if not ok:
        raise ValueError(message)


def physical(p):
    require(p.resolve() == p and not p.is_junction() and not p.is_symlink(), p.name)
    return p


def digest(p):
    with physical(p).open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def checked_folder(alias):
    require(alias in ("xp-j", "w10-j", "xp-k", "w10-k", "w7clone-k", "xp-n", "w10-n", "w7clone-n"))
    label, _ = alias.split("-")
    box = WINDOWS / alias
    for folder in (ROOT, HOME, WINDOWS, box):
        require(physical(folder).is_dir())
    for item in box.iterdir():
        require(physical(item).is_file() and item.suffix.lower() not in (".vmem", ".lck", ".vmss"))
    cfg = (box / "soc.vmx").read_text("utf8")
    require(f'displayName = "SOC 0.1.6 {label}"' in cfg and 'ethernet0.connectionType = "hostonly"' in cfg)
    require('.fileName = "system.vmdk"' in cfg and "D:\\VM" not in cfg)
    active = subprocess.check_output([VMRUN, "-T", "ws", "list"]).lower()
    require(os.fsencode(str(box / "soc.vmx")).lower() not in active)
    return physical(box / "system.vmdk")


def sync(fp):
    fp.flush()
    os.fsync(fp.fileno())


def tail(earlier, h):
    while data := earlier.read(1 << 20):
        h.update(data)


def encode(source, earlier, dest, cb=None):
    original = hashlib.sha256()
    previous = hashlib.sha256()
    size = changed = 0
    dest.write(MAGIC)
    while item := source.read(BLOCK):
        old = earlier.read(len(item))
        original.update(item)
        previous.update(old)
        if item == old:
            dest.write(b"S")
        else:
            dest.write(b"N")
            dest.write(item)
            changed += len(item)
        size += len(item)
        if cb and size % (256 * 1024**2) == 0:
            cb(size, changed)
    tail(earlier, previous)
    return dict(sha=original.hexdigest(), base=previous.hexdigest(), n=size, changed=changed)


def decode(changes, earlier, meta, stream=None):
    require(changes.read(len(MAGIC)) == MAGIC, "Invalid format")
    h = hashlib.sha256()
    oldh = hashlib.sha256()
    size = changed = 0
    while size < meta["n"]:
        wanted = min(BLOCK, meta["n"] - size)
        old = earlier.read(wanted)
        oldh.update(old)
        code = changes.read(1)
        require(code in (b"S", b"N"), "Unexpected record or short read")
        if code == b"S":
            item = old
        else:
            item = changes.read(wanted)
            changed += len(item)
        require(len(item) == wanted, "Truncated data")
        h.update(item)
        if stream is not None:
            stream.write(item)
        size += wanted
    require(not changes.read(1) and changed == meta["changed"], "Changed length")
    tail(earlier, oldh)
    require(size == meta["n"] and h.hexdigest() == meta["sha"], "Reconstructed disk differs")
    require(oldh.hexdigest() == meta["base"], "Reference disk differs")


def verify(base, db, meta, out=None):
    require(digest(db) == meta["delta_sha"])
    with zstd.open(base, "rb") as earlier, zstd.open(db, "rb") as changes:
        decode(changes, earlier, meta, out)


def limits(progress, changed):
    require(shutil.disk_usage(HOME).free > 13 * 1024**3, "Storage reserve")
    if progress % (4 * 1024**3) == 0:
        print("Processed and changed MiB", progress >> 20, changed >> 20, flush=True)


def task(mode, alias):
    require(mode in ("pack", "check", "restore"))
    require(physical(Path(__file__).resolve()) == HOME / "win-delta.py")
    ref = alias.split("-")[0] + "-i"
    source = checked_folder(alias)
    base = physical(HOME / (ref + ".vmdk.zst"))
    catalog = physical(HOME / (ref + ".json"))
    prior = json.loads(catalog.read_bytes())
    require(prior["vm"] == ref[:-2] and prior["src"] == source.name and digest(base) == prior["zsha"])
    delta = physical(HOME / (alias + ".delta.zst"))
    record = physical(HOME / (alias + ".delta.json"))
    if mode == "pack" and not record.exists():
        st = source.stat()
        require(st.st_nlink == 1 and st.st_size > (1 << 30) and not delta.exists())
        limits(0, 0)
        with source.open("rb") as current, zstd.open(base, "rb") as old, zstd.open(delta, "xb", level=3) as changes:
            meta = encode(current, old, changes, limits)
        with delta.open("ab") as completed:
            sync(completed)
        require(meta["n"] == st.st_size and meta["base"] == prior["sha"])
        meta.update(vm=alias, filename=source.name, parent=base.name, delta_sha=digest(delta),
                    stamp=st.st_mtime_ns, at=dt.datetime.now(dt.timezone.utc).isoformat())
        verify(base, delta, meta)
        require(source.stat().st_mtime_ns == st.st_mtime_ns and source.stat().st_ino == st.st_ino and digest(source) == meta["sha"])
        require(checked_folder(alias) == source)
        with record.open("x", encoding="ascii") as f:
            json.dump(meta, f, indent=2)
            sync(f)
    else:
        meta = json.loads(record.read_bytes())
        require(meta["vm"] == alias and meta["filename"] == source.name and meta["parent"] == base.name)
        require(meta["base"] == prior["sha"] and 0 < meta["n"] < 100 * (1 << 30))
        if mode == "restore" and not source.exists():
            require(shutil.disk_usage(WINDOWS).free > meta["n"] + 5 * (1 << 30), "Restore space")
            tmp = physical(source.with_suffix(".delta-restore"))
            with tmp.open("xb") as fp:
                verify(base, delta, meta, fp)
                sync(fp)
            require(digest(tmp) == meta["sha"] and not source.exists() and checked_folder(alias) == source)
            os.utime(tmp, ns=(meta["stamp"], meta["stamp"]))
            tmp.rename(source)
        else:
            verify(base, delta, meta)
        if source.exists():
            require(source.stat().st_mtime_ns == meta["stamp"] and source.stat().st_size == meta["n"] and source.stat().st_nlink == 1)
            require(digest(source) == meta["sha"])
    require(checked_folder(alias) == source)
    if source.is_file() and mode == "pack":
        marker = physical(source.parent / "QA-COLD-STORAGE.txt")
        msg = ("Only for disposable SOC QA machines. Restore an absent disk before running the lab.\n"
               "Keep both " + base.name + " and " + delta.name + " with their catalogs.\n"
               "py -3.14 -B F:\\SOC-QA-016\\storage\\win-delta.py restore " + alias + "\n")
        if not marker.exists():
            with marker.open("x", encoding="ascii") as f:
                f.write(msg)
                sync(f)
        require(marker.read_text("ascii") == msg)
    print("Verified", mode, alias, meta["n"], delta.stat().st_size, meta["sha"], flush=True)


def smoke():
    rng = os.urandom(3 * BLOCK + 24)
    sizes = [0, 1, BLOCK - 1, BLOCK, BLOCK + 1, 2 * BLOCK + 5, len(rng)]
    tests = invalid = 0
    for a in sizes:
        for b in sizes:
            old = rng[:a]
            new = rng[:b]
            if b > BLOCK:
                new = new[:BLOCK] + bytes([new[BLOCK] ^ 1]) + new[BLOCK + 1:]
            coded = io.BytesIO()
            meta = encode(io.BytesIO(new), io.BytesIO(old), coded)
            storage = zstd.compress(coded.getvalue())
            out = io.BytesIO()
            raw = zstd.decompress(storage)
            decode(io.BytesIO(raw), io.BytesIO(old), meta, out)
            require(out.getvalue() == new)
            tests += 1
            for corrupt, ref in [(raw[:-1], old), (raw + b"X", old), (raw, old + b"X"), (raw[:-1] + bytes([raw[-1] ^ 1]), old)]:
                try:
                    decode(io.BytesIO(corrupt), io.BytesIO(ref), meta)
                except ValueError:
                    invalid += 1
                else:
                    raise AssertionError((a, b))
    print("Verified synthetic pairs", tests, "rejected mutations", invalid)


if __name__ == "__main__":
    if sys.argv[1:] == ["test"]:
        smoke()
    else:
        task(*sys.argv[1:])
