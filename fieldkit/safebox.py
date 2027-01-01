"""Seal a verified SOC cold backup for the current Windows account.

Only a random AES key passes through DPAPI. Both digests come from the operator's
trusted record on read. There is intentionally no cleartext file export command.
"""

import ctypes
import datetime as dt
import hashlib
import io
import json
import os
import re
import secrets
import struct
import tarfile
from pathlib import Path

MAGIC = b"SOCBOX\x01"
LIMIT = 256 * 1024**2
OVERHEAD = 8192
PATTERN = r"soc-\d{8}T\d{6}Z-[0-9a-f]{6}\.tar\.gz"


def valid_name(name):
    if not re.fullmatch(PATTERN, name, re.ASCII):
        raise ValueError("Snapshot filename rejected")
    return name


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check(data, expected, limit=LIMIT):
    if not 0 < len(data) <= limit or digest(data) != expected:
        raise ValueError("Unexpected length or SHA-256")


def inspect_snapshot(data, expected):
    """Read only the small manifest from a pinned image. Never extract local files."""
    check(data, expected)
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as arc:
            m = arc.next()
            if not (
                m and m.isfile() and m.name == "snapshot.json" and 0 < m.size <= 32768
            ):
                raise ValueError("Bad snapshot manifest")
            with arc.extractfile(m) as fp:
                info = json.load(fp)
        if (
            info["version"] not in ("0.1.5", "0.1.6", "0.1.7")
            or info["format"] != 1
            or info["home"] != "/etc/soc"
            or info["data"] != "/var/lib/soc"
            or type(info["size"]) is not int
            or info["size"] <= 0
            or not dt.datetime.fromisoformat(info["created"]).tzinfo
        ):
            raise ValueError("Not a supported SOC snapshot")
        return {key: info[key] for key in ("version", "created", "size")}
    except (
        tarfile.TarError,
        EOFError,
        OSError,
        TypeError,
        KeyError,
        UnicodeError,
    ) as error:
        raise ValueError("Invalid cold backup") from error


def dpapi(data, *, protect):
    """CurrentUser. No machine scope, entropy file, UI or cached credential."""
    if os.name != "nt":
        raise OSError("Windows DPAPI required")
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]

    ptr = ctypes.POINTER(Blob)
    void = ctypes.c_void_p
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    free = ctypes.WinDLL("kernel32", use_last_error=True).LocalFree
    free.argtypes = [void]
    free.restype = void
    method = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    method.argtypes = [ptr, void, ptr, void, void, wintypes.DWORD, ptr]
    method.restype = wintypes.BOOL
    raw = ctypes.create_string_buffer(data, len(data))
    original = Blob(len(data), ctypes.cast(raw, void))
    result = Blob()
    try:
        # CRYPTPROTECT_UI_FORBIDDEN = 1. The optional description is unused.
        if not method(
            ctypes.byref(original), None, None, None, None, 1, ctypes.byref(result)
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(raw, 0, len(raw))
        if result.data:
            ctypes.memset(result.data, 0, result.size)
            free(result.data)


def seal(data, expected):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    inspect_snapshot(data, expected)
    key = AESGCM.generate_key(bit_length=256)
    wrapped = dpapi(key, protect=True)
    if not 1 <= len(wrapped) <= 4096:
        raise ValueError("Invalid DPAPI key size")
    nonce = os.urandom(12)
    header = MAGIC + struct.pack(">H", len(wrapped)) + wrapped + nonce
    return header + AESGCM(key).encrypt(nonce, data, header)


def unseal(data, sealed_sha, source_sha):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    check(data, sealed_sha, LIMIT + OVERHEAD)
    if not data.startswith(MAGIC) or len(data) < len(MAGIC) + 32:
        raise ValueError("Invalid container")
    n = struct.unpack_from(">H", data, len(MAGIC))[0]
    start = len(MAGIC) + 2
    offset = start + n + 12
    if not 1 <= n <= 4096 or not 16 < len(data) - offset <= LIMIT + 16:
        raise ValueError("Invalid container length")
    key = dpapi(data[start : start + n], protect=False)
    if len(key) != 32:
        raise ValueError("Unexpected key length")
    result = AESGCM(key).decrypt(
        data[offset - 12 : offset], data[offset:], data[:offset]
    )
    inspect_snapshot(result, source_sha)
    return result


def local_path(path):
    if (
        not path.is_absolute()
        or not path.parent.is_dir()
        or path.resolve() != path
        or path.suffix != ".socbox"
        or not re.fullmatch(r"[A-Za-z0-9.-]{1,96}", path.name)
        or (os.name == "nt" and not re.fullmatch(r"[A-Za-z]:", path.drive))
    ):
        raise ValueError(
            "Use an absolute local path to a new .socbox in a protected directory"
        )


def verify(path, sealed_sha, source_sha):
    local_path(path)
    if not path.is_file() or path.stat().st_size > LIMIT + OVERHEAD:
        raise ValueError("Bad protected file size")
    with path.open("rb") as file:
        sealed = file.read(LIMIT + OVERHEAD + 1)
    return unseal(sealed, sealed_sha, source_sha)


def store(path, data, source_sha):
    local_path(path)
    if path.exists():
        raise FileExistsError("Refusing to replace an earlier backup")
    summary = inspect_snapshot(data, source_sha)
    sealed = seal(data, source_sha)
    sealed_sha = digest(sealed)
    length = len(sealed)
    partial = path.with_name(secrets.token_hex(16) + ".socbox")
    # Windows rename is atomic and refuses an existing destination.
    stream = partial.open("xb")
    try:
        with stream:
            stream.write(sealed)
            stream.flush()
            os.fsync(stream.fileno())
        del sealed
        verify(partial, sealed_sha, source_sha)
        partial.rename(path)
    finally:
        partial.unlink(missing_ok=True)
    return {
        "snapshot": summary,
        "source_sha256": source_sha,
        "source_bytes": len(data),
        "sealed_sha256": sealed_sha,
        "sealed_bytes": length,
        "verified": True,
    }


def endpoint(ip, name):
    import ipaddress

    host = ipaddress.IPv4Address(ip)
    if not re.fullmatch("[a-z][a-z0-9-]{0,62}", name) or not any(
        host in ipaddress.ip_network(net)
        for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
    ):
        raise ValueError("Private laboratory endpoint required")
    return str(host)


def session(args):
    import paramiko

    ip = endpoint(args.ip, args.hostname)
    client = paramiko.SSHClient()
    client.load_host_keys(str(args.host_keys))
    if not client.get_host_keys().lookup(ip):
        raise ValueError("Missing independent SSH host key")
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    client.connect(
        ip,
        username="qa",
        key_filename=str(args.identity),
        look_for_keys=False,
        allow_agent=False,
        timeout=20,
        banner_timeout=20,
        auth_timeout=20,
    )
    return client


def channel(client, name, commands):
    import shlex

    ch = client.get_transport().open_session(timeout=20)
    ch.settimeout(150)
    script = (
        f"""set -euo pipefail
umask 077
test "$(hostname)" = {shlex.quote(name)}
test "$(id -u)" = 0
case "$(cat /opt/soc/VERSION)" in
    0.1.5|0.1.6|0.1.7) ;;
    *) exit 2 ;;
esac
test "$(getenforce)" = Enforcing
test -z "$(ip -4 route show default; ip -6 route show default)"
"""
        + commands
    )
    ch.exec_command("sudo -n /bin/bash -c " + shlex.quote(script))
    return ch


def read_limited(ch, limit):
    """Bound reads and avoid repeated growth of a large Paramiko input buffer."""
    data = io.BytesIO()
    while part := ch.recv(min(256 * 1024, limit + 1 - data.tell())):
        data.write(part)
        if data.tell() > limit:
            raise ValueError("Snapshot exceeds the transfer limit")
    return data.getvalue()


def fetch(client, hostname, remote, expected):
    """Transfer a read-only, root-owned file by its exact name and trusted digest."""
    valid_name(remote)
    if not re.fullmatch("[0-9a-f]{64}", expected):
        raise ValueError("SHA-256 required")
    commands = f"""
f=/var/backups/soc/{remote}
test -f "$f"
test "$(readlink -f "$f")" = "$f"
test "$(stat -c '%u:%a' "$f")" = 0:600
test "$(stat -c '%s' "$f")" -le {LIMIT}
test "$(sha256sum < "$f" | cut -d ' ' -f 1)" = {expected}
exec cat -- "$f"
"""
    with channel(client, hostname, commands) as ch:
        ch.shutdown_write()
        data = read_limited(ch, LIMIT)
        if ch.recv_exit_status() != 0:
            raise RuntimeError("Remote snapshot check or transfer failed")
    inspect_snapshot(data, expected)
    return data


def transfer(ch, data, expected):
    check(data, expected)
    with ch.makefile("rb") as out:
        if out.readline(64) != b"READY\n":
            raise RuntimeError("Empty recovery node check failed")
        for i in range(0, len(data), 1024 * 1024):
            ch.sendall(data[i : i + 1024 * 1024])
        ch.shutdown_write()
        if out.readline(80).strip() != expected.encode() or ch.recv_exit_status() != 0:
            raise RuntimeError("Staged backup check failed")


def stage(client, hostname, data, expected):
    """Do not run restore. Only send to a fresh CentOS recovery host, in tmpfs."""
    version = inspect_snapshot(data, expected)["version"]
    commands = f"""
test "$(cat /opt/soc/VERSION)" = {version}
test ! -e /etc/soc
test ! -e /var/lib/soc
test -z "$(docker ps -aq)"
test "$(findmnt -n -o FSTYPE -T /run)" = tmpfs
test "$(df --output=avail -B1 /run | tail -1)" -gt {len(data) + 67108864}
test "$(wc -l < /proc/swaps)" = 1
mkdir -m 700 /run/soc-dr
cd /run/soc-dr
trap 'rm -f -- incoming.part' EXIT
echo READY
cat > incoming.part
test "$(stat -c '%u:%a:%s' incoming.part)" = 0:600:{len(data)}
sum=$(sha256sum < incoming.part | cut -d ' ' -f 1)
test "$sum" = {expected}
mv -T incoming.part snapshot.tar.gz
echo "$sum"
"""
    with channel(client, hostname, commands) as ch:
        transfer(ch, data, expected)


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Encrypted 0.1.5, 0.1.6 or 0.1.7 cold copy for a Windows QA operator"
    )
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("fetch", "check", "stage"):
        sub = actions.add_parser(action)
        sub.add_argument("--box", type=Path, required=True)
        sub.add_argument("--source-sha", required=True)
        if action != "check":
            sub.add_argument("--ip", required=True)
            sub.add_argument("--hostname", required=True)
            sub.add_argument("--identity", required=True, type=Path)
            sub.add_argument("--host-keys", required=True, type=Path)
        if action == "fetch":
            sub.add_argument("--archive", required=True)
        else:
            sub.add_argument("--sealed-sha", required=True)
        if action == "stage":
            sub.add_argument("--empty-recovery-lab", action="store_true", required=True)
    args = parser.parse_args()
    if os.name != "nt":
        raise OSError("Windows DPAPI required")
    local_path(args.box)
    if args.action == "fetch":
        if args.box.exists():
            raise FileExistsError("Use a new protected destination")
        with session(args) as client:
            data = fetch(client, args.hostname, args.archive, args.source_sha)
        report = store(args.box, data, args.source_sha)
    else:
        data = verify(args.box, args.sealed_sha, args.source_sha)
        report = {
            "snapshot": inspect_snapshot(data, args.source_sha),
            "source_sha256": digest(data),
            "source_bytes": len(data),
            "sealed_sha256": args.sealed_sha,
            "verified": True,
        }
        if args.action == "stage":
            with session(args) as client:
                stage(client, args.hostname, data, args.source_sha)
            report["staged"] = True
    report.update(action=args.action, utc=dt.datetime.now(dt.UTC).isoformat())
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
