#!/usr/bin/python3
"""Offline cache for isolated CentOS Stream 10 hosts. Does not install packages."""

import argparse
import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path

MEDIA = {
    "server": (
        Path("/opt/offline"),
        "host/",
        "53425c4291f94d9f170815923de1974235bc26bd3a81e3b45156d00b884ba8e7",
        152,
    ),
    "console": (
        Path("/opt/soc-console/os"),
        "",
        "0699b5c348736c99c664f8b4971b21d249e3d36fae59a1632bbc8f1d42bab3f5",
        471,
    ),
}
UNIT = "dnf-makecache.service"
CHECKLIST = Path("/etc/soc-offline-dnf/SHA256SUMS")
DROPIN = Path("/etc/systemd/system/dnf-makecache.service.d/60-soc-offline.conf")


def require(value, reason):
    if not value:
        raise ValueError(reason)


def audit(root, prefix, pin, size):
    """The relay has only the host subtree. Authenticate its entries using the full release manifest."""
    manifest = root / "SHA256SUMS"
    folder = root / prefix
    require(manifest.resolve() == manifest and manifest.is_file(), "Invalid checksums path")
    require(folder.resolve() == folder and folder.is_dir(), "Invalid local mirror")
    raw = manifest.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == pin, "Unexpected release manifest")
    trusted = {"SHA256SUMS": pin}
    for line in raw.decode("ascii").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})  ([a-zA-Z0-9_+@.~-]+(?:/[a-zA-Z0-9_+@.~-]+)*)", line)
        require(m is not None, "Invalid checksum entry")
        digest, name = m.groups()
        if name.startswith(prefix):
            require(
                name not in trusted and not {"..", "."}.intersection(name.split("/")),
                "Invalid media entry",
            )
            trusted[name] = digest
    require(
        len(trusted) == size + 1 and prefix + "repodata/repomd.xml" in trusted,
        "Missing local metadata",
    )
    visited = {"SHA256SUMS"}
    for p in folder.rglob("*"):
        require(not p.is_symlink() and p.resolve() == p, "Link in local repository")
        if p.is_dir():
            continue
        name = p.relative_to(root).as_posix()
        require(name in trusted and p.is_file(), "Unexpected file in local repository")
        with p.open("rb") as f:
            require(
                hashlib.file_digest(f, "sha256").hexdigest() == trusted[name],
                "Changed local payload",
            )
        visited.add(name)
    require(visited == set(trusted), "Incomplete local package repository")
    return "".join(d + "  " + n + "\n" for n, d in sorted(trusted.items())).encode("ascii")


def unit(kind):
    root, prefix, _, _ = MEDIA[kind]
    repo = "soc-offline" if kind == "server" else "soc-console"
    args = [
        "/usr/bin/dnf",
        "--disablerepo=*",
        f"--repofrompath={repo},file://{(root / prefix).as_posix()}",
        f"--enablerepo={repo}",
        f"--setopt={repo}.gpgcheck=1",
        "--setopt=localpkg_gpgcheck=1",
        "--refresh",
        "makecache",
    ]
    return (
        "# SOC / local cache " + kind + "\n[Service]\n"
        "WorkingDirectory=" + root.as_posix() + "\nExecStart=\n"
        "ExecStartPre=/usr/bin/sha256sum --quiet -c " + CHECKLIST.as_posix() + "\n"
        "ExecStart=" + " ".join(args) + "\n"
    ).encode("ascii")


CHECKSUMS = {
    "server": "50deb06bde13e767776d51578267d3a221d90212844f80c9ba9ccf306a8245ea",
    "console": "8ff7384186aaa25ac0a71d9a1be61e5a48e2b6f0139a314461608f26e5695d6c",
}


def command(*args):
    return subprocess.check_output(args, text=True, timeout=130).strip()


def protected(path, directory=False):
    require(path.resolve() == path, "Indirect path")
    st = path.stat()
    require(st.st_uid == 0 and not st.st_mode & 0o022, "Expected root-owned protected paths")
    require(
        stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode),
        "Unexpected file type",
    )


def managed_unit(kind, data):
    # The signed 0.1.5 supplement used a versioned comment for this identical payload.
    current = unit(kind)
    prior = current.replace(b"# SOC /", b"# SOC 0.1.5 /", 1)
    return data in (current, prior)


def require_installed(kind):
    for p in (DROPIN, CHECKLIST):
        protected(p.parent, True)
        protected(p)
    require(managed_unit(kind, DROPIN.read_bytes()), "Do not overwrite a customized unit")
    require(
        hashlib.sha256(CHECKLIST.read_bytes()).hexdigest() == CHECKSUMS[kind],
        "Unexpected manifest",
    )


def one_shot():
    command("systemctl", "daemon-reload")
    command("systemctl", "start", UNIT)
    require(
        command("systemctl", "show", "--property=Result", "--value", UNIT) == "success",
        "Refresh failed",
    )
    require(
        command("systemctl", "is-active", "dnf-makecache.timer") == "active",
        "Timer inactive",
    )


def apply(kind, manifest):
    if DROPIN.exists() or CHECKLIST.exists():
        require_installed(kind)
        one_shot()
        return
    require(
        not command("systemctl", "show", "--value", "-p", "DropInPaths", UNIT),
        "Review existing overrides",
    )
    created = []
    try:
        for name, data in ((CHECKLIST, manifest), (DROPIN, unit(kind))):
            protected(name.parent.parent, True)
            name.parent.mkdir(mode=0o755, exist_ok=True)
            protected(name.parent, True)
            with name.open("xb") as f:
                created.append(name)
                os.fchmod(f.fileno(), 0o644)
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            command("restorecon", str(name.parent), str(name))
        require_installed(kind)
        one_shot()
    except BaseException:
        for name in reversed(created):
            name.unlink(missing_ok=True)
        command("systemctl", "daemon-reload")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=MEDIA)
    parser.add_argument("action", choices=("verify", "apply", "remove"))
    args = parser.parse_args()
    require(os.geteuid() == 0, "Use root")
    require(
        Path("/etc/centos-release").read_text().startswith("CentOS Stream release 10"),
        "CentOS Stream 10",
    )
    if args.action == "remove":
        require_installed(args.kind)
        DROPIN.unlink()
        CHECKLIST.unlink()
        command("systemctl", "daemon-reload")
        print("Restored original DNF service")
        return
    require(
        not any(command("ip", af, "route", "show", "default") for af in ("-4", "-6")),
        "Use an isolated host",
    )
    require(command("getenforce") == "Enforcing", "Check SELinux")
    spec = MEDIA[args.kind]
    root, prefix = spec[:2]
    protected(root, True)
    protected(root / "SHA256SUMS")
    for item in [root / prefix, *(root / prefix).rglob("*")]:
        protected(item, item.is_dir())
    payload = audit(*spec)
    require(
        hashlib.sha256(payload).hexdigest() == CHECKSUMS[args.kind],
        "Inconsistent media",
    )
    print("Local payload OK", spec[-1], "files", spec[2], flush=True)
    if args.action == "apply":
        apply(args.kind, payload)
        print("Local-only DNF metadata refresh verified. Timer active.")


if __name__ == "__main__":
    main()
