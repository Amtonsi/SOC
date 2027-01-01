"""Shared deployment operations. Values printed by this module are public settings only."""

import hashlib
import json
import os
import re
import secrets
import subprocess as sp
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOME = Path(os.getenv("SOC_HOME", "/etc/soc"))
CFG = HOME / "config"
KEYS = HOME / "secrets"
CERT = HOME / "certs"
ENV = HOME / "compose.env"
VERSION = (ROOT / "VERSION").read_text().strip()
SERVICES = [
    "db",
    "wazuh.indexer",
    "wazuh.manager",
    "wazuh.dashboard",
    "zabbix",
    "zabbix-web",
    "agent",
    "soc",
    "worker",
    "receiver",
    "edge",
]


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def run(*args, stdin=None, capture=False, quiet=False, required=True, timeout=None):
    env = None
    if args[:2] == ("docker", "compose"):
        # Use only the accepted profile from --env-file, including on a pre-0.1.7 host.
        env = os.environ.copy()
        env.pop("COMPOSE_PROFILES", None)
    p = sp.run(
        [str(x) for x in args],
        cwd=ROOT,
        env=env,
        input=stdin,
        text=True,
        timeout=timeout,
        stdout=sp.PIPE if capture or quiet else None,
        stderr=sp.PIPE if quiet else None,
    )
    if required and p.returncode:
        raise RuntimeError(
            f"{Path(args[0]).name} {args[1] if len(args) > 1 else ''} завершился с кодом {p.returncode}"
        )
    return p.stdout.strip() if capture else p.returncode


def dc(*args, **kw):
    extra = ["-f", HOME / "networks.json"] if (HOME / "networks.json").is_file() else []
    return run(
        "docker",
        "compose",
        "--project-directory",
        ROOT,
        "-f",
        ROOT / "compose.yaml",
        *extra,
        "--env-file",
        ENV,
        *args,
        **kw,
    )


def obj(path):
    return json.loads(Path(path).read_bytes())


def dump(data):
    return json.dumps(data, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def sha(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def mkdir(p, mode=0o700, uid=0, gid=0):
    p = Path(p)
    check(not p.is_symlink(), "Недопустимая символическая ссылка")
    p.mkdir(exist_ok=True, parents=True)
    p.chmod(mode)
    os.chown(p, uid, gid)


def save(path, s, mode=0o600, uid=0, gid=0):
    """Only replace changed files. Bind mounts keep referring to the old inode on change."""
    path = Path(path)
    b = s if isinstance(s, bytes) else s.encode()
    check(not path.is_symlink(), "Ссылка вместо файла " + path.name)
    if path.exists() and path.read_bytes() == b:
        path.chmod(mode)
        os.chown(path, uid, gid)
        return
    tmp = path.with_name("." + path.name + "." + secrets.token_hex(5))
    with tmp.open("xb") as f:
        f.write(b)
        f.flush()
        os.fsync(f.fileno())
    tmp.chmod(mode)
    os.chown(tmp, uid, gid)
    os.replace(tmp, path)


def audit(action, **fields):
    with (HOME / "deploy.jsonl").open("a") as f:
        f.write(
            json.dumps(
                {
                    "ts": now(),
                    "action": action,
                    "uid": os.getenv("SUDO_USER", "root"),
                    "version": VERSION,
                    **fields,
                },
                ensure_ascii=False,
            )
            + "\n"
        )


def release_image():
    from .platform_image import payload

    # Use a new tag namespace for archives passed through stdin, distinct from directory builds.
    h = hashlib.sha256(b"soc-build-tar-v1\0")
    for name, digest in {"Dockerfile": sha(ROOT / "Dockerfile"), **payload(ROOT)}.items():
        h.update(name.encode() + b"\0" + bytes.fromhex(digest))
    return "soc/platform:" + VERSION + "-" + h.hexdigest()[:16]


def build(offline=False):
    from tools.images import image_id
    from tools.images import main as images

    from .platform_image import build_from_archive, payload, verify_image

    if offline:
        images("verify")
    else:
        try:
            images("verify")
        except ValueError:
            images("pull")
    tag = release_image()
    expected = payload(ROOT)
    image = image_id(tag)
    if not image:
        (ROOT / "build/wheels").mkdir(exist_ok=True, parents=True)
        cmd = ["docker", "build", "--pull=false", "--provenance=false", "-t", tag]
        if offline or list((ROOT / "build/wheels").glob("*.whl")):
            cmd += ["--network", "none"]
        build_from_archive(cmd, ROOT, expected)
        image = image_id(tag)
    verify_image(image, expected)
    return tag


def state():
    return obj(HOME / "installed.json") if (HOME / "installed.json").exists() else {}


def installed():
    check(state().get("ready"), "Нет завершённой установки")
    return obj(CFG / "site.json")


def directory_ok(path):
    return (
        isinstance(path, str)
        and re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)+[A-Za-z0-9_-]+", path)
        and not any(
            Path(path).is_relative_to(n) or Path(n).is_relative_to(path)
            for n in (
                "/etc",
                "/proc",
                "/sys",
                "/dev",
                "/run",
                "/boot",
                "/bin",
                "/lib",
                "/usr",
                "/root",
                "/home",
                "/var/lib/docker",
                "/var/lib/containerd",
                str(ROOT),
            )
        )
        and Path(path).resolve() == Path(path)
    )
