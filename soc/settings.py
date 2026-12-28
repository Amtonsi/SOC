"""Read-only configuration mounted by operators. Bind secrets separately per service."""

import json
import os
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

BASE = Path(__file__).resolve().parent
VERSION = (BASE.parent / "VERSION").read_text().strip()
CONFIG = Path(os.getenv("SOC_CONFIG", "/config"))
KEYS = Path(os.getenv("SOC_KEYS", "/run/keys"))
STATUS = Path(os.getenv("SOC_STATUS", "/status"))
CA = os.getenv("SOC_CA", "/ca.pem")


def utc():
    return datetime.now(timezone.utc)


def json_file(name):
    return json.loads((CONFIG / name).read_bytes())


@lru_cache
def site():
    return json_file("site.json")


def key(name):
    return (KEYS / name).read_text().strip()


def report(name, data):
    temp = STATUS / ("." + name + ".tmp")
    temp.write_text(json.dumps(dict(at=utc().isoformat(), **data), default=str, ensure_ascii=False))
    temp.replace(STATUS / (name + ".json"))


def clean_error(e):
    """No upstream HTTP bodies, headers or DSN in logs."""
    return type(e).__name__ + (" HTTP " + str(e.response.status_code) if hasattr(e, "response") else "")


def stamp(s, fallback=None):
    if isinstance(s, datetime):
        d = s
    elif s is None or s == "":
        return fallback
    elif isinstance(s, (int, float)) or isinstance(s, str) and re.fullmatch(r"\d{10,13}", s):
        n = float(s)
        d = datetime.fromtimestamp(n / 1000 if n > 10**11 else n, timezone.utc)
    else:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("Часовой пояс не указан")
    return d.astimezone(timezone.utc)
