"""An adapter receives an untrusted record and returns a normalized event.
The asset and site are bound separately by the authenticated/approved transport.
"""

import importlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..settings import stamp, utc

REGISTRY = {}


class Invalid(ValueError):
    pass


def adapter(*names):
    def register(f):
        for n in names:
            if n in REGISTRY:
                raise ValueError("duplicate adapter " + n)
            REGISTRY[n] = f
        return f

    return register


@dataclass
class Event:
    kind: str
    title: str
    data: dict = field(default_factory=dict)
    subject: str = ""
    priority: int = 4
    at: Any = None
    quality: str = "ok"
    uid: str = ""
    source: str = ""


def boolean(v):
    if type(v) is bool:
        return v
    if type(v) in (str, int) and str(v).lower() in ("true", "1", "yes", "false", "0", "no"):
        return str(v).lower() in ("true", "1", "yes")
    return None


def number(v):
    return int(v) if type(v) in (int, str) and re.fullmatch(r"\d{1,17}", str(v)) else None


def only(record, *names):
    return {k: record[k] for k in names if k in record and record[k] is not None}


def kv(s):
    return {
        k: re.sub(r"\\([\\|=])", r"\1", v.strip().strip('"'))
        for k, v in re.findall(r'(?:^|[\s;])([\w.-]+)=("(?:[^"\\]|\\.)*"|.*?)(?=\s+[\w.-]+=|;[\w.-]+=|$)', s)
    }


def exchange(line):
    """CEF and LEEF headers, including escaped delimiters and custom LEEF separators."""
    match = re.search(r"\b(CEF|LEEF):\d+(?:\.\d+)?\|", line)
    if not match:
        return {"message": line, **kv(line)}
    fmt = match[1]
    fields = re.split(
        r"(?<!\\)\|", line[match.end() :], maxsplit=6 if fmt == "CEF" else 5 if "LEEF:2." in match[0] else 4
    )
    if len(fields) < (7 if fmt == "CEF" else 6 if "LEEF:2." in match[0] else 5):
        raise Invalid("Усечённый заголовок " + fmt)
    vendor, product, version, code = fields[:4]
    extra = fields[-1]
    if fmt == "CEF":
        parts = kv(extra)
        parts.update(name=fields[4].replace(r"\|", "|"), severity=fields[5])
    else:
        delim = fields[4] if len(fields) == 6 else "\t"
        if delim.lower().startswith("0x"):
            delim = chr(int(delim, 16))
        if len(delim) != 1:
            raise Invalid("Разделитель LEEF")
        parts = dict(pair.split("=", 1) for pair in extra.split(delim) if "=" in pair)
    parts.update(vendor=vendor, product=product, version=version, code=code, format=fmt)
    return parts


def parse(source, raw, received=None):
    if source not in REGISTRY:
        raise Invalid("Неизвестный адаптер")
    if not isinstance(raw, (str, dict)):
        raise Invalid("Нужен объект JSON или строка Syslog")
    if isinstance(raw, str) and raw.lstrip().startswith("{"):
        raw = json.loads(raw)
    if not raw or not isinstance(raw, (str, dict)):
        raise Invalid("Пустая или недопустимая запись")
    e = REGISTRY[source](raw)
    if not e or not isinstance(e.data, dict) or not isinstance(e.subject, str) or len(e.subject) > 512:
        raise Invalid("Неполная запись")
    if not isinstance(e.title, str) or not e.title.strip() or not re.fullmatch(r"[a-z0-9_.-]{1,64}", e.kind):
        raise Invalid("Неверный тип или заголовок")
    if any("\x00" in v for v in (e.subject, e.kind, e.title)) or e.priority not in (1, 2, 3, 4):
        raise Invalid("Некорректные поля события")
    if e.at is None and isinstance(raw, dict):
        e.at = raw.get("ts") or raw.get("timestamp")
    if e.at is None and isinstance(raw, str):
        m = re.search(r"(?:^|>|\s)(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d))\s", raw)
        if m:
            e.at = m[1]
    if not e.at:
        if e.quality == "ok":
            e.quality = "receipt_time"
        e.at = received or utc()
    e.at = stamp(e.at)
    if isinstance(raw, dict) and not e.uid:
        e.uid = str(raw.get("uid") or "")
    e.source = e.source or source
    return e


for f in sorted(Path(__file__).parent.glob("*.py")):
    if not f.name.startswith("_"):
        importlib.import_module("." + f.stem, __name__)
