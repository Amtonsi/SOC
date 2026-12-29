"""Identify protocols passively. Sender identity is never taken from the Syslog payload."""

import re
from datetime import datetime

from . import Event, Invalid, adapter, exchange

PRI = re.compile(r"^<([0-9]{1,3})>")
IETF = re.compile(
    r"^[1-9]\d{0,2} (?:-|(\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d))) "
    r"(\S{1,255}) (\S{1,48}) (\S{1,128}) (\S{1,32}) (?:-|(?:\[(?:[^\]\\]|\\.){1,8192}\])+)(?: |$)"
)
BSD = re.compile(
    r"^(?:(?P<mon>[A-Z][a-z]{2})\s+(?P<day>[0-3]?\d)(?:\s+(?P<year>\d{4}))?\s+"
    r"(?P<hms>\d\d:\d\d:\d\d)(?:\.\d+)?|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d))\s+(?P<host>\S{1,255})\s+"
)
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
KV_DATE = re.compile(r"^date=(\d{4}-\d\d-\d\d) time=(\d\d:\d\d:\d\d)(?:\s|$)")
KV_NAME = re.compile(r'(?:^|\s)devname=(?:"([^"]{1,127})"|(\S{1,127}))(?=\s|$)')
KV_ID = re.compile(r'(?:^|\s)devid="?(FG[A-Za-z0-9_-]{4,62})"?(?=\s|$)')
KV_LOG = re.compile(r'(?:^|\s)logid="?[0-9]{1,20}"?(?=\s|$)')
ASA = re.compile(r"%(ASA|FTD|PIX)-[0-7]-[0-9]{6}:\s*\S", re.IGNORECASE)
IOS = re.compile(r"%([A-Z0-9_]{1,48})-[0-7]-[A-Z_][0-9A-Z_]{0,63}:\s*\S")
HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}")
SWITCH = "Коммутатор"
FIREWALL = "Межсетевой экран"
GENERIC = "Сетевое устройство"


def identify(line):
    if not isinstance(line, str):
        raise Invalid("Формат Syslog")
    prefix = PRI.match(line)
    if line.startswith("<") and (not prefix or int(prefix[1]) > 191):
        raise Invalid("Приоритет Syslog")
    body = line[prefix.end() :].lstrip(" \t") if prefix else line
    ietf, bsd = IETF.match(body), BSD.match(body)
    # RFC 5424 allows a UTF-8 signature at the start of MSG only. Keep the raw frame intact.
    printable = body
    if ietf and body.startswith("\ufeff", ietf.end()):
        printable = body[: ietf.end()] + body[ietf.end() + 1 :]
    if not printable.isprintable() and not printable.replace("\t", " ").isprintable():
        raise Invalid("Недопустимые символы Syslog")
    host = ietf[2] if ietf else bsd["host"] if bsd else ""
    if bsd and bsd["mon"]:
        try:
            datetime(
                int(bsd["year"] or 2000),
                MONTHS.index(bsd["mon"]) + 1,
                int(bsd["day"]),
                *(int(x) for x in bsd["hms"].split(":")),
            )
        except ValueError as exc:
            raise Invalid("Дата Syslog") from exc
    if not HOST.fullmatch(host) or host.isdigit():
        host = ""
    family, model, kind = "syslog", "Syslog", GENERIC
    if fw := ASA.search(body):
        family, model, kind = "cisco", "Cisco " + fw[1].upper(), FIREWALL
    elif ios := IOS.search(body):
        family, model = "cisco", "Cisco IOS"
        if ios[1] in (
            "LINK",
            "LINEPROTO",
            "SW",
            "SW_MATM",
            "PM",
            "SPANTREE",
            "PORT_SECURITY",
            "DTP",
            "VLAN",
        ):
            kind = SWITCH
    elif prefix and (header := KV_DATE.match(body)):
        # A raw appliance export must have a complete product header, not just free-form key/value text.
        if not (KV_ID.search(body) and KV_LOG.search(body)):
            raise Invalid("Неполный заголовок журнала МЭ")
        datetime.fromisoformat(header[1] + "T" + header[2])
        if name := KV_NAME.search(body):
            value = name[1] or name[2]
            host = value if HOST.fullmatch(value) else ""
        kind = FIREWALL
    elif prefix and body.startswith(("CEF:", "LEEF:")):
        header = exchange(body)
        if not all(header.get(k) for k in ("format", "vendor", "product", "code")):
            raise Invalid("Неполный заголовок CEF/LEEF")
        if re.search(r"\b(?:Firewall|FortiGate|FortiOS|PAN-OS|NetScreen)\b", header["product"], re.I):
            kind = FIREWALL
        elif re.search(r"\b(?:Switch|ProCurve|EXOS)\b", header["product"], re.I):
            kind = SWITCH
    elif not (ietf or bsd or (prefix and re.match(r"[\w./@-]{1,64}(?:\[\d+\])?:\s+\S", body))):
        raise Invalid("Нет заголовка Syslog")
    elif re.search(r"\b(?:FortiGate|FortiOS|PAN-OS|NetScreen)\b", body, re.IGNORECASE):
        kind = FIREWALL
    elif re.search(r"\b(?:ProCurve|EXOS|SW_MATM|SPANTREE|MSTP)\b", body, re.IGNORECASE):
        kind = SWITCH
    return dict(adapter=family, model=model, kind=kind, reported=host)


@adapter("syslog")
def syslog(line):
    label = identify(line)
    pri = PRI.match(line)
    data = {"reported": label["reported"], "message": line[:4096]}
    if pri:
        data.update(facility=int(pri[1]) // 8, level=int(pri[1]) % 8)
    return Event(
        "network.syslog",
        "Syslog · " + line[:150],
        data,
        priority=3 if data.get("level", 7) < 4 else 4,
    )
