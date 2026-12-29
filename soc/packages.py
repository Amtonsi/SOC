"""Personal agent bundles. Private keys are not placed in PostgreSQL, logs or generated files on the server."""

import base64
import io
import ipaddress
import re
import secrets
import shutil
import tempfile
import threading
import zipfile
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from typing import Literal
from xml.etree import ElementTree as ET

import httpx
from fastapi import HTTPException
from pydantic import Field, StrictBool, field_validator

from tools.windows import XP_GROUP, prepare

from . import wazuh
from .db import Asset, Strict, audit, pending_address
from .devices import claim, quota, record
from .settings import BASE, VERSION, site

MEDIA = Path("/agent-media")
ROOT = BASE.parent
ONE_AT_A_TIME = threading.BoundedSemaphore(1)
WINDOWS = {"xp": "Windows XP", "win7": "Windows 7", "modern": "Windows 10/11 или Server"}
LINUX = "wazuh-agent-4.14.12-1.x86_64.rpm"
RPM_SHA = "e88574965576621ea5040526090f4d54a8f62d67dcbc6ec19097363787777f30"
SIGNER_SHA = "a378ca8dfa6b72122df288f64a0cde54f1cbfa3db9b43e6865cb73def35b5b17"


class Network(Strict):
    model: Literal["ios", "asa", "generic"]
    initial: StrictBool = False
    interface: str = Field(default="inside", pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,47}$")


class Package(Strict):
    name: str = Field(
        default_factory=lambda: "ARM-" + secrets.token_hex(5).upper(),
        pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{1,63}$",
    )
    platform: Literal["modern", "win7", "xp", "linux"]
    site: str
    zone: Literal["IT", "OT", "DMZ"] = "IT"
    segment: str = Field(default="АРМ", min_length=1, max_length=96)
    address: str | None = None

    @field_validator("name")
    @classmethod
    def valid_name(cls, name):
        if (
            name.lower().startswith("socxp-")
            or name.endswith(".")
            or re.fullmatch(r"(?i)(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", name)
        ):
            raise ValueError("Укажите имя компьютера")
        return name

    @field_validator("address")
    @classmethod
    def valid_ip(cls, addr):
        return str(ipaddress.IPv4Address(addr)) if addr else None


def network_text(body):
    c = site()
    server = c["source_ip"]
    port = 514 if c["onboarding"]["port_514"] else c["ports"]["syslog_udp"]
    trap = "logging trap informational\n" if body.initial else ""
    if body.model == "ios":
        return f"logging on\n{trap}logging host {server} transport udp port {port}\n"
    if body.model == "asa":
        return f"logging enable\n{trap}logging host {body.interface} {server} udp/{port}\n"
    return f"[syslog]\nserver={server}\ntransport=udp\nport={port}\n"


def installer(platform):
    if platform == "linux":
        return LINUX
    return "wazuh-agent-" + ("4.13.1" if platform == "xp" else "4.14.12") + "-1.msi"


def bundled(platform):
    return (MEDIA / installer(platform)).is_file() and (
        platform != "linux" or (MEDIA / "GPG-KEY-WAZUH").is_file()
    )


def linux_files(dest, full):
    dest.mkdir(mode=0o700)
    folder = ROOT / "agents/linux"
    template = (folder / "personal.conf.in").read_text(encoding="utf8")
    xml = template.replace("@SERVER@", site()["source_ip"]).replace("@PORT@", str(site()["ports"]["agent"]))
    ET.fromstring(xml)
    (dest / "ossec.conf").write_text(xml, encoding="utf8", newline="\n")
    shutil.copyfile(folder / "personal.sh", dest / "install.sh")
    if full:
        for filename, expected in [(LINUX, RPM_SHA), ("GPG-KEY-WAZUH", SIGNER_SHA)]:
            binary = MEDIA / filename
            if binary.is_symlink() or sha256(binary.read_bytes()).hexdigest() != expected:
                raise ValueError("Контрольная сумма пакета RPM или открытого ключа")
            shutil.copyfile(binary, dest / filename)


def public_files(dest, body):
    c = site()
    full = bundled(body.platform)
    if body.platform == "linux":
        linux_files(dest, full)
        command = "В каталоге с правами 0700 выполните sudo bash install.sh на совместимой ОС с RPM, x86_64 и systemd."
        missing = "Поместите рядом подписанный " + LINUX + " и GPG-KEY-WAZUH из автономного комплекта."
    else:
        args = SimpleNamespace(
            name=body.name,
            destination=dest,
            platform=body.platform,
            server=c["source_ip"],
            port=c["ports"]["agent"],
            enroll=c["ports"]["enroll"],
            threshold=c["sites"][body.site]["password_days"],
            media=MEDIA if full else None,
            xp_group=MEDIA / XP_GROUP if body.platform == "xp" and (MEDIA / XP_GROUP).exists() else None,
            enrollment_file=None,
        )
        prepare(args, personal=True)
        command = "В каталоге с доступом только для SYSTEM и администраторов запустите enroll.cmd от имени администратора."
        missing = (
            "Скопируйте из проверенного автономного комплекта "
            + installer(body.platform)
            + " под именем agent.msi."
        )
    text = [
        "SOC " + VERSION + " · " + body.name,
        "Индивидуальный комплект для одной новой рабочей станции.",
        "Содержит личный ключ агента. Не используйте для клонирования. Не публикуйте архив.",
        "Разместите файлы в защищённом локальном каталоге. Сверьте сумму архива, полученную в портале.",
        "Установка разрешается владельцем станции. На действующую установку пакет не накладывается.",
        "" if full else missing,
        command,
        *(
            [
                "XP. Эталон группы default включён. После запуска сверьте shared и журнал Wazuh."
                if (dest / "group-merged.mg").is_file()
                else "XP. Эталон отсутствует. Проверьте общие файлы группы вручную и контролируйте журнал Wazuh."
            ]
            if body.platform == "xp"
            else []
        ),
        "Проверьте в SOC состояние агента и поступление событий. Удалите рабочие копии комплекта по регламенту.",
        "Подключение к " + c["source_ip"] + " по TCP через порт " + str(c["ports"]["agent"]) + ".",
    ]
    (dest / "Порядок установки.txt").write_text("\r\n".join(text) + "\r\n", encoding="utf-8-sig")
    # Linux sha256sum must work with a POSIX locale. The key is supplied separately in memory.
    (dest / "SHA256SUMS").write_text(
        "".join(
            sha256(f.read_bytes()).hexdigest() + "  " + f.name + "\n"
            for f in sorted(dest.iterdir())
            if f.name != "SHA256SUMS" and f.name.isascii()
        ),
        encoding="ascii",
        newline="\n",
    )
    return full


class Declined(Exception):
    """The manager explicitly refused registration."""


def create_identity(name, address):
    addr = address or "any"
    with wazuh.api("soc-registrar", "registrar") as c:
        response = c.post("/agents", json={"name": name, "ip": addr})
        if response.status_code in (400, 409):
            raise Declined
        response.raise_for_status()
        body = response.json()
    if body.get("error"):
        raise Declined
    result = body["data"]
    peer = result["id"]
    line = base64.b64decode(result["key"], validate=True).decode("ascii").strip()
    parts = line.split(" ")
    if (
        not re.fullmatch(r"\d{3,8}", peer)
        or not int(peer)
        or len(parts) != 4
        or parts[:3] != [peer, name, addr]
        or not re.fullmatch("[A-Fa-f0-9]{64}", parts[3])
    ):
        raise ValueError("Несогласованный ответ менеджера")
    return peer, (line + "\n").encode("ascii")


def reserve(db, body, actor):
    c = site()
    if not c["onboarding"]["agents"]:
        raise HTTPException(409, "Выдача пакетов отключена")
    if body.site not in c["sites"] or not body.segment.isprintable():
        raise ValueError("Площадка или сегмент")
    if body.address:
        ip = ipaddress.IPv4Address(body.address)
        if (
            ip.is_loopback
            or ip.is_unspecified
            or ip.is_multicast
            or body.address in (c["source_ip"], c["admin_ip"])
            or not any(ip in ipaddress.IPv4Network(net) for net in c["source_networks"])
        ):
            raise ValueError("Адрес вне разрешённой сети")
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,1))", (body.address,))
        if (
            pending_address(db, body.address)
            or db.execute("SELECT 1 FROM asset WHERE address=%s::inet", (body.address,)).fetchone()
        ):
            raise HTTPException(409, "Адрес уже используется другим устройством")
    if db.execute("SELECT 1 FROM asset WHERE lower(name)=lower(%s)", (body.name,)).fetchone():
        raise HTTPException(409, "Устройство с таким именем уже зарегистрировано")
    if not quota(db, "wazuh"):
        raise HTTPException(409, "Достигнут лимит регистрации АРМ. Проверьте выданные пакеты и настройки")
    if not db.execute(
        """INSERT INTO package_request(name,login,site,zone,platform,stage,address)
           VALUES(lower(%s),%s,%s,%s,%s,'creating',%s) ON CONFLICT DO NOTHING RETURNING name""",
        (body.name, actor, body.site, body.zone, body.platform, body.address),
    ).fetchone():
        raise HTTPException(409, "Запрос уже принят. Сверьте имя в журнале подключений")
    audit(db, actor, "package.request", body.name, dict(platform=body.platform), body.site)
    db.commit()  # A lost manager response must never result in an automatic second create.


def failed(db, body, actor, declined):
    db.rollback()
    stage = "declined" if declined else "uncertain"
    reason = (
        "Менеджер отклонил запрос. Проверьте уникальность имени"
        if declined
        else "Выдача не подтверждена. Проверьте регистрацию в Wazuh до повторной установки"
    )
    db.execute("UPDATE package_request SET stage=%s WHERE name=lower(%s)", (stage, body.name))
    record(
        db,
        actor,
        "package.failed",
        SimpleNamespace(site=body.site, zone=body.zone, id="", name=body.name),
        "Wazuh API",
        reason,
        {},
        {},
    )
    db.commit()
    raise HTTPException(409 if declined else 502, reason)


def package(db, body, actor):
    if not ONE_AT_A_TIME.acquire(blocking=False):
        raise HTTPException(429, "Выполняется выдача другого пакета")
    try:
        if body.site not in site()["sites"]:
            raise ValueError("Площадка")
        with tempfile.TemporaryDirectory(prefix="soc-agent-") as folder:
            dest = Path(folder) / "package"
            full = public_files(dest, body)
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as z:
                for path in sorted(dest.iterdir()):
                    z.write(path, path.name)
                reserve(db, body, actor)
                # Native Filebeat has a static decoder. Only the manager name is qualified, the asset keeps its name.
                manager_name = (
                    ("socxp-" + secrets.token_hex(6) + "-" + body.name[:44])
                    if body.platform == "xp"
                    else body.name
                )
                try:
                    peer, line = create_identity(manager_name, body.address)
                except (
                    Declined,
                    httpx.HTTPError,
                    ValueError,
                    UnicodeError,
                    KeyError,
                    TypeError,
                    OSError,
                ) as exc:
                    failed(db, body, actor, isinstance(exc, Declined))
                z.writestr("client.keys", line)
        aid = "arm-" + peer
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s,0))", (aid,))
        if db.execute("SELECT 1 FROM asset WHERE id=%s OR agent=%s", (aid, peer)).fetchone():
            failed(db, body, actor, False)
        a = Asset(
            id=aid,
            name=body.name,
            site=body.site,
            zone=body.zone,
            segment=body.segment,
            agent=peer,
            address=body.address,
            kind="АРМ",
            os=WINDOWS.get(body.platform, "Linux"),
            expected={"agent": 300},
        )
        b = dict(
            family="wazuh",
            peer=peer,
            adapter="agent",
            reported=manager_name,
            model="Wazuh Agent",
            platform=body.platform,
            profile="",
            first_transport="package",
        )
        claim(
            db,
            a,
            b,
            actor,
            "package.create",
            "Wazuh № " + peer,
            "Выпущен индивидуальный пакет. Ожидается подключение АРМ",
        )
        db.execute(
            "UPDATE package_request SET stage='issued',agent=%s,asset=%s WHERE name=lower(%s)",
            (peer, aid, body.name),
        )
        return buf.getvalue(), aid, full
    finally:
        ONE_AT_A_TIME.release()
