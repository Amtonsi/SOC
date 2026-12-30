"""Read only Wazuh archives, with persisted offsets and restricted legacy decoding."""

import gzip
import json
import os
import re
import ssl
from contextlib import contextmanager
from pathlib import Path

import httpx

from .db import connect, count, mark, previous, sha
from .devices import confirmed_agent, enrolled_agent
from .ingest import ingest, quarantine
from .settings import CA, key, site, stamp, utc


def decode(line, xp):
    try:
        return json.loads(line.decode("utf-8"))
    except UnicodeDecodeError:
        latin = line.decode("latin1")
        raw = json.loads(latin)
        if str(raw.get("agent", {}).get("id")) not in xp or raw.get("location") != "WinEvtLog":
            raise ValueError("Non UTF-8 outside explicit XP scope") from None

        def one(m):
            token = m[0].encode("latin1")
            try:
                return token.decode("utf8")
            except UnicodeDecodeError:
                return token.decode("cp1251")

        return json.loads(re.sub(r'"(?:\\.|[^"\\])*"', one, latin))


def classify(row):
    data = row.get("data", {})
    text = row.get("full_log", "")
    loc = row.get("location", "")
    if not isinstance(data, dict):
        data = {}
    if data.get("soc_inbound") or loc.startswith("/soc-syslog/"):
        return None, None
    local = data
    if isinstance(text, str) and text.startswith("{"):
        try:
            original = json.loads(text)
            if isinstance(original, dict):
                local = original
        except ValueError:
            pass
    # Route Wazuh assessment metadata before examining untrusted recommendation text.
    # A check may quote sudoers, authentication logs and entire example commands.
    if loc == "sca" or isinstance(data.get("sca"), dict):
        assessment = local if local.get("type") else data.get("sca") or local
        if isinstance(assessment, dict) and assessment.get("type") in ("check", "summary"):
            return "integrity", {"sca": assessment}
        return "json", {"title": "Wazuh SCA · служебная запись", "message": text}
    if loc in ("rootcheck", "wazuh-monitord"):
        return "json", {"title": "Wazuh · " + loc, "message": text}
    for k, src in [("password_audit_v2", "password"), ("usb_storage", "usb"), ("password_policy", "policy")]:
        if k in local:
            return src, local[k]
    if "syscheck" in row:
        return "integrity", row
    if data.get("vulnerability"):
        return "integrity", data
    if "win" in data:
        return "windows", data
    if loc == "WinEvtLog" or text.startswith("WinEvtLog:"):
        return "windows", {
            "full_log": text,
            "eventid": data.get("id"),
            "targetusername": data.get("dstuser") or data.get("srcuser") or "",
        }
    if "%ASA-" in text:
        return "cisco", text
    if (
        row.get("agent", {}).get("id") == "000"
        or loc
        in (
            "journald",
            "/var/log/auth.log",
            "/var/log/messages",
            "/var/log/secure",
            "/var/log/syslog",
            "/var/log/audit/audit.log",
        )
        or "sshd" in text
    ):
        return "linux", {
            "message": text or row.get("rule", {}).get("description", "Системное сообщение Wazuh")
        }
    if text:
        return "json", {"title": "Wazuh · " + text[:140], "message": text}
    return "json", {"title": "Wazuh · " + row.get("rule", {}).get("description", "Событие")}


SELECT_FIELDS = "id,name,ip,status,version,os.name,os.version,os.arch,os.platform,lastKeepAlive"


def registered(db, agent, resolver=None):
    existing = db.execute("SELECT id,enabled FROM asset WHERE agent=%s", (agent,)).fetchone()
    if existing:
        return existing["id"] if existing["enabled"] else None
    if not site().get("onboarding", {}).get("agents") or not re.fullmatch("[0-9]{3,8}", str(agent)):
        return None
    if resolver is not None and agent in resolver:
        return resolver[agent]
    with api() as c:
        r = c.get("/agents", params={"agents_list": agent, "select": SELECT_FIELDS, "limit": 1})
        r.raise_for_status()
        rows = r.json()["data"]["affected_items"]
        aid = enrolled_agent(db, rows[0]) if len(rows) == 1 and rows[0]["id"] == agent else None
        if resolver is not None:
            resolver[agent] = aid
        return aid


# A quoted test message in the body of a real event must not change its origin.
# Classic Wazuh logs can have a local timestamp before the WinEvtLog header.
_XP_TEST_HEADER = re.compile(
    r"(?:\d{4} [a-z]{3} +\d{1,2} \d{2}:\d{2}:\d{2}[ \t]+)?"
    r"WinEvtLog:[ \t]*Application:[ \t]*\w+\(170\):[ \t]*SOC-QA[ \t]*(?=:|\Z)",
    re.IGNORECASE | re.ASCII,
)


def windows_test_marker(data):
    """Match the designated channel, event number and provider in one header."""
    if not isinstance(data, dict):
        return False
    if "win" in data:
        win = data["win"]
        system = win.get("system") if isinstance(win, dict) else None
        return (
            isinstance(system, dict)
            and system.get("channel") == "Application"
            and system.get("providerName") == "SOC-QA"
            and str(system.get("eventID")) == "170"
        )
    line = data.get("full_log")
    return isinstance(line, str) and _XP_TEST_HEADER.match(line) is not None


def archive_record(db, raw, ids, xp=None, resolver=None):
    try:
        row = decode(raw, site()["xp_agents"] if xp is None else xp)
        agent = row.get("agent", {}).get("id")
        source, data = classify(row)
        if not source:
            message = row.get("data", {}).get("soc_inbound")
            if not message:
                message = json.loads(row.get("full_log", "{}")).get("soc_inbound")
            if isinstance(message, dict) and row.get("location", "").startswith("/soc-syslog/"):
                db.execute("DELETE FROM mirror_pending WHERE id=%s", (message.get("id"),))
            return "mirror"
        if agent not in ids and (confirmed := registered(db, agent, resolver)):
            ids[agent] = confirmed
        if agent not in ids:
            return quarantine(db, "wazuh", "Агент не сопоставлен с активом", raw, str(agent))["status"]
        when = stamp(row["timestamp"])
        if isinstance(data, dict):
            data = dict(data)
            data.setdefault("timestamp", when.isoformat())
        test = source == "windows" and windows_test_marker(data)
        return ingest(
            db,
            source,
            ids[agent],
            data,
            transport="wazuh",
            sender=agent,
            received=when,
            synthetic=test,
            uid=str(row.get("id") or sha(raw)),
            original=row,
        )["status"]
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, OSError, RecursionError):
        return quarantine(db, "wazuh", "Не удалось декодировать архив", raw)["status"]


def archives(root=Path("/logs/archives"), limit=250):
    path = root / "archives.json"
    if not path.is_file():
        return {"state": "absent", "processed": 0}
    with connect() as db:
        ids = {
            r["agent"]: r["id"]
            for r in db.execute("SELECT id,agent FROM asset WHERE enabled AND agent IS NOT NULL")
        }
        xp = set(site()["xp_agents"]) | {
            row["peer"]
            for row in db.execute("SELECT peer FROM device_binding WHERE family='wazuh' AND platform='xp'")
        }
        resolver = {}
        cursor = previous(db, "archive", {})
        with path.open("rb") as live:
            st = os.fstat(live.fileno())
            offset = cursor.get("offset", 0)
            first = cursor.get("head")
            fh = live
            old = None
            changed = cursor and (
                cursor["inode"] != st.st_ino
                or offset > st.st_size
                or first
                and first != sha(live.readline(1048577))
            )
            if changed:
                # Prefer a rotated hardlink. Search compressed files only in the original day directory.
                folder = root / cursor.get("directory", "-")
                for candidate in sorted(folder.glob("ossec-archive-*.json*")):
                    if candidate.suffix not in (".json", ".gz"):
                        continue
                    if candidate.suffix == ".gz" and not candidate.name.endswith(".json.gz"):
                        continue
                    handle = gzip.open(candidate, "rb") if candidate.suffix == ".gz" else candidate.open("rb")
                    if first and sha(handle.readline(1048577)) == first:
                        old = handle
                        fh = old
                        break
                    handle.close()
                if not old:
                    count(db, "archive_rotation_unconfirmed")
                    offset = 0
            try:
                fh.seek(0)
                head = fh.readline(1048577)
                if not head.endswith(b"\n") and len(head) <= 1048576:
                    return {"state": "empty", "processed": 0}
                fh.seek(offset)
                processed = 0
                last_time = None
                while processed < limit:
                    pos = fh.tell()
                    line = fh.readline(1048577)
                    if not line:
                        break
                    if len(line) > 1048576:
                        while line and not line.endswith(b"\n"):
                            line = fh.readline(1048577)
                        quarantine(db, "wazuh", "Лимит строки архива", line)
                    elif not line.endswith(b"\n"):
                        fh.seek(pos)
                        break
                    else:
                        archive_record(db, line, ids, xp, resolver)
                        if processed == 0:
                            try:
                                last_time = stamp(json.loads(line.decode("utf8", "replace"))["timestamp"])
                            except Exception:
                                pass
                    processed += 1
                if old and processed < limit:
                    mark(db, "archive", {})
                else:
                    folder = (
                        cursor.get("directory")
                        if old
                        else (last_time or stamp(cursor.get("ts"), utc())).strftime("%Y/%b")
                    )
                    mark(
                        db,
                        "archive",
                        {
                            "inode": cursor.get("inode") if old else st.st_ino,
                            "offset": fh.tell(),
                            "head": sha(head),
                            "directory": folder,
                            "ts": (last_time or utc()).isoformat(),
                        },
                    )
                return {
                    "state": "rotated" if old else "active",
                    "processed": processed,
                    "backlog_bytes": max(0, st.st_size - (0 if old else fh.tell())),
                }
            finally:
                if old:
                    old.close()


@contextmanager
def api(login="soc-reader", secret="agentreader"):
    c = httpx.Client(
        base_url="https://wazuh.manager:55000",
        verify=ssl.create_default_context(cafile=CA),
        timeout=12,
        trust_env=False,
    )
    with c:
        t = c.post("/security/user/authenticate?raw=true", auth=(login, key(secret)))
        t.raise_for_status()
        c.headers["Authorization"] = "Bearer " + t.text
        yield c


def agents(inventory=False):
    with api() as c, connect() as db:
        ids = {
            r["agent"]: r["id"]
            for r in db.execute("SELECT id,agent FROM asset WHERE enabled AND agent IS NOT NULL")
        }
        offset = 0
        found = set()
        while True:
            r = c.get(
                "/agents",
                params={
                    "limit": 500,
                    "offset": offset,
                    "select": SELECT_FIELDS,
                },
            )
            r.raise_for_status()
            data = r.json()["data"]
            for a in data["affected_items"]:
                aid = a["id"]
                if aid not in ids:
                    device = enrolled_agent(db, a)
                    if not device:
                        continue
                    ids[aid] = device
                confirmed_agent(db, ids[aid], a)
                found.add(aid)
                a["ts"] = utc().isoformat()
                ingest(db, "agent", ids[aid], a, transport="wazuh-api")
                if inventory and a["status"] == "active":
                    packages = []
                    total = 0
                    while len(packages) < 10000:
                        result = c.get(
                            "/syscollector/" + aid + "/packages",
                            params={
                                "limit": 500,
                                "offset": len(packages),
                                "select": "name,version,architecture,vendor",
                            },
                        )
                        if not result.is_success:
                            total = -1
                            break
                        doc = result.json()["data"]
                        total = doc["total_affected_items"]
                        packages.extend(doc["affected_items"])
                        if len(packages) >= total or not doc["affected_items"]:
                            break
                    # A bounded view is explicitly marked incomplete.
                    packages = packages[:3500]
                    ingest(
                        db,
                        "agent",
                        ids[aid],
                        {
                            "status": "inventory",
                            "id": aid,
                            "packages": packages,
                            "total": total,
                            "complete": len(packages) == total,
                            "ts": utc().isoformat(),
                        },
                        transport="wazuh-api",
                    )
            offset += len(data["affected_items"])
            if offset >= data["total_affected_items"]:
                break
            if not data["affected_items"]:
                raise ValueError("partial agent list")
        for aid in ids.keys() - found:
            ingest(
                db,
                "agent",
                ids[aid],
                {"id": aid, "status": "missing", "ts": utc().isoformat()},
                transport="wazuh-api",
            )
        return {"registered": len(found), "expected": len(ids), "total": offset}
