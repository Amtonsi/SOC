"""Bounded Syslog UDP, TCP and TLS. No response actions are exposed to sources."""

import asyncio
import base64
import json
import logging
import os
import re
import ssl
import time
import uuid
from contextlib import nullcontext
from datetime import timedelta
from pathlib import Path

from .adapters import parse
from .db import Jsonb, canonical, connect, count, sha
from .devices import bind_frame, direct_route
from .ingest import ingest, reject_digest, screen
from .settings import clean_error, report, site, stamp, utc
from .spool import Spool, bind_udp, udp_stats

ROOT = Path("/spool")
LIMIT = 150000
log = logging.getLogger("receiver")


def route(addr, transport):
    return direct_route(addr, transport)


def prepare(packet, r, addr, transport):
    uid = uuid.uuid4().hex
    peer = addr
    when = utc()
    if r.get("relay"):
        if not packet.startswith(b"SOC1 "):
            raise ValueError("Missing relay frame")
        frame = json.loads(packet[5:])
        if r["relay"] != frame["device"] or not re.fullmatch("[a-f0-9]{32}", frame["id"]):
            raise ValueError("Device")
        peer = frame["device"]
        when = stamp(frame["at"])
        if when > utc() + timedelta(seconds=site()["clock_skew"]):
            raise ValueError("Relay timestamp")
        uid = frame["id"]
        packet = base64.b64decode(frame["b64"], validate=True)
    header = {
        "id": uid,
        "at": when.isoformat(),
        "asset": r["asset"],
        "source": r["source"],
    }
    if r.get("automatic"):
        header.update(automatic=True, profile=r["profile"])
    # A valid relay envelope may contain a permanently undecodable datagram.
    # Put only its digest into the same durable queue before acknowledging it.
    try:
        if not 0 < len(packet) <= 65535:
            raise ValueError("Frame length")
        try:
            s = packet.decode("utf8")
        except UnicodeDecodeError:
            if r.get("encoding") != "cp1251":
                raise
            s = packet.decode("cp1251")
        s = s.strip("\r\n\0")
        if not s:
            raise ValueError("Empty")
        screen(s)
        if s.lstrip().startswith("{"):
            screen(json.loads(s))
    except (ValueError, RecursionError):
        return dict(
            header,
            error="Ошибка кодировки, формата или запрещённое поле",
            digest=sha(packet),
        )
    return dict(
        header,
        addr=addr,
        peer=peer,
        transport=transport,
        raw=s,
        synthetic=r.get("synthetic", False),
        correction=r.get("clock_correction_seconds", 0),
    )


def envelope(item):
    """Redacted summary for Wazuh JSON decoder. Raw data stays in the evidence table."""
    e = parse(item["source"], item["raw"], stamp(item["at"]))
    data = {
        "kind": e.kind,
        "device": item["asset"],
        "id": item["id"],
        "source": item["source"],
    }
    data.update(
        {
            k: e.data[k]
            for k in ("src", "dst", "sport", "dport", "protocol", "action", "code")
            if e.data.get(k) is not None
        }
    )
    if data.get("src"):
        data["flow"] = item["asset"] + "|" + str(data["src"])
    return data


def mirror(data):
    folder = ROOT / "forward"
    today = utc().date().isoformat()
    path = folder / ("ingress-" + today + ".jsonl")
    limit = site()["queue_mb"] * 1048576
    if path.exists() and path.stat().st_size > limit:
        raise BufferError("mirror quota")
    with path.open("a", encoding="utf8") as f:
        if os.name == "posix":
            os.fchown(f.fileno(), -1, 999)
            os.fchmod(f.fileno(), 0o640)
        f.write(canonical({"soc_inbound": data}) + "\n")
    if time.monotonic() - getattr(mirror, "checked", 0) > 600:
        for old in folder.glob("ingress-????-??-??.jsonl"):
            if old.stat().st_mtime < time.time() - 2 * 86400:
                old.unlink()
        mirror.checked = time.monotonic()


class Refused(Exception):
    """Rollback a provisional mapping together with a refused frame."""


def deliver(rows):
    missed = 0
    with connect() as db:
        room = (
            site()["queue_records"] - db.execute("SELECT count(*) AS n FROM mirror_pending").fetchone()["n"]
        )
        for idx, item in rows:
            received = stamp(item["at"])
            if "error" in item:
                reject_digest(
                    db,
                    item["source"],
                    item["error"],
                    item.get("digest") or sha(item["id"]),
                    item["asset"],
                )
                continue
            automatic = item.get("automatic", False)
            try:
                with db.transaction() if automatic else nullcontext():
                    if automatic and (reason := bind_frame(db, item)):
                        reject_digest(db, "syslog", reason, sha(item["raw"]), item["asset"])
                        continue
                    result = ingest(
                        db,
                        item["source"],
                        item["asset"],
                        item["raw"],
                        transport="syslog-" + item["transport"],
                        sender=item["peer"],
                        uid=item["id"],
                        received=received,
                        correction=item.get("correction", 0),
                        synthetic=item.get("synthetic", False),
                        attribute_flow=not automatic,
                    )
                    if automatic and result["status"] not in ("accepted", "duplicate"):
                        raise Refused
            except Refused:
                reject_digest(db, "syslog", "Запись не принята", sha(item["raw"]), item["asset"])
                continue
            if result["status"] == "accepted" and not item.get("synthetic"):
                if room > 0:
                    db.execute(
                        "INSERT INTO mirror_pending(id,payload) VALUES(%s,%s) ON CONFLICT DO NOTHING",
                        (item["id"], Jsonb(envelope(item))),
                    )
                    room -= 1
                else:
                    count(db, "mirror_capacity")
                    missed += 1
    return missed


def send_mirror():
    with connect() as db:
        rows = db.execute("""SELECT id,payload FROM mirror_pending WHERE next_at<=now() AND attempts<5
                ORDER BY next_at,created LIMIT 250 FOR UPDATE SKIP LOCKED""").fetchall()
        for row in rows:
            mirror(row["payload"])
        if rows:
            db.execute(
                """UPDATE mirror_pending SET next_at=clock_timestamp()+interval '90 seconds'*(attempts+1),
                attempts=attempts+1 WHERE id=ANY(%s)""",
                ([v["id"] for v in rows],),
            )
        state = db.execute(
            """SELECT count(*) AS waiting,count(*) FILTER (WHERE attempts>=5) AS exhausted FROM mirror_pending"""
        ).fetchone()
        return state, len(rows)


async def frame(reader):
    # RFC 6587 octet counting and newline framing, with a hard input limit.
    data = await reader.readexactly(1)
    if data.isdigit():
        while data.isdigit() and len(data) < 7:
            data += await reader.readexactly(1)
        if data.endswith(b" ") and data[:-1].isdigit():
            n = int(data[:-1])
            if not 1 <= n <= LIMIT:
                raise ValueError("Oversized frame")
            return await reader.readexactly(n)
    if data.endswith(b"\n"):
        return data
    buf = data + await reader.readuntil(b"\n")
    if len(buf) > LIMIT:
        raise ValueError("Oversized frame")
    return buf.rstrip(b"\r\n")


class Server(asyncio.DatagramProtocol):
    def __init__(self, queue):
        self.queue = queue
        self.active = 0
        self.denied = 0
        self.decode_errors = 0
        self.mirror_errors = 0
        self.last_error = ""

    def add(self, buf, r, addr, transport, lossy):
        try:
            item = prepare(buf, r, addr, transport)
        except (
            ValueError,
            KeyError,
            TypeError,
            AttributeError,
            OverflowError,
            OSError,
            RecursionError,
        ):
            self.decode_errors += 1
            return None  # Unverified envelope, no ACK.
        if "error" in item:
            self.decode_errors += 1
        return item["id"] if self.queue.add(item, lossy) else None

    def datagram_received(self, buf, peer):
        r = route(peer[0], "udp")
        if not r:
            self.denied += 1
        else:
            self.add(buf, r, peer[0], "udp", True)

    async def stream(self, reader, writer):
        addr = writer.get_extra_info("peername")[0]
        t = "tls" if writer.get_extra_info("ssl_object") else "tcp"
        r = route(addr, t)
        if not r or self.active >= 64:
            self.denied += 1
            writer.close()
            return
        self.active += 1
        try:
            while True:
                packet = await asyncio.wait_for(frame(reader), timeout=30)
                if not packet:
                    continue
                uid = self.add(packet, r, addr, t, not r.get("relay"))
                if not uid:
                    break
                if r.get("relay"):
                    writer.write(("ACK " + uid + "\n").encode())
                    await writer.drain()
        except (asyncio.IncompleteReadError, TimeoutError, OSError):
            pass
        except (ValueError, asyncio.LimitOverrunError):
            self.decode_errors += 1
        finally:
            writer.close()
            self.active -= 1

    async def send(self):
        while True:
            rows = self.queue.peek(100)
            if not rows:
                await asyncio.sleep(0.15)
                continue
            try:
                self.mirror_errors += await asyncio.to_thread(deliver, rows)
                self.queue.ack(rows[-1][0])
                self.last_error = ""
            except Exception as ex:  # noqa: BLE001 - retain the batch on any downstream failure
                self.last_error = clean_error(ex)
                log.warning("queue paused %s", self.last_error)
                await asyncio.sleep(3)

    async def forwarding(self):
        self.mirroring = {}
        while True:
            try:
                self.mirroring, sent = await asyncio.to_thread(send_mirror)
                await asyncio.sleep(0.05 if sent == 250 else 2)
            except Exception as exc:  # noqa: BLE001 - isolate mirror retries from ingestion
                self.mirror_errors += 1
                self.mirroring = {"error": clean_error(exc)}
                await asyncio.sleep(6)

    async def stats(self, udp):
        opened = utc().isoformat()
        while True:
            report(
                "syslog",
                dict(
                    self.queue.stats(),
                    **udp_stats(udp),
                    udp_started=opened,
                    active=self.active,
                    denied=self.denied,
                    decode_errors=self.decode_errors,
                    mirror_errors=self.mirror_errors,
                    mirror=getattr(self, "mirroring", {}),
                    error=self.last_error,
                ),
            )
            await asyncio.sleep(3)


async def main():
    os.umask(0o027)
    c = site()
    q = Spool(ROOT / "syslog.sqlite", c["queue_mb"], c["queue_records"])
    server = Server(q)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain("/edge.pem", "/edge.key")
    if c["tls_clients"]:
        ctx.load_verify_locations("/syslog-ca.pem")
        ctx.verify_mode = ssl.CERT_REQUIRED
    udp = bind_udp("0.0.0.0", 5514)
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(lambda: server, sock=udp)
    try:
        tcp = await asyncio.start_server(server.stream, "0.0.0.0", 5514, limit=LIMIT, backlog=64)
        tls = await asyncio.start_server(
            server.stream,
            "0.0.0.0",
            6514,
            ssl=ctx,
            limit=LIMIT,
            backlog=64,
            ssl_handshake_timeout=5,
        )
        async with tcp, tls:
            await asyncio.gather(
                server.send(),
                server.forwarding(),
                server.stats(udp),
                tcp.serve_forever(),
                tls.serve_forever(),
            )
    finally:
        transport.close()
        q.close()


if __name__ == "__main__":
    asyncio.run(main())
