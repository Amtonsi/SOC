"""SQLite disk queue, also usable on a separate Linux Syslog relay with Python 3.12.
The optional relay only accepts UDP from one approved device. The downstream
acknowledgment is sent after durable enqueue, not after incident creation.
"""

import base64
import ipaddress
import json
import os
import socket
import sqlite3
import ssl
import sys
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path

# Keep the kernel buffer separate from the bounded, durable SQLite queue.
# Linux limits this request to net.core.rmem_max. Never grant CAP_NET_ADMIN.
UDP_BUFFER = 4 * 1024 * 1024


def bind_udp(host, port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < UDP_BUFFER:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, UDP_BUFFER)
        sock.bind((host, port))
        return sock
    except BaseException:
        sock.close()
        raise


def udp_stats(sock):
    """Observe only this IPv4 socket in the process network namespace, even during idle time."""
    result = {
        "udp_buffer_bytes": sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
        "udp_socket_drops": None,
        "udp_unread_bytes": None,
    }
    try:
        inode = str(os.fstat(sock.fileno()).st_ino)
        with Path("/proc/net/udp").open(encoding="ascii") as table:
            for line in table:
                fields = line.split()
                if len(fields) < 13 or fields[9] != inode:
                    continue
                # The queue column contains TX:RX in hex. Drops is the final decimal field.
                rx = int(fields[4].split(":")[1], 16)
                drops = int(fields[-1])
                if rx >= 0 and drops >= 0:
                    result.update(udp_socket_drops=drops, udp_unread_bytes=rx)
                break
    except (OSError, IndexError, ValueError):
        # The service may run with a restricted procfs. Unknown must stay distinct from zero.
        pass
    return result


class Spool:
    def __init__(self, path, limit_mb=128, records=50000):
        self.records = records
        self.limit = int(limit_mb * 1048576)
        self.db = sqlite3.connect(str(path), timeout=5)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA wal_autocheckpoint=128")
        self.db.execute("PRAGMA journal_size_limit=1048576")
        self.db.execute("PRAGMA max_page_count=" + str(max(256, self.limit // 4096)))
        self.db.executescript("""
          CREATE TABLE IF NOT EXISTS q(id INTEGER PRIMARY KEY, data BLOB NOT NULL);
          CREATE TABLE IF NOT EXISTS totals(id INTEGER PRIMARY KEY CHECK (id=1), size INTEGER,n INTEGER,accepted INTEGER,dropped INTEGER,sent INTEGER);
          INSERT OR IGNORE INTO totals VALUES(1,0,0,0,0,0);
          CREATE TRIGGER IF NOT EXISTS q_add AFTER INSERT ON q BEGIN
          UPDATE totals SET size=size+length(NEW.data),n=n+1,accepted=accepted+1; END;
          CREATE TRIGGER IF NOT EXISTS q_pop AFTER DELETE ON q BEGIN
          UPDATE totals SET size=size-length(OLD.data),n=n-1,sent=sent+1; END;""")

    def stats(self):
        r = self.db.execute("SELECT size,n,accepted,dropped,sent FROM totals").fetchone()
        return dict(
            zip(("bytes", "depth", "accepted", "dropped", "delivered"), r),
            capacity=self.limit,
            record_limit=self.records,
        )

    def add(self, item, lossy=True):
        b = json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode()
        try:
            with self.db:
                self.db.execute("BEGIN IMMEDIATE")
                n, size = self.db.execute("SELECT n,size FROM totals").fetchone()
                if n < self.records and size + len(b) < self.limit * 0.8:
                    self.db.execute("INSERT INTO q(data) VALUES(?)", (b,))
                    return True
        except sqlite3.OperationalError as e:
            if "full" not in str(e):
                raise
        if lossy:
            self.drop()
        return False

    def drop(self):
        with self.db:
            self.db.execute("UPDATE totals SET dropped=dropped+1")

    def peek(self, n=1):
        return [
            (idx, json.loads(b))
            for idx, b in self.db.execute("SELECT id,data FROM q ORDER BY id LIMIT ?", (n,))
        ]

    def ack(self, last):
        with self.db:
            self.db.execute("DELETE FROM q WHERE id<=?", (last,))

    def close(self):
        self.db.close()


def forward(c, item):
    # One frame per connection. Plaintext can only be chosen explicitly in an isolated lab.
    with socket.create_connection((c["upstream"], c["port"]), timeout=2) as transport:
        if c.get("lab_plaintext") is True:
            conn = transport
        else:
            ctx = ssl.create_default_context(cafile=c["ca"])
            if c.get("cert"):
                ctx.load_cert_chain(c["cert"], c["key"])
            conn = ctx.wrap_socket(transport, server_hostname=c.get("server_name", c["upstream"]))
        with conn:
            conn.sendall(b"SOC1 " + json.dumps(item, ensure_ascii=True, separators=(",", ":")).encode() + b"\n")
            line = conn.makefile("rb").readline(128)
            if line != ("ACK " + item["id"] + "\n").encode():
                raise OSError("ACK")


def relay(c):
    import threading

    os.umask(0o077)
    dbfile = Path(c["directory"]) / "queue.db"
    device = str(ipaddress.ip_address(c["device"]))
    q = Spool(dbfile, c["queue_mb"], c["queue_records"])

    def sender():
        queue = Spool(dbfile, c["queue_mb"], c["queue_records"])
        while True:
            rows = queue.peek(16)
            if not rows:
                time.sleep(0.2)
            for idx, item in rows:
                try:
                    forward(c, item)
                except OSError:
                    time.sleep(3)
                    break
                queue.ack(idx)

    sock = bind_udp(c["bind"], c["udp_port"])
    opened = datetime.now(UTC).isoformat()
    sock.settimeout(0.5)
    threading.Thread(target=sender, daemon=True).start()
    last = 0
    while True:
        if time.monotonic() - last >= 1:
            st = dbfile.with_name("relay.tmp")
            snapshot = dict(q.stats(), at=datetime.now(UTC).isoformat(), udp_started=opened)
            snapshot.update(udp_stats(sock))
            st.write_text(json.dumps(snapshot))
            st.replace(dbfile.with_name("relay.json"))
            last = time.monotonic()
        try:
            packet, (peer, _) = sock.recvfrom(65535)
        except TimeoutError:
            continue
        if peer != device or not packet:
            q.drop()
            continue
        row = {
            "id": uuid.uuid4().hex,
            "device": device,
            "at": datetime.now(UTC).isoformat(),
            "b64": base64.b64encode(packet).decode(),
        }
        q.add(row)


if __name__ == "__main__":
    relay(json.loads(Path(sys.argv[1]).read_bytes()))
