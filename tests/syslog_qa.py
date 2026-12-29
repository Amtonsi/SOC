"""QA of bounded, explicitly synthetic Cisco Syslog routes on a dedicated lab host."""

import argparse
import json
import socket
import time
from collections import Counter
from getpass import getpass
from hashlib import sha256
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import urlsplit

from tests.live import Lab, clock, need, status


class SyslogLab(Lab):
    def syslog(self, c):
        cfg = self.config
        host = urlsplit(self.url).hostname
        need(host == cfg["source_ip"] and not cfg["tls_clients"], "Use QA address and server authentication")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((host, cfg["ports"]["syslog_udp"]))
            src = ip_address(s.getsockname()[0])
        for t in ("tcp", "udp", "tls"):
            (r,) = [r for r in cfg["syslog_routes"] if r["transport"] == t and src in ip_network(r["network"])]
            need(
                r.get("synthetic") is True
                and r["source"] == "cisco"
                and r["asset"] == "qa-fw"
                and not r.get("relay"),
                "Dedicated synthetic Cisco route required",
            )
            if t == "udp":
                need(r.get("encoding") == "cp1251", "Explicit CP1251 route required")
        at = clock().isoformat()
        label = "probe-" + self.tag

        def packet(mode):
            return (
                f"<166>1 {at} qa-fw asa - - - %ASA-6-302014: Teardown TCP connection 46 {label} Приёмка {mode}"
            )

        def counted(data):
            return str(len(data)).encode() + b" " + data

        bad = b"\xff\xfe\xff" + label.encode()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(packet("udp").encode("cp1251"), (host, cfg["ports"]["syslog_udp"]))
        for t in ("tcp", "tls"):
            with (
                socket.create_connection((host, cfg["ports"]["syslog_" + t]), timeout=8) as conn,
                (conn if t == "tcp" else self.ctx.wrap_socket(conn, server_hostname=host)) as w,
            ):
                w.sendall(packet(t + "-lf").encode() + b"\n" + counted(packet(t + "-bytes").encode()))
                if t == "tls":
                    protocol = w.version()
                    w.sendall(counted(bad) + counted(packet("tls-resume").encode()))
        args = {"section": "network", "asset": "qa-fw", "q": label, "synthetic": "true"}
        deadline = time.monotonic() + 60
        while True:
            data = status(c.get("/api/dashboard", params=args)).json()
            if len(data["events"]) == 6 and all(e["indexed"] for e in data["events"]):
                break
            if time.monotonic() > deadline:
                raise AssertionError("Syslog count " + str(len(data["events"])))
            time.sleep(0.8)
        modes = Counter()
        got = set()
        for e in data["events"]:
            need(e["kind"] == "network.end" and e["synthetic"], "Cisco classification")
            row = status(c.get("/api/events/" + e["id"])).json()["original"]
            modes[row["transport"]] += 1
            got.add(row["payload"])
        need(modes == {"syslog-tcp": 2, "syslog-udp": 1, "syslog-tls": 3}, "Transport split")
        need(
            got == {packet(v) for v in ("udp", "tcp-lf", "tcp-bytes", "tls-lf", "tls-bytes", "tls-resume")},
            "Payload mismatch",
        )
        need(
            not status(c.get("/api/dashboard", params={**args, "synthetic": "false"})).json()["events"],
            "Test data leaked",
        )
        # Capture counters for the direct receiver, not the independent upstream relay.
        deadline = time.monotonic() + 30
        while True:
            h = status(c.get("/api/dashboard", params={"section": "health"})).json()["health"]["syslog"]
            if h and h["fresh"] and h["at"] > at:
                break
            if time.monotonic() > deadline:
                raise AssertionError("No fresh receiver statistics")
            time.sleep(1)
        need(h["udp_buffer_bytes"] >= 4194304, "UDP socket buffer too small")
        need(h["udp_socket_drops"] == 0 and h["dropped"] == 0, "Kernel or queue losses detected")
        need(h["udp_unread_bytes"] is not None and h["udp_started"], "Missing socket state")
        self.note(
            "syslog",
            udp={k: v for k, v in h.items() if k.startswith("udp_") or k in ("dropped", "at")},
            synthetic=True,
            tls=protocol,
            transport=modes,
            malformed_sha256=sha256(bad).hexdigest(),
            event_ids=[e["id"] for e in data["events"]],
            probe=label,
        )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lab-url", required=True)
    p.add_argument("--site", type=Path, required=True)
    p.add_argument("--ca", type=Path, required=True)
    p.add_argument("--admin", required=True)
    p.add_argument("--output", type=Path, required=True)
    args = p.parse_args()
    lab = SyslogLab(args.lab_url, args.ca, {"login": args.admin, "password": getpass("SOC > ")}, args.output)
    lab.config = json.loads(args.site.read_bytes())
    lab.run(["syslog"])
