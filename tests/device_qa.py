"""Isolated test of automatic Syslog registration. The sender uses two assigned test addresses and six marked messages."""

import argparse
import socket
import time
from datetime import datetime, timezone
from getpass import getpass
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path
from urllib.parse import urlsplit


def suitable(plan, address):
    ip = IPv4Address(address)
    if not (ip.is_private and not (ip.is_multicast or ip.is_unspecified or ip.is_loopback)):
        return False
    policy = plan["policy"]
    if address == plan["host"] or not policy["syslog"] or not policy["port_514"]:
        return False
    if not any(ip in IPv4Network(n) for n in plan["allowed"]) or any(
        ip in IPv4Network(n) for n in plan["reserved"]
    ):
        return False
    options = [p for p in policy["profiles"] if ip in IPv4Network(p["network"])]
    if not options:
        return False
    return max(options, key=lambda p: IPv4Network(p["network"]).prefixlen).get("synthetic") is True


def send(plan, address, mode, text):
    if not suitable(plan, address) or not IPv4Address(plan["host"]).is_private:
        raise ValueError("Requires isolated synthetic profile")
    if mode not in ("udp", "tcp") or not text.startswith("<") or len(text) > 512 or not text.isprintable():
        raise ValueError("Lab message")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if mode == "udp" else socket.SOCK_STREAM) as s:
        s.settimeout(5)
        s.bind((address, 0))
        s.connect((plan["host"], 514))
        s.sendall(text.encode("utf8") + (b"\n" if mode == "tcp" else b""))


def run_qa(lab, c, switch, firewall, emit=send):
    from tests.live import need, status

    plan = status(c.get("/api/onboarding")).json()
    need(
        plan["host"] == urlsplit(lab.url).hostname and IPv4Address(plan["host"]).is_private,
        "Use an isolated SOC host",
    )
    need(
        switch != firewall and all(suitable(plan, a) for a in [switch, firewall]),
        "Dedicated synthetic profiles",
    )
    need({"cisco", "syslog"} <= set(plan["sources"]), "Both feeds required")
    tag = "qa-net-" + lab.tag
    paths = []
    events = []

    def get(path, **params):
        return status(c.get("/api/" + path, params=params)).json()

    def wait_for(read, description, timeout=45):
        deadline = time.monotonic() + timeout
        while True:
            result = read()
            if result:
                return result
            if time.monotonic() >= deadline:
                raise AssertionError(description)
            time.sleep(0.7)

    def packet(origin, transport, line):
        now = datetime.now(timezone.utc).isoformat()
        name = "qa-access" if origin == switch else "qa-border"
        text = f"<166>1 {now} {name} qa - - - {line} {tag}"
        emit(plan, origin, transport, text)
        return text

    def config(aid):
        return get("devices/" + aid + "/configuration")

    def history(aid):
        return get("changes", asset=aid)["items"]

    def check_record(aid, expected, kind, count, mode):
        args = dict(section="network", asset=aid, synthetic="true", q=tag)

        def read():
            stream = get("dashboard", **args)["events"]
            return stream if len(stream) == count and all(e["indexed"] for e in stream) else None

        rows = wait_for(read, "Visibility and indexing")
        (found,) = [e for e in rows if e["kind"] == kind and e["id"] not in events]
        item = get("events/" + found["id"])["original"]
        need(
            found["synthetic"] and item["transport"] == "syslog-" + mode and item["payload"] == expected,
            "Check raw",
        )
        need(not get("dashboard", **dict(args, synthetic="false"))["events"], "Live stream separation")
        events.append(found["id"])

    sw = "net-" + switch
    fw = "net-" + firewall
    for aid in [sw, fw]:
        status(c.get("/api/assets/" + aid), 404)
    first = packet(switch, "udp", "Interface state changed")
    check_record(sw, first, "network.syslog", 1, "udp")
    need(config(sw)["binding"]["adapter"] == "syslog", "First message")
    link = "%LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to up"
    second = packet(switch, "tcp", link)
    check_record(sw, second, "network.link", 2, "tcp")
    asa = "%ASA-6-302014: Teardown TCP connection 99"
    third = packet(firewall, "udp", asa)
    check_record(fw, third, "network.end", 1, "udp")
    for aid, category in [(sw, "Коммутатор"), (fw, "Межсетевой экран")]:
        result = config(aid)
        a, b = result["asset"], result["binding"]
        need(a["kind"] == category and b["synthetic"] and b["adapter"] == "cisco", "Classification")
        need(b["peer"] == a["address"] == aid[4:] and not a["zabbix"], "Source address and mode")
        changes = history(aid)
        actions = [r["action"] for r in reversed(changes)]
        need(
            actions == (["syslog.create", "syslog.identify"] if aid == sw else ["syslog.create"]),
            "Binding count",
        )
        for r in changes:
            paths.append(
                dict(asset=aid, action=r["action"], seq=r["seq"], paths=[x["path"] for x in r["diff"]])
            )
        need(get("changes/pulse", asset=aid)["recent"]["seq"] == changes[0]["seq"], "Live signal")
    change = history(sw)[0]
    need(
        {"path": "/binding/adapter", "before": "syslog", "after": "cisco"} in change["diff"],
        "Tracked before and after",
    )
    status(c.post("/api/changes/" + str(change["seq"]) + "/seen"))
    need(history(sw)[0]["seen"], "Personal review")
    enable = "/api/devices/" + sw + "/enabled"
    try:
        status(c.post(enable, json={"enabled": False}))
        need(not config(sw)["asset"]["enabled"], "Disabled")
        packet(switch, "udp", link)
        # Observe another datagram in the same queue before resuming this stream.
        fourth = packet(firewall, "udp", asa)
        check_record(fw, fourth, "network.end", 2, "udp")
    finally:
        status(c.post(enable, json={"enabled": True}))
    last = packet(switch, "tcp", link)
    check_record(sw, last, "network.link", 3, "tcp")
    changes = history(sw)
    need([r["action"] for r in changes].count("syslog.create") == 1, "No re-creation")
    need(
        [r["diff"] for r in changes[:2]]
        == [
            [{"path": "/asset/enabled", "before": False, "after": True}],
            [{"path": "/asset/enabled", "before": True, "after": False}],
        ],
        "Enablement history",
    )
    exported = get("onboarding/configuration")
    need(len([x for x in exported["dynamic"] if x["id"] in (sw, fw)]) == 2, "Active configuration")
    lab.note(
        "automatic-syslog",
        synthetic=True,
        scope="lab",
        udp_port=514,
        tcp_port=514,
        sent=6,
        disabled=1,
        indexed=events,
        changes=paths,
        tag=tag,
        assets=[sw, fw],
    )


def main():
    from tests.live import Lab, status

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lab-url", required=True)
    p.add_argument("--ca", type=Path, required=True)
    p.add_argument("--admin", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--switch", required=True)
    p.add_argument("--firewall", required=True)
    args = p.parse_args()
    lab = Lab(args.lab_url, args.ca, {"login": args.admin, "password": getpass("SOC > ")}, args.output)
    with lab.client() as c:
        lab.preflight(c)
        try:
            run_qa(lab, c, args.switch, args.firewall)
        finally:
            status(c.post("/api/logout"))
        status(c.get("/api/me"), 401)
        lab.note("logout", after=401)


if __name__ == "__main__":
    main()
