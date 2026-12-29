"""Generate a lab-only site with two distinct security roles and one synthetic Syslog origin."""

import argparse
import ipaddress
import json
import os
from pathlib import Path

from ops.inputs import check_site, template


def lab(server, client, browser, relay, device, source_network, proxy=None, correction=0):
    roles = [server, client, browser, relay, device] + ([proxy] if proxy else [])
    ip = [ipaddress.IPv4Address(x) for x in roles]
    networks = ipaddress.IPv4Network(source_network)
    if len(set(ip)) != len(ip) or any(x.is_multicast or x.is_unspecified for x in ip):
        raise ValueError("Use distinct lab addresses")
    if any(x in networks for x in ip) or networks.prefixlen < 16:
        raise ValueError("Assign a separate test agent range")
    c = template()
    c.update(
        admin_ip=server,
        source_ip=server,
        fqdn=server,
        admin_networks=[client + "/32", browser + "/32"],
        source_networks=[client + "/32", relay + "/32", source_network] + ([proxy + "/32"] if proxy else []),
        expected_eps=2,
        raw_days=7,
        retention_days=14,
        admin="operator-soc",
        zabbix_login="operator-monitor",
        sites={
            "main": {"label": "Узел № 1", "password_days": 60},
            "west": {"label": "Узел № 2", "password_days": 90},
        },
    )
    c["onboarding"]["profiles"] = [
        dict(network=source_network, site="main", zone="IT", segment="Устройства стенда")
    ]
    c["syslog_routes"] = [
        dict(
            asset="qa-fw",
            network=client + "/32",
            source="cisco",
            transport=t,
            synthetic=True,
            encoding="cp1251" if t == "udp" else "utf-8",
        )
        for t in ("tcp", "udp", "tls")
    ] + [
        dict(
            asset="qa-fw",
            network=relay + "/32",
            source="cisco",
            transport="tls",
            relay=device,
            clock_correction_seconds=correction,
        )
    ]
    # Only add a legacy ID after the enrollment has been confirmed.
    assets = [
        dict(
            id="qa-fw",
            name="ASAv-LAB",
            site="main",
            zone="DMZ",
            segment="EVE-NG",
            kind="Межсетевой экран",
            address=device,
        ),
        dict(
            id="qa-in",
            name="PC-IN",
            site="main",
            zone="IT",
            segment="INSIDE",
            kind="VPCS",
            address="172.31.50.10",
        ),
        dict(
            id="qa-out",
            name="PC-OUT",
            site="main",
            zone="OT",
            segment="OUTSIDE",
            kind="VPCS",
            address="172.31.60.10",
            criticality=1,
        ),
        dict(id="qa-11", name="QA-11", site="west", zone="IT", segment="Windows", os="Windows 11"),
    ]
    # Windows clients may prepare the JSON. Paths and interfaces are always validated on installation.
    if os.name == "posix":
        check_site(c, host=False)
    return c, assets


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    for key in ["server", "client", "browser", "relay", "device", "source-network"]:
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--proxy")
    parser.add_argument("--correction", type=int, default=0)
    args = vars(parser.parse_args())
    output = args.pop("output")
    config, assets = lab(**args)
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for key, doc in [("site", config), ("assets", assets)]:
        path = output / (key + ".json")
        path.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        path.chmod(0o600)
    print("SOC QA", len(assets), "assets", len(config["syslog_routes"]), "routes")
