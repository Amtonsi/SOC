"""Use the real sign-in path through the recovered edge. Print no HTTP bodies."""

import http.cookiejar
import json
import os
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

HOST = "10.77.40.49"


def check_scope(links, routes):
    if routes or {link["ifname"] for link in links} != {"lo", "qa0"}:
        raise ValueError("Only the disposable internal client is supported")
    addresses = {
        a["local"]
        for item in links
        if item["ifname"] == "qa0"
        for a in item.get("addr_info", [])
    }
    if addresses != {"10.77.40.1", "10.77.40.2"}:
        raise ValueError("Recovery peers do not match")


def safe_target(path):
    if (
        not path.startswith("/")
        or path.startswith("//")
        or "\\" in path
        or not path.isprintable()
    ):
        raise ValueError("Only local paths")
    return f"https://{HOST}" + path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def check_edge(ca, login, report=lambda _: None):
    ctx = ssl.create_default_context(cafile=str(ca))
    cookies = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPCookieProcessor(cookies),
        NoRedirect(),
    )
    token = None

    def call(path, code=200, post=None):
        headers = {}
        if token and post is not None:
            headers["X-CSRF-Token"] = token
        if post is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(safe_target(path), data=post, headers=headers)
        try:
            response = client.open(req, timeout=20)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            report(f"http={response.status}")
            if response.status != code:
                raise ValueError("Status for " + path + " " + str(response.status))
            return response.read(1024 * 1024)

    call("/")
    paths = ["/api/me", "/wazuh/api/status", "/zabbix/index_http.php"]
    for path in paths:
        call(path, 401)
    user = json.loads(call("/api/login", post=login))
    token = user["csrf"]
    try:
        if user["role"] != "admin" or not user["native"] or user["version"] != "0.1.5":
            raise ValueError("Identity or version mismatch")
        if len(json.loads(call("/api/options"))["sections"]) != 13:
            raise ValueError("Navigation")
        if (
            json.loads(call("/api/dashboard?section=reports&hours=24"))["counts"][
                "events"
            ]
            < 1
        ):
            raise ValueError("Empty report")
        if json.loads(call(paths[1]))["status"]["overall"]["state"] != "green":
            raise ValueError("Native Wazuh status")
        call(paths[2], 302)
        html = call("/zabbix/zabbix.php?action=dashboard.view")
        if b"dashboard-grid" not in html or b'name="password"' in html:
            raise ValueError("Zabbix dashboard")
    finally:
        call("/api/logout", post=b"{}")
    for path in paths:
        call(path, 401)


def main():
    def mark(token):
        print(f"client {token}", flush=True)

    mark("start")

    def ip(*args):
        return json.loads(subprocess.check_output(["ip", "-j", "-4", *args]))

    check_scope(ip("addr"), ip("route", "show", "default"))
    mark("network-confirmed")
    if os.geteuid() == 0:
        raise ValueError("Use the isolated dynamic account")
    base = Path(os.environ["CREDENTIALS_DIRECTORY"])
    check_edge(base / "edge-ca.pem", (base / "operator.json").read_bytes(), mark)
    mark("signed-out")
    # A denied source must time out while the same port works from 10.77.40.1.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
        conn.bind(("10.77.40.2", 0))
        conn.settimeout(3)
        try:
            conn.connect((HOST, 443))
        except TimeoutError:
            pass
        else:
            raise ValueError("Admin port accepted forbidden client")
    with socket.create_connection(
        (HOST, 443), timeout=4, source_address=("10.77.40.1", 0)
    ):
        pass
    mark("verified")


if __name__ == "__main__":
    try:
        main()
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        subprocess.SubprocessError,
    ) as error:
        import traceback

        trace = traceback.extract_tb(error.__traceback__)
        lines = "-".join(
            str(frame.lineno)
            for frame in trace
            if frame.filename in ("<stdin>", __file__)
        )
        print(f"client error={type(error).__name__} line={lines}", flush=True)
        raise SystemExit(21) from None
