"""Isolated, authenticated device workflow. Optional package is personal and never goes into evidence."""

import argparse
import hashlib
import ipaddress
import json
import os
import re
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from browser import authed, goto, launch, p, page_for, ready, sync_playwright, url


def need(ok, message):
    if not ok:
        raise AssertionError(message)


def now():
    return datetime.now(timezone.utc).isoformat()


def inspect_pending(t, observe, out):
    """Use only in the isolated browser fixture. All names and the time of the first OS snapshot are synthetic."""
    from playwright.sync_api import expect

    ready(t)
    row = t.locator('#content button.entry[data-action=asset][data-value="arm-701"]').first
    row.wait_for()
    assert "Post-07" in row.inner_text()
    row.click()
    note = t.locator('#card-netbios[data-asset="arm-701"]')
    expect(note).to_have_text("Ожидается инвентаризация Windows")
    observe()
    expect(note).to_have_text("ARM-KIP-07", timeout=24000)
    expect(t.locator("#drawer-heading")).to_have_text("ARM-KIP-07")
    assert "Post-07" in t.locator("#drawer").inner_text()
    t.screenshot(path=out / "netbios.png", animations="disabled")
    t.locator("#drawer [data-action=close]").first.click()
    expect(row.locator("span").first).to_have_text("ARM-KIP-07", timeout=26000)
    assert "Post-07" in row.inner_text()
    assert "ARM-KIP-07" in t.locator('#filters select[name=asset] option[value="arm-701"]').inner_text()
    assert row.evaluate("(b)=>document.activeElement===b")
    # Check focus after the next real request, even if the first change arrived while the card was open.
    t.wait_for_event(
        "response", predicate=lambda r: "/api/dashboard?" in r.url and r.status == 200, timeout=38000
    )
    ready(t)
    expect(row.locator("span").first).to_have_text("ARM-KIP-07")
    assert row.evaluate("(b)=>document.activeElement===b")


def inspect(br, address, bundle=None):
    t = page_for(br, 1440, 954)
    t.set_default_timeout(22000)
    host = urlsplit(url).hostname
    need(
        ipaddress.IPv4Address(host).is_private and ipaddress.IPv4Address(address).is_private,
        "Use isolated QA",
    )
    if bundle is not None:
        folder = bundle.resolve(strict=True)
        need(
            folder.is_dir() and not folder.is_relative_to(p.resolve()) and not any(folder.iterdir()),
            "Use a separate empty private directory",
        )
        need(os.name == "nt" or folder.stat().st_mode & 0o077 == 0, "Directory must be private")
    aid = "net-" + address
    proof = dict(
        start=now(), browser=br.version, errors=[], screens={}, templates={}, asset=aid, synthetic=True
    )
    t.on("pageerror", lambda e: proof["errors"].append(type(e).__name__))
    t.on("response", lambda r: proof["errors"].append("HTTP " + str(r.status)) if r.status >= 500 else None)

    def act(k, root=""):
        return t.locator(f'{root} [data-action="{k}"]').first

    def shot(label):
        t.evaluate("document.fonts.ready")
        name = "devices-" + label + ".png"
        raw = t.screenshot(path=p / name, animations="disabled")
        width, body, overflows = t.evaluate("""() => [innerWidth,document.documentElement.scrollWidth,
           [...document.querySelectorAll('dialog[open]')].some(d=>d.scrollWidth>d.clientWidth+1)]""")
        need(width >= body and not overflows, "Mobile overflow " + label)
        proof["screens"][name] = dict(width=width, sha256=hashlib.sha256(raw).hexdigest())

    def download(button):
        with t.expect_download() as result:
            button.click()
        item = result.value
        try:
            need(item.failure() is None, "Download failed")
            return item.path().read_bytes()
        finally:
            item.delete()

    authed(t)
    goto(t, "assets")
    with t.expect_response(lambda r: r.url.endswith("/api/onboarding")) as cfg:
        act("connect-device", "#content").click()
    plan = cfg.value.json()
    need(plan["host"] == host and plan["policy"]["port_514"], "QA Syslog host")
    t.locator("#device-live[data-seq]").wait_for()
    t.locator("#network-file select[name=model]").select_option("asa")
    shot("connect")
    for model, marker in [
        ("ios", "logging host " + host + " transport udp port 514"),
        ("asa", "logging host inside " + host + " udp/514"),
        ("generic", "server=" + host),
    ]:
        t.select_option("#network-file select[name=model]", model)
        raw = download(t.locator("#network-file button[type=submit]"))
        need(marker in raw.decode() and "logging trap" not in raw.decode(), "Template " + model)
        proof["templates"][model] = hashlib.sha256(raw).hexdigest()
    t.select_option("#network-file select[name=model]", "ios")
    t.check("#network-file [name=initial]")
    need(
        b"logging trap informational" in download(t.locator("#network-file button[type=submit]")),
        "Explicit severity",
    )
    config = download(act("device-export", "#drawer"))
    data = json.loads(config)
    candidates = [r for r in data["dynamic"] if r["id"] == aid]
    need(
        len(candidates) == 1 and candidates[0]["binding"]["synthetic"] and candidates[0]["asset"]["enabled"],
        "Run device_qa first on a new lab",
    )
    need(
        {"qa-in", "qa-out", "qa-fw"} & {r["asset"] for r in data["manual"]} == {"qa-fw"}, "Dedicated QA route"
    )
    need(
        all(
            word not in config
            for word in [b"client.keys", b"authd.pass", b'"password"', b'"secret"', b'"token"']
        ),
        "Public fields only",
    )
    proof["routes"] = len(data["dynamic"])
    act("close", "#drawer").click()
    act("device-changes", "#content").click()
    target = t.locator('#device-history button[data-action=asset][data-value="' + aid + '"]').first
    target.wait_for()
    target.click()
    act("device-config", "#drawer").wait_for()
    shot("card")
    public = json.loads(download(act("device-config", "#drawer")))
    need(public["binding"]["peer"] == address and public["binding"]["adapter"] == "cisco", "Card")
    act("device-changes", "#drawer").click()
    t.locator("#device-history .diff").first.wait_for()
    need("syslog" in t.locator("#device-history").text_content().lower(), "History")
    shot("history")
    fresh = t.locator("#device-history [data-action=device-seen]").first
    if fresh.count():
        seq = fresh.get_attribute("data-value")
        fresh.click()
        t.locator(f'#device-history .device-log.seen[data-seq="{seq}"]').wait_for()
        proof["reviewed"] = int(seq)
    # Review the next change in another tab under the same account. The update must
    # leave the current comparison open and offer a refresh without an implicit click.
    next_item = t.locator("#device-history [data-action=device-seen]").first
    if next_item.count():
        next_id = next_item.get_attribute("data-value")
        second = t.context.new_page()
        try:
            second.set_default_timeout(20000)
            second.goto(url, wait_until="domcontentloaded")
            second.wait_for_selector("#shell:visible")
            ready(second)
            second.locator(".header-changes").click()
            second.locator("#device-history").wait_for()
            other = second.locator(f'#device-history [data-action=device-seen][data-value="{next_id}"]')
            for _ in range(10):
                if other.count():
                    break
                earlier = second.locator("#drawer [data-action=review-next]")
                need(earlier.count() == 1, "Review target missing")
                marker = earlier.get_attribute("data-value")
                with second.expect_response(lambda r: "/api/changes?" in r.url):
                    earlier.click()
                second.locator(f'#drawer [data-action=review-next][data-value="{marker}"]').wait_for(
                    state="detached"
                )
            with second.expect_response(
                lambda r: r.url.endswith("/api/changes/" + next_id + "/seen")
            ) as marked:
                other.click()
            need(marked.value.status == 200, "Second review")
            total = marked.value.json()["unseen"]
            second.locator(f'#device-history .device-log.seen[data-seq="{next_id}"]').wait_for()
            proof["second_tab"] = int(next_id)
        finally:
            second.close()
            t.bring_to_front()
        t.locator("#review-update:visible").wait_for(timeout=26000)
        need(next_item.get_attribute("data-value") == next_id, "Open review moved")
        need(
            t.locator(".header-changes").get_attribute("data-unseen") == str(total), "Live notification count"
        )
        act("review-first", "#review-update").click()
        t.locator(f'#device-history .device-log.seen[data-seq="{next_id}"]').wait_for()
        proof["live_refresh"] = True
    act("review-filter", "#drawer").click()
    t.locator("#drawer [data-action=review-filter]").filter(has_text="Показать все").wait_for()
    act("review-filter", "#drawer").click()
    t.locator("#drawer [data-action=review-filter]").filter(has_text="Непросмотренные").wait_for()
    t.set_viewport_size({"width": 390, "height": 844})
    shot("mobile-history")
    act("close", "#drawer").click()
    act("theme").click()
    act("connect-device", "#content").click()
    t.locator("#device-live[data-seq]").wait_for()
    shot("mobile-connect")
    for osname in ("modern", "win7", "xp", "linux"):
        t.select_option("#arm-file [name=platform]", osname)
        need(
            plan["media"][osname] and "входят" in t.locator("#media-status").inner_text(),
            "Offline agent " + osname,
        )
    t.locator("#arm-file button[type=submit]").scroll_into_view_if_needed()
    shot("mobile-package")
    if bundle is not None:
        t.fill("#arm-file [name=name]", "SOC-RPM-QA")
        t.select_option("#arm-file [name=site]", "main")
        t.select_option("#arm-file [name=zone]", "IT")
        t.fill("#arm-file [name=segment]", "Linux QA")
        with t.expect_download(timeout=60000) as res:
            t.click("#arm-file button[type=submit]")
        item = res.value
        try:
            path = folder / "SOC-RPM-QA.zip"
            item.save_as(path)
            need(item.failure() is None, "Personal file delivery")
        finally:
            item.delete()
        with path.open("rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
        need(digest == t.locator(".device-digest").inner_text(), "Package hash in UI")
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            need({"ossec.conf", "install.sh", "client.keys", "GPG-KEY-WAZUH"} <= names, "Personal RPM files")
            need("authd.pass" not in names and "enrollment.sec" not in names and z.testzip() is None, "ZIP")
            ident = z.read("client.keys").split(b" ", 1)[0].decode("ascii")
            need(re.fullmatch("[0-9]{3,8}", ident), "Agent id")
        proof["arm"] = "arm-" + ident
        t.locator('#device-live[data-seq][data-asset="' + proof["arm"] + '"]').wait_for()
        shot("issued")
        act("device-changes", "#drawer").click()
        t.locator("#device-history .diff").first.wait_for()
        need("SOC-RPM-QA" in t.locator("#device-history").inner_text(), "Personal history")
        shot("issued-history")
    act("close", "#drawer").click()
    t.set_viewport_size({"width": 1440, "height": 954})
    goto(t, "network")
    act("connect-device", "#content").click()
    t.locator("#device-live[data-seq]").wait_for()
    shot("dark-network")
    act("close", "#drawer").click()
    ready(t)
    t.locator("#rail [data-action=account]").click()
    act("logout").click()
    t.wait_for_selector("#login:visible")
    need(t.evaluate("() => fetch('/api/changes').then(r=>r.status)") == 401, "Logout")
    proof.update(end=now(), logout=401)
    need(not proof["errors"], "Browser errors")
    (p / "devices-browser.json").write_text(json.dumps(proof, indent=2) + "\n", encoding="utf8", newline="\n")
    print(
        "Device UI passed", len(proof["screens"]), "views", len(proof["templates"]), "templates", flush=True
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--switch", required=True)
    parser.add_argument(
        "--new-linux-private-dir",
        type=Path,
        help="Issue one new identity on an isolated QA server and save outside the evidence folder",
    )
    args = parser.parse_args()
    with sync_playwright() as pw:
        browser = launch(pw)
        try:
            inspect(browser, args.switch, args.new_linux_private_dir)
        finally:
            browser.close()
