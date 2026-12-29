"""Interact with a dedicated QA node after tests/live.py ... sources."""

import datetime as dt
import json
import re
import secrets
import sys
from urllib.parse import parse_qsl, urlsplit

from browser import authed, goto, launch, p, page_for, ready, snap, sync_playwright


def check(condition, label):
    if not condition:
        raise AssertionError(label)


def run(t, asset):
    if not re.fullmatch("qa-fixture-[a-f0-9]{10}", asset):
        raise ValueError("Designated synthetic fixture required")
    tag = asset.split("-")[-1]
    errors = []
    t.on("pageerror", lambda exc: errors.append(type(exc).__name__))
    t.on(
        "response",
        lambda r: (
            errors.append((urlsplit(r.url).path, r.status)) if r.status >= 400 and r.status != 401 else None
        ),
    )
    authed(t)
    proof = {"at": dt.datetime.now(dt.timezone.utc).isoformat(), "sections": {}, "widths": [], "exports": {}}

    def log(label):
        print(label, flush=True)
        proof[label] = True

    def action(key, domain=""):
        return t.locator(domain + ' [data-action="' + key + '"]:visible').first

    def dashboard(do):
        with t.expect_response(lambda r: "/api/dashboard?" in r.url) as got:
            do()
        check(got.value.status == 200, "Dashboard response")
        ready(t)
        return got.value.json()

    def filters():
        return dict(parse_qsl(urlsplit(t.url).fragment))

    def choose(key, value):
        return dashboard(lambda: t.select_option('#filters select[name="' + key + '"]', value))

    def saved():
        action("views", "#header").click()
        t.wait_for_selector("#modal .saved")

    def close():
        t.keyboard.press("Escape")
        t.wait_for_selector("dialog[open]", state="hidden")

    def export(selector, key):
        with t.expect_download() as got:
            selector.click()
        download = got.value
        data = download.path().read_bytes()
        check(len(data) > 100 and not download.failure(), "Download " + key)
        if key.endswith("pdf"):
            check(data.startswith(b"%PDF-"), "PDF")
        proof["exports"][key] = len(data)
        t.wait_for_selector("#modal", state="hidden")

    check(t.locator(".brand").first.inner_text().strip() == "SOC", "Product name")
    check(t.locator(".navlink").count() == 13, "Navigation")
    snap(t, "overview")
    action("time", "#titlebar").click()
    dashboard(lambda: t.locator('#modal [data-value="6"]').click())
    choose("site", "main")
    choose("zone", "OT")
    choose("segment", "QA")
    choose("asset", asset)
    action("more", "#filters").click()
    t.check("#criteria input[name=synthetic]")
    t.select_option("#criteria select[name=object]", "Стенд приёмки")
    data = dashboard(lambda: t.click("#criteria button[type=submit]"))
    check(data["counts"]["events"] >= 28 and data["counts"]["active"] >= 9, "Synthetic dashboard")
    scope = {
        "site": "main",
        "object": "Стенд приёмки",
        "zone": "OT",
        "segment": "QA",
        "asset": asset,
        "hours": "6",
        "synthetic": "true",
    }

    def same():
        return all(filters().get(k) == v for k, v in scope.items())

    check(same(), "Initial filters")
    name = "QA-" + secrets.token_hex(6)
    action("save", "#filters").click()
    t.fill("#save-view input[name=name]", name)
    t.click("#save-view button[type=submit]")
    t.wait_for_selector("#modal", state="hidden")
    dashboard(lambda: action("clear", "#filters").click())
    check(not same(), "Clear filters")
    saved()
    dashboard(lambda: t.locator("[data-action=apply-view]").filter(has_text=name).click())
    check(same(), "Applied view")
    saved()
    row = t.locator("#modal .saved .row").filter(has_text=name)
    row.locator("[data-action=remove-view]").click()
    row.wait_for(state="hidden")
    close()
    check("по приёму" not in t.inner_text("#filters"), "Saved event clock")
    action("more", "#filters").click()
    t.select_option("#criteria select[name=clock]", "receipt")
    data = dashboard(lambda: t.click("#criteria button[type=submit]"))
    check(data["filters"]["clock"] == "receipt" and "по приёму" in t.inner_text("#filters"), "Receipt clock")
    data = dashboard(lambda: t.click("button.tag[data-value=clock]"))
    check(data["filters"]["clock"] == "event" and "по приёму" not in t.inner_text("#filters"), "Reset clock")
    t.wait_for_selector("#toast", state="hidden")
    log("saved-view")
    sections = t.locator(".navlink").evaluate_all("(links)=>links.map(x=>x.dataset.value)")
    for k in sections:
        goto(t, k)
        check(same(), k + " scope")
        check(t.locator("#content [data-action=kpi]").count() == 4, k + " KPI")
        check(t.locator("#content .notice.warn").count() > 0, k + " test marking")
        check(t.locator("#content [data-action=kpi]:visible").count() == 4, k + " visible KPI")
        check(t.locator("#issue:visible").count() == 0, k + " issue")
        proof["sections"][k] = {"kpi": 4, "rows": t.locator("#content tbody tr").count()}
        if k in ("overview", "network", "usb", "accounts", "protection", "incidents"):
            snap(t, "qa-" + k)
    log("navigation")
    target = t.locator("#search input")
    target.fill("Контрольная запись " + tag)
    target.press("Enter")
    t.wait_for_selector("#drawer [data-action=event]")
    action("event", "#drawer").click()
    t.wait_for_selector("#drawer details summary")
    check("СИНТЕТИКА" in t.inner_text("#drawer"), "Synthetic event")
    action("asset", "#drawer").click()
    t.wait_for_selector("#drawer [data-action=case-asset]")
    check(asset in t.inner_text("#drawer"), "Bound asset")
    close()
    log("search-and-drilldown")
    goto(t, "overview")
    dashboard(lambda: t.locator(".stat[data-value=cases]").click())
    check(filters()["section"] == "incidents" and same(), "KPI scope")
    action("incident", "#content").click()
    t.wait_for_selector("#edit-case")
    check("СИНТЕТИКА" in t.inner_text("#drawer"), "Synthetic incident")
    for fmt in ("csv", "html", "pdf"):
        export(t.locator('#drawer [data-action=case-report][data-value$="/' + fmt + '"]'), "case-" + fmt)
    t.locator("#drawer table [data-action=event]").first.click()
    t.wait_for_selector("#drawer details")
    t.locator("#drawer details summary").click()
    check(t.locator("#drawer details[open]").count() == 1, "Evidence")
    close()
    log("kpi-incident-evidence")
    goto(t, "network")
    dashboard(lambda: t.locator('.stat[data-value="kind|network.deny"]').click())
    check(filters()["kind"] == "network.deny", "ACL pivot")
    goto(t, "accounts")
    check("Тест" in t.locator(".current").inner_text(), "Account")
    goto(t, "usb")
    for fmt in ("csv", "html", "pdf"):
        action("sessions-export", "#content").click()
        export(t.locator('#modal [data-value="session/' + fmt + '"]'), "usb-" + fmt)
    log("exports")
    goto(t, "overview")
    t.locator(".bucket").last.focus()
    dashboard(lambda: t.keyboard.press("Enter"))
    check("start" in filters() and "end" in filters(), "Timeline selection")
    t.go_back()
    t.wait_for_function("()=>location.hash.includes('hours=6')")
    ready(t)
    check(same(), "History")
    log("chart-and-history")
    action("theme", "#header").click()
    snap(t, "dark-overview")
    for w in (1920, 1440, 1366, 1151, 1024, 768, 390, 320):
        t.set_viewport_size({"width": w, "height": 900})
        t.evaluate("()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)))")
        check(t.evaluate("()=>document.documentElement.scrollWidth<=innerWidth+1"), f"Overflow {w}")
        proof["widths"].append(w)
        if w == 390:
            snap(t, "qa-mobile")
    if not t.locator(".navlink").first.is_visible() or t.locator(".navlink").first.bounding_box()["x"] < 0:
        action("menu").click()
    t.locator(".navlink[data-value=reports]").click()
    t.wait_for_selector(".report-tiles")
    check(same(), "Phone scope")
    t.set_viewport_size({"width": 1440, "height": 900})
    action("theme", "#header").click()
    log("responsive-and-theme")
    action("account", "#rail").click()
    action("logout").click()
    t.wait_for_selector("#login:visible")
    check(not errors, "Browser errors " + str(errors[:5]))
    log("logout")
    proof["browser_errors"] = errors
    (p / "console-qa.json").write_text(json.dumps(proof, ensure_ascii=False, indent=2) + "\n")


if __name__ == "__main__":
    with sync_playwright() as pw:
        browser = launch(pw)
        try:
            run(page_for(browser), sys.argv[1])
        finally:
            browser.close()
