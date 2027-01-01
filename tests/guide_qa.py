"""Verify the standalone manual, CSP, anchors and source listing in a local browser."""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from playwright.sync_api import sync_playwright


def check(condition, label):
    if not condition:
        raise ValueError(label)


def inspect(browser, doc, output):
    tab = browser.new_page(viewport={"width": 1440, "height": 938}, locale="ru-RU", reduced_motion="reduce")
    errors = []
    tab.on("pageerror", lambda e: errors.append(e.name))
    tab.on("console", lambda m: errors.append(m.type) if m.type == "error" else None)
    tab.on(
        "request",
        lambda r: errors.append("External request") if r.url.startswith(("https:", "http:")) else None,
    )
    tab.set_default_timeout(7000)
    tab.goto(doc.as_uri())
    tab.evaluate("document.fonts.ready")
    meta = tab.evaluate("""() => {
    const all=q=>Array.from(document.querySelectorAll(q))
    const ids=all('[id]').map(x=>x.id)
    return {missing:all('a[href^="#"]').filter(x=>!ids.includes(x.hash.slice(1))).map(x=>x.hash),
      duplicates:ids.length-new Set(ids).size,chapters:all('nav a').length,files:all('.listing details').length,
      diagrams:all('figure svg').length,profiles:all('#adapters details').length, bytesOK:!document.body.textContent.includes('\\uFFFD')}
    }""")
    check(not meta["missing"] and not meta["duplicates"], "Broken anchors " + str(meta)[:200])
    check(
        meta["chapters"] == 19
        and meta["files"] > 120
        and meta["profiles"] == 14
        and meta["diagrams"] == 3
        and meta["bytesOK"],
        "Structure " + str(meta),
    )
    sizes = []
    for width in [320, 390, 768, 1024, 1366, 1440, 1920]:
        tab.set_viewport_size({"width": width, "height": 938 if width > 780 else 796})
        tab.evaluate("window.scrollTo({top:0,behavior:'instant'})")
        size = tab.evaluate(
            """() => [innerWidth,document.documentElement.scrollWidth,document.body.scrollWidth]"""
        )
        check(max(size) == width, "Overflow " + str(size))
        if width in (390, 1440):
            tab.screenshot(path=output / ("guide-" + str(width) + ".png"))
        if tab.locator("#toggle").is_visible():
            tab.click("#toggle")
            tab.wait_for_selector('nav a[href="#deploy"]')
            tab.keyboard.press("Escape")
            check(tab.get_attribute("#toggle", "aria-expanded") == "false", "Mobile menu")
        sizes.append(size)
    tab.click("#theme")
    check(tab.get_attribute("html", "data-mode") == "night", "Theme")
    tab.click("nav a[href='#model']")
    tab.wait_for_url("**#model")
    tab.locator("#model figure").screenshot(path=output / "guide-model.png")
    tab.click("nav a[href='#onboarding']")
    tab.wait_for_url("**#onboarding")
    for token in ["UDP", "client.keys", "Первая связь", "/binding/peer","SOC.Stream."]:
        check(token in tab.locator("#onboarding").inner_text(), "Missing device guidance " + token)
    tab.click("nav a[href='#advisor']")
    tab.wait_for_url("**#advisor")
    check("вручную" in tab.locator("#advisor").inner_text().lower(), "Manual control")
    check("./start.sh" in tab.locator("#deploy").inner_text(), "Quick start")
    tab.click("nav a[href='#shift']")
    tab.locator("#shift figure").nth(0).screenshot(path=output / "guide-lifecycle.png")
    tab.locator("#shift figure").nth(1).screenshot(path=output / "guide-usb.png")
    tab.click("nav a[href='#adapters']")
    tab.locator("#adapters details summary").first.click()
    check(tab.locator("#adapters details[open]").count() == 1, "Profiles")
    tab.click("#adapters details[open] a[href^='#file-']")
    tab.wait_for_selector(".listing details[open] pre")
    tab.fill("#file-filter", "SOC-ReadPolicy.exe")
    check(tab.locator('.listing details[data-path*="SOC-ReadPolicy.exe"]').is_visible(), "Source search")
    tab.fill("#file-filter", "")
    tab.click("#collapse")
    check(tab.locator(".listing details[open]").count() == 0, "Collapse")
    check(not errors, "Browser errors " + str(errors[:6]))
    return dict(
        at=datetime.now(timezone.utc).isoformat(),
        browser=browser.version,
        guide=hashlib.sha256(doc.read_bytes()).hexdigest(),
        structure=meta,
        sizes=sizes,
        errors=errors,
        search=True,
        menu=True,
        night=True,
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("guide", type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--channel", choices=("chrome", "msedge", "chromium"), default="chromium")
    args = p.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=args.channel, headless=True)
        try:
            result = inspect(browser, args.guide.resolve(strict=True), args.output)
        finally:
            browser.close()
    (args.output / "guide-qa.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf8", newline="\n"
    )
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
