"""Browser checks for the public offline journal. No lab access or running SOC is required."""

import argparse
from collections import Counter
import json
from pathlib import Path
import tempfile

from playwright.sync_api import sync_playwright

import report
from tools import evidence, release


def fixture():
    """UI cases only. Never merge this dictionary into an acceptance record."""
    rows = []
    for i, status in enumerate((*evidence.STATUSES, "PASS"), 1):
        rows.append({
            "id": f"DEMO-{i}",
            "class": "Учебный сценарий" if i < 4 else "Пример <A> & «Б»",
            "status": status,
            "at": "2026-01-01T00:00:00+00:00",
            "name": "Учебный пример поиска",
            "expected": "Строка с символами <b> в журнале",
            "actual": "Счётчик ёмкости" if i in (1, 3, 5) else "Запись аудита",
            "proof": [f"proof/demo-{i}.json"],
        })
    return {
        "checks": rows, "versions": {"Учебный пример": "Только проверка интерфейса"},
        "summary": dict(Counter(x["status"] for x in rows)), "sha256": "0" * 64, "offline_sha256": "0" * 64,
    }


def require(condition, label):
    if not condition:
        raise ValueError(label)


def palette(tab):
    """Include the chart colors even when the short journal fixture has no graphs."""
    return tab.evaluate("""() => {
        const theme = getComputedStyle(document.documentElement)
        const selectors = ['#journal-results time']
        if (document.getElementById('performance')) {
            selectors.push('.perf-caption b', '.perf-caption span', '.perf-y span',
                           '.perf-summary dt', '.perf-grid svg')
        }
        return [theme.colorScheme, ...['--ink', '--sub', '--teal'].map(k => theme.getPropertyValue(k)),
                ...selectors.map(s => getComputedStyle(document.querySelector(s)).color)]
    }""")


def run(browser, path, data, demo=False, output=None):
    rows = data["checks"]
    all_ids = [r["id"] for r in rows]
    counts = Counter(r["status"] for r in rows)
    errors = []
    tab = browser.new_page(locale="ru-RU", offline=True, viewport={"width": 1440, "height": 930})
    tab.on("pageerror", lambda err: errors.append(err.name))
    tab.on("console", lambda msg: errors.append(msg.type) if msg.type == "error" else None)
    tab.on("request", lambda req: errors.append("network") if req.url.startswith(("https:", "http:")) else None)
    tab.set_default_timeout(5000)
    tab.goto(path.as_uri() + "#journal")
    tab.evaluate("document.fonts.ready")
    area = tab.locator("#journal")
    require(area.count() == 1 and area.is_visible(), "Missing journal")
    query = area.locator("#journal-query")
    kind = area.locator("#journal-kind")
    statuses = area.locator("button[data-status]")
    reset = area.locator("#journal-reset")
    active = area.locator("tbody tr:visible td:first-child b")
    live = area.locator("#journal-count")
    empty = area.locator("#journal-empty")
    require(statuses.count() == 5, "Availability of statuses")
    require(kind.locator("option").count() == 1 + len({x["class"] for x in rows}), "Classes")
    require(tab.locator("html").get_attribute("lang") == "ru", "Locale")

    def expect(ids, status=""):
        require(sorted(active.all_text_contents()) == sorted(ids), "Rows")
        label = f"Показано {len(ids)} из {len(rows)}"
        require(live.inner_text().startswith(label), "Count")
        require(empty.is_visible() == (not ids), "Empty selection")
        require(area.locator("button[aria-pressed=true]").get_attribute("data-status") == status, "Selection")
        count = len({x["status"] for x in rows if x["id"] in ids})
        require(area.locator("table:visible").count() == count, "Visible status groups")

    expect(all_ids)
    require(len(set(all_ids)) == len(rows), "Duplicate ID")
    links = area.locator("tbody td:last-child a").evaluate_all("a => a.map(x => x.getAttribute('href'))")
    require(Counter(links) == Counter(p for row in rows for p in row["proof"]), "Proof references")
    if not demo:
        require(all((path.parent / name).is_file() for name in links), "Missing proof files")
    stamps = area.locator("time").evaluate_all("items => items.map(x => x.dateTime)")
    require(Counter(stamps) == Counter(r["at"] for r in rows), "UTC timestamps")
    require(tab.locator('a[href="#journal"]').count() == 1, "Journal link")
    for status in evidence.STATUSES:
        button = area.locator(f'button[data-status="{status}"]')
        require(button.locator("b").inner_text() == str(counts[status]), status)
        button.click()
        expect([r["id"] for r in rows if r["status"] == status], status)
    reset.click()
    expect(all_ids)
    require(tab.evaluate("document.activeElement.id") == "journal-query", "Reset focus")
    query.fill("соответствий-нет-12345")
    expect([])
    query.fill(rows[0]["proof"][0].split("/")[-1].upper())
    expect([r["id"] for r in rows if rows[0]["proof"][0] in r["proof"]])
    stamp = rows[0]["at"]
    query.fill(stamp)
    expect([r["id"] for r in rows if r["at"] == stamp])
    query.fill("")
    for sample in (rows[0], rows[-1]):
        kind.select_option(value=sample["class"])
        expect([r["id"] for r in rows if r["class"] == sample["class"]])
    reset.click()
    if demo:
        query.fill("  ЕМКОСТИ    счЕтчик  ")
        expect(["DEMO-1", "DEMO-3", "DEMO-5"])
        kind.select_option(value="Учебный сценарий")
        expect(["DEMO-1", "DEMO-3"])
        area.locator('button[data-status="BLOCKED"]').click()
        expect(["DEMO-3"], "BLOCKED")
        require(area.locator('button[data-status="PASS"] b').inner_text() == "1", "Recount")
        query.fill("  <b>   dEmO-3 ")
        expect(["DEMO-3"], "BLOCKED")
        query.fill("<b>  DEMO-4")
        expect([], "BLOCKED")
        reset.click()
    target = next((x for x in rows if x["status"] == "BLOCKED"), rows[-1])
    name = target["id"]
    query.fill(name.lower())
    expect([r["id"] for r in rows if name.lower() in json.dumps(r, ensure_ascii=False).lower()])
    require(tab.locator("#file-filter").input_value() == "", "Independent listing")
    tab.emulate_media(media="print")
    day_print = palette(tab)
    require(not query.is_visible() and name.lower() in live.inner_text().lower(), "Print scope")
    tab.emulate_media(media="screen")
    tab.locator("#theme").click()
    require(tab.locator("html").get_attribute("data-mode") == "night", "Dark mode")
    night = palette(tab)
    require(night != day_print, "Night colors on screen")
    tab.emulate_media(media="print")
    require(palette(tab) == day_print, "Night colors leaked into the printed journal or charts")
    require(not query.is_visible() and name.lower() in live.inner_text().lower(), "Night print scope")
    tab.emulate_media(media="screen")
    require(palette(tab) == night and query.input_value() == name.lower(), "Restore theme and search")
    reset.click()
    area.locator('button[data-status="' + target["status"] + '"]').click()
    sizes = [320, 390, 768, 911, 1024, 1366, 1440]
    for width in sizes:
        tab.set_viewport_size({"width": width, "height": 910})
        require(tab.evaluate("document.documentElement.scrollWidth") == width, f"Overflow {width}")
        require(area.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1"), f"Journal overflow {width}")
        require(all(e.is_visible() for e in (reset, query, kind, statuses.first)), "Controls")
        if report.matrix.complete(data):
            table = tab.locator("#transfer-table")
            require(table.evaluate("(el) => el.scrollWidth <= el.clientWidth + 1"), f"Matrix overflow {width}")
        if output and width in (390, 1440):
            if width == 1440:
                tab.locator("#theme").click()
            area.evaluate("el => el.scrollIntoView()")
            tab.screenshot(path=output / f"journal-{width}.png")
    query.fill("соответствий-нет-12345")
    tab.evaluate("id => { location.hash = 'check-' + id }", name)
    tab.wait_for_selector(f"#check-{name}:visible")
    expect(all_ids)
    # A repeated jump to the current anchor does not trigger a browser hashchange event.
    same = tab.locator('#performance a[href="#check-BENCH-001"]')
    if same.count():
        same.click()
        tab.wait_for_url("**#check-BENCH-001")
        query.fill("соответствий-нет-12345")
        expect([])
        same.click()
        expect(all_ids)
    if report.matrix.complete(data):
        groups = tab.locator(".matrix-checks")
        require(groups.count() == 26, "Traceability row count")
        refs = groups.locator("a").evaluate_all(
            """items => items.map(a => [a.hash.slice(7), a.querySelector('.status').textContent])"""
        )
        statuses = {row["id"]: row["status"] for row in rows}
        require(all(statuses.get(key) == value for key, value in refs), "Traceability link and status")
        plan = [key for ids, _ in report.matrix.PLAN for key in ids.split()]
        require([key for key, _ in refs] == plan, "Transfer link coverage")
        for i in (0, 15, 25):
            query.fill("заведомо-пустой-список-579")
            expect([])
            link = groups.nth(i).locator("a").first
            dest = link.get_attribute("href")
            link.click()
            tab.wait_for_url("**" + dest)
            expect(all_ids)
            require(tab.locator(dest).is_visible(), "Visible transfer evidence")
    require(not errors, "Browser errors " + str(errors[:6]))
    tab.close()
    static = browser.new_page(java_script_enabled=False, offline=True)
    static.goto(path.as_uri())
    require(not static.locator("#journal-controls").is_visible(), "Inactive filters")
    require(static.locator("#journal tbody tr:visible").count() == len(rows), "Static view")
    static.close()
    print("UI fixture" if demo else "Public journal", len(rows), counts, sizes, "offline OK")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, nargs="?")
    parser.add_argument("--channel", choices=("chrome", "msedge", "chromium"), default="chromium")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output:
        args.output.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=args.channel, headless=True)
        try:
            with tempfile.TemporaryDirectory(prefix="soc-journal-") as temp:
                doc = Path(temp).resolve() / "study.html"
                example = fixture()
                doc.write_bytes(report.guide_bytes(example, release.discover()))
                run(browser, doc, example, demo=True, output=args.output if not args.folder else None)
            if args.folder:
                folder = args.folder.resolve(strict=True)
                run(browser, folder / "SOC.html", report.check(folder), output=args.output)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
