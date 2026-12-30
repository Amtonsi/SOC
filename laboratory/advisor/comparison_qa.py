"""Render the reviewed static report in local, offline Chrome. Only synthetic data."""

import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

from comparison import BASE, build, payload
from pins import require


def inspect_report(out, browser):
    doc = BASE / "comparison.html"
    require(doc.read_bytes() == build(), "Report differs")
    require(out.resolve() == out and not out.is_relative_to(BASE), "Use a new external folder")
    out.mkdir(exist_ok=False)
    records = payload()
    with sync_playwright() as pw:
        chrome = pw.chromium.launch(channel=None if browser == "chromium" else browser, headless=True)
        try:
            page = chrome.new_page(viewport=dict(width=1376, height=900), locale="ru-RU", offline=True)
            errors = []
            page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
            page.goto(doc.as_uri(), wait_until="domcontentloaded")
            sel = page.locator
            sel("#rows button").first.wait_for(timeout=8000)

            def snap(w, h, name=None):
                page.set_viewport_size({"width": w, "height": h})
                page.evaluate("() => document.fonts.ready")
                require(
                    page.evaluate("() => document.documentElement.scrollWidth <= innerWidth"),
                    "Overflow " + str(w),
                )
                require(
                    page.evaluate("""() => [...document.querySelectorAll(".gridrow,.cell,.band,.toolbar,.seg,select,label,.score, .card-note,.method, dd, .time,.chart,.name")]
            .every(e=>e.scrollWidth<=e.clientWidth+1)"""),
                    "Clipped cell " + str(w),
                )
                if name:
                    page.screenshot(path=str(out / (name + ".png")), full_page=False)

            def slide(lim):
                sel("#size").evaluate(
                    "(e,v)=>{e.value=v;e.dispatchEvent(new Event('input',{bubbles:true}))}", str(lim)
                )

            def rows():
                return sel("#rows button").count()

            def subset(key):
                sel("#filter").select_option(key)
                return sel(".answer").count()

            def choose(key):
                sel("button[data-model='" + key + "']").click()
                require(sel("#card h2").count() == 1, "Empty card")

            screens = [
                (320, 640),
                (375, 812),
                (390, 844),
                (640, 800),
                (700, 768),
                (701, 800),
                (768, 1024),
                (940, 768),
                (941, 768),
                (1024, 768),
                (1121, 870),
                (1376, 900),
                (1920, 1080),
            ]
            for w, h in screens:
                snap(w, h, {390: "mobile", 1376: "desktop"}.get(w))
            require(rows() == 8 and sel("#card .score strong").inner_text() == "79", "First render")
            require(
                subset("miss") == 11
                and subset("fixed") == 19
                and subset("worse") == 4
                and subset("blocked") == 20,
                "Filter",
            )
            sel("#topic").select_option("limits")
            require(sel(".answer").count() == 2, "Two false rejections")
            require(subset("all") == 18, "Topic")
            sel("#reset").click()
            sel("#group").select_option("control")
            require(sel("#card .score strong").inner_text() == "24" and subset("miss") == 6, "Held-out")
            require(sel("#rows button").first.get_attribute("data-model") == "ru-dialog", "Order")
            slide(811)
            require(rows() == 6, "811 MB")
            slide(812)
            require(rows() == 8, "812 MB")
            for lim, n in [(532, 4), (530, 4), (529, 2), (274, 2), (273, 0), (14, 0)]:
                slide(lim)
                require(rows() == n, "Gate " + str(lim))
            sel("#mode [value=raw]").click()
            require(rows() == 1 and sel("#rows button").first.get_attribute("data-model") == "needle", "Needle")
            require(sel("#filter [value=fixed]").is_disabled(), "No composite result for Needle")
            slide(13)
            require(rows() == 0 and sel("#filter").is_disabled(), "Empty selection")
            sel("#reset").click()
            count = 0
            for mode in ("routed", "raw"):
                sel("#mode [value=" + mode + "]").click()
                for group in ("all", "control", "questions", "followup"):
                    sel("#group").select_option(group)
                    for model in records["models"]:
                        if mode == "routed" and model["id"] == "needle":
                            continue
                        choose(model["id"])
                        values = [
                            r[mode == "routed"] == q[1]
                            for q, r in zip(records["questions"], model["values"], strict=True)
                            if group == "all" or q[0] == group
                        ]
                        require(int(sel("#card .score strong").inner_text()) == sum(values), "Result")
                        require(sel(".answer").count() == len(values) - sum(values), "List of errors")
                        count += 1
            sel("#reset").click()
            sel("#mode [value=raw]").click()
            require(rows() == 9 and sel("#card .score strong").inner_text() == "64", "Raw")
            sel("#reset").click()
            sel("#group").select_option("control")
            choose("ru-dialog")
            snap(1376, 900, "control")
            sel("#reset").click()
            sel("#filter").select_option("fixed")
            sel("#answer-table").scroll_into_view_if_needed()
            snap(1376, 900, "questions")
            require(not errors, "Browser errors")
            require(
                page.evaluate(
                    "()=>performance.getEntriesByType('resource').filter(e=>!e.name.startsWith('file:')).length"
                )
                == 0,
                "External requests",
            )
            print(
                json.dumps(
                    dict(
                        breakpoints=len(screens), cards=count, wrong=11, corrected=19, regressions=4, blocked=20
                    )
                )
            )
        finally:
            chrome.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--browser", choices=("chrome", "chromium"), default="chrome")
    args = parser.parse_args()
    inspect_report(args.output.absolute(), args.browser)
