"""Check the four embedded performance series in an offline browser."""

import argparse
import json
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

import report

performance = report.performance


def expect(condition, label):
    if not condition:
        raise ValueError(label)


def check_axes(scope, ticks, view, count=1):
    grids = scope.locator(".perf-grid:visible")
    expect(grids.count() == count, f"Visible axes in {view}")
    result = grids.evaluate_all(
        """(grids, expected) => {
            const span = expected[expected.length - 1] - 1;
            return grids.every(grid => {
                const plot = grid.querySelector("svg").getBoundingClientRect();
                const ticks = [...grid.querySelectorAll(".perf-x span")];
                return ticks.length === expected.length && ticks.every((t, i) => {
                    if (t.textContent !== String(expected[i])) return false;
                    const x = plot.left + plot.width * (expected[i] - 1) / span;
                    const range = document.createRange();
                    range.selectNodeContents(t);
                    const text = range.getBoundingClientRect();
                    range.setEnd(t.firstChild, 1);
                    const digit = range.getBoundingClientRect();
                    return digit.height > 0 && text.height <= digit.height + 1
                        && Math.abs(text.left + text.width / 2 - x) < 1;
                });
            });
        }""", ticks
    )
    expect(result, f"Single-line minute labels centered on ticks in {view}")


def examine(browser, file, board, output=None):
    minutes = len(board["series"])
    expect(minutes in (10, 120), "Trial length")
    title, ticks = {
        10: ("Десять минут под нагрузкой", [1, 3, 5, 8, 10]),
        120: ("Два часа под нагрузкой", [1, 30, 60, 90, 120]),
    }[minutes]
    expect(board["frames"] == minutes * 60 and board["counts"]["sent"] == minutes * 1200, "Trial totals")
    errors = []
    tab = browser.new_page(locale="ru-RU", offline=True, device_scale_factor=2, viewport={"width": 1440, "height": 972})
    tab.set_default_timeout(5000)
    tab.on("pageerror", lambda e: errors.append(e.name))
    tab.on("console", lambda m: errors.append(m.type) if m.type == "error" else None)
    tab.on("request", lambda r: errors.append("Network") if r.url.startswith(("https:", "http:")) else None)
    tab.goto(file.as_uri() + "#performance")
    tab.evaluate("document.fonts.ready")
    scope = tab.locator("#performance")
    expect(scope.count() == 1, "Load section")
    slider = scope.locator("input[type=range]")
    choices = scope.locator("button[data-chart]")
    plots = scope.locator(".perf-figure")
    expect(scope.locator("#perf-title").inner_text() == title, "Duration heading")
    expect((scope.get_attribute("data-minutes") or "120") == str(minutes), "Axis duration")
    expect(slider.get_attribute("max") == str(minutes), "Range duration")
    intro = scope.locator("p").first.inner_text().replace("\xa0", " ")
    expect(f'{performance.local(board["frames"])} пакетов по 20 событий' in intro, "Packet total")
    expect(f"{minutes} выгрузок CSV" in intro, "Repeated exports")
    summary = [x.strip() for x in scope.locator(".perf-summary dd").all_text_contents()]
    expect(summary[0] == performance.local(board["counts"]["sent"]), "Event total")
    expect(summary[2:4] == [performance.local(board[field]["p95"]) + " мс"
                             for field in ("http_ms", "index_ack_ms")], "Whole-run p95")
    expect(choices.count() == plots.count() == 4, "Series selector")
    expect(scope.locator("summary").inner_text() == f"Все {minutes} минут в таблице", "Duration summary")
    rows = scope.locator("tbody tr")
    expect(rows.count() == minutes, "Minute table")
    numbers = rows.locator("td:first-child").all_text_contents()
    expect(numbers == [str(i) for i in range(1, minutes + 1)], "Minute numbers")
    expect(scope.locator('a[href="series.json"]').count() == 1, "Data link")
    peaks = []
    for i, key in enumerate(("http", "index", "cpu", "memory")):
        option = choices.nth(i)
        option.click()
        expect(option.get_attribute("data-chart") == key, "Metric")
        expect(option.get_attribute("aria-pressed") == "true", "Active metric")
        expect(scope.locator(".perf-figure:visible").count() == 1 and plots.nth(i).is_visible(), "Active graph")
        svg = plots.nth(i).locator("svg")
        points = svg.locator("polyline").get_attribute("points").split()
        expect(len(points) == minutes, "Points")
        data = performance.series_values(board, key)
        expect([float(v) for v in plots.nth(i).get_attribute("data-values").split()] == data, "Plot samples")
        column = rows.locator(f"td:nth-child({i + 2})").all_text_contents()
        expect(column == [performance.local(v) for v in data], "Minute values")
        peak_at = data.index(max(data)) + 1
        scope.locator("#perf-peak").click()
        expect(slider.input_value() == str(peak_at), "Maximum")
        peak = performance.local(max(data)) + " " + performance.CHARTS[key][2]
        label = f"Минута {peak_at} из {minutes} · {peak}"
        expect(scope.locator("#perf-live").inner_text().replace("\xa0", " ") == label, "Peak readout")
        expect(slider.get_attribute("aria-valuetext").replace("\xa0", " ") == label, "Accessible peak")
        expect(plots.nth(i).locator(".perf-caption span").inner_text() ==
               f"Максимум {peak} · минута {peak_at}", "Peak caption")
        marker = plots.nth(i).locator(".perf-mark").bounding_box()
        graph = svg.bounding_box()
        peak_x = graph["x"] + graph["width"] * (peak_at - 1) / (minutes - 1)
        expect(marker and abs(marker["x"] - peak_x) < 1, "Peak marker")
        if key in ("http", "index"):
            peaks.append(f"{key} p95 {peak} @ {peak_at}/{minutes}")
        check_axes(scope, ticks, f"{key} peak")
        if output and key == "index":
            tab.mouse.move(0, 0)
            box = scope.locator(".perf-box")
            box.evaluate("el => el.scrollIntoView({block: 'center'})")
            box.screenshot(path=output / "index-timing.png", animations="disabled")
        slider.focus()
        slider.press("End")
        expect(slider.input_value() == str(minutes), "Last minute")
        slider.press("ArrowLeft")
        expect(slider.input_value() == str(minutes - 1), "Step")
        slider.press("Home")
        expect(slider.input_value() == "1", "First minute")
        box = svg.bounding_box()
        svg.click(position={"x": box["width"] / 2, "y": box["height"] / 2})
        expect(int(slider.input_value()) in (minutes // 2, minutes // 2 + 1), "Pointer selection")
        svg.click(position={"x": box["width"] - 1, "y": box["height"] / 2})
        expect(slider.input_value() == str(minutes), "Right edge")
    choices.first.click()
    scope.locator("#perf-peak").click()
    tab.mouse.move(0, 0)
    for width in (1440, 1366, 1024, 911, 768, 390, 320):
        tab.set_viewport_size({"width": width, "height": 990})
        if width == 768:
            tab.click("#theme")
        scope.evaluate("el => el.scrollIntoView()")
        expect(tab.evaluate("document.documentElement.scrollWidth") == width, "Page overflow")
        expect(scope.evaluate("el => el.scrollWidth <= el.clientWidth+1"), "Chart overflow")
        check_axes(scope, ticks, f"{width}px")
        if output and width in (390, 1440):
            tab.screenshot(path=output / f"bench-{width}.png", scale="css")
        tab.emulate_media(media="print")
        expect(not slider.is_visible(), "Print controls")
        check_axes(scope, ticks, f"print at {width}px", count=4)
        tab.emulate_media(media="screen")
    scope.locator("summary").click()
    expect(scope.locator("tbody tr:visible").count() == minutes, "Minute detail")
    scope.locator("summary").click()
    expect(not errors, "Page errors " + str(errors[:4]))
    tab.close()
    tab = browser.new_page(offline=True, java_script_enabled=False)
    tab.goto(file.as_uri() + "#performance")
    expect(tab.locator("#performance .perf-figure:visible").count() == 4, "No scripts")
    expect(not tab.locator("#perf-peak").is_visible(), "Interactive controls hidden")
    check_axes(tab.locator("#performance"), ticks, "no scripts", count=4)
    tab.close()
    print("OK", file.name, f"4 metrics, {minutes} minutes, keyboard, pointer, 7 widths, print, no script, offline",
          *peaks)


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
            if args.folder:
                folder = args.folder.resolve(strict=True)
                records = report.check(folder)
                payload = json.loads((folder / performance.FILENAME).read_bytes())
                board = performance.summarize(payload, records["sha256"])
                examine(browser, folder / "SOC.html", board, args.output)
            else:
                from journal_qa import fixture
                from test_performance import sample
                from tools import release

                with tempfile.TemporaryDirectory(prefix="soc-chart-") as tmp:
                    records = fixture()
                    files = release.discover()
                    for minutes in (performance.MINUTES, performance.LEGACY_MINUTES):
                        file = Path(tmp).resolve() / f"study-{minutes}.html"
                        data = sample(minutes)
                        # Keep the minute peak distinct from the aggregate used in the summary.
                        data["minutes"][7]["index_ack_ms"].update(p95=675, p99=700, max=750)
                        data["index_ack_ms"]["max"] = 750
                        file.write_bytes(report.guide_bytes(records, files, data))
                        examine(browser, file, performance.summarize(data, records["sha256"]),
                                args.output if minutes == performance.MINUTES else None)
        finally:
            browser.close()


if __name__ == "__main__":
    main()
