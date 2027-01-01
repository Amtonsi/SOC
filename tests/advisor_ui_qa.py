"""Offline UI acceptance. Playwright intercepts every request, including local fixtures."""

import argparse
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from playwright.sync_api import expect, sync_playwright

STATIC = Path(__file__).resolve().parents[1] / "soc" / "static"
ORIGIN = "https://soc.test"
STAMP = "2026-04-15T08:00:00Z"
CASES = [
    {
        "id": f"{i:08d}-0000-4000-8000-000000000000",
        "title": title,
        "rule": "usb-access",
        "site": "demo",
        "zone": "IT",
        "asset": "WS-LAB",
        "priority": 2,
        "status": "new",
        "updated": STAMP,
        "first_seen": STAMP,
        "last_seen": STAMP,
        "occurrences": 2,
        "owner": "",
        "version": 1,
        "timeline": [],
        "evidence": [],
    }
    for i, title in enumerate(("Доступ к файлу на съёмном носителе", "Другой инцидент"), 1)
]
SETTINGS = {
    "host": "192.0.2.10",
    "ports": {
        "syslog_udp": 5514,
        "syslog_tcp": 5515,
        "syslog_tls": 6514,
        "agent": 1514,
        "enroll": 1515,
    },
    "policy": {"profiles": [], "syslog": True, "agents": True},
    "media": {},
    "sources": {},
    "allowed": ["192.0.2.0/24"],
}
ANSWER = {
    "intent": "check",
    "previous": "opaque-context",
    "focus": "Проверка",
    "source": "СНИ и USB",
    "title": "С чего начать проверку",
    "via": "model",
    "reference": "Правило SOC",
    "sections": [
        {
            "heading": "Что известно",
            "items": ["Журнал подтверждает обращение к файлу."],
        },
        {
            "heading": "Порядок проверки",
            "items": ["Сверьте время подключения.", "Проверьте журнал доступа."],
        },
    ],
    "diffs": [],
}
CATALOG = {
    "usb-access": {
        "title": "Обращение к файлу на СНИ",
        "match": "Зарегистрирован доступ к файлу.",
    },
    "second": {"title": "Другое правило", "match": "Данные <em>источника</em>"},
}


class Fixtures:
    def __init__(self):
        self.admin = True
        self.catalog = 200
        self.status = 200
        self.detail = "Untrusted error"
        self.asks, self.held, self.errors = [], [], []

    def route(self, route):
        req = route.request
        url = urlsplit(req.url)
        path = url.path
        if url.netloc != "soc.test" or url.scheme != "https":
            self.errors.append("External request")
            return route.abort()
        if req.method == "POST" and path == "/api/advisor/ask":
            assert req.headers["x-csrf-token"] == "ui-test"
            data = req.post_data_json
            self.asks.append(data)
            if self.status == "hold":
                self.held.append(route)
                return
            if self.status != 200:
                return route.fulfill(status=self.status, json={"detail": self.detail})
            result = dict(ANSWER)
            if data.get("rule") == "second":
                result.update(
                    title="<b>Только текст</b>",
                    sections=[{"heading": "Текст", "items": ["<a>текст</a>"]}],
                )
            if "connection" in data:
                result.update(
                    title="Сверьте порт приёма",
                    sections=[
                        {
                            "heading": "Проверка канала",
                            "items": ["Сравните порт с настройками сервера."],
                        }
                    ],
                    diffs=[
                        {
                            "field": "Порт",
                            "old": "1234",
                            "new": "6514",
                            "warning": "Только предложение.",
                        }
                    ],
                )
            return route.fulfill(json=result)
        if req.method != "GET":
            self.errors.append((req.method, path))
            return route.abort()
        if path == "/":
            return route.fulfill(
                path=STATIC / "index.html",
                content_type="text/html; charset=utf-8",
                headers={"Content-Security-Policy": "default-src 'self'; object-src 'none'"},
            )
        if path.startswith("/static/"):
            name = path.removeprefix("/static/")
            if name in {
                "app.css",
                "advisor.css",
                "app.js",
                "advisor.js",
                "common.js",
                "views.js",
                "devices.js",
                "fonts/GolosText.ttf",
                "mark.svg",
            }:
                return route.fulfill(path=STATIC / name)
        if path == "/api/me":
            return route.fulfill(
                json={
                    "user": "operator",
                    "role": "admin" if self.admin else "analyst",
                    "native": self.admin,
                    "csrf": "ui-test",
                    "session_minutes": 15,
                    "timezone": "UTC",
                    "sites": {"demo": {"label": "Стенд"}},
                    "version": "test",
                }
            )
        if path == "/api/options":
            return route.fulfill(json={"assets": [], "views": []})
        if path == "/api/dashboard":
            section = parse_qs(url.query).get("section", ["incidents"])[0]
            return route.fulfill(
                json={
                    "filters": {"section": section, "offset": 0, "limit": 25},
                    "start": STAMP,
                    "end": STAMP,
                    "asof": STAMP,
                    "counts": {
                        "active": 2,
                        "unclaimed": 2,
                        "critical": 0,
                        "events": 0,
                        "incidents": 2,
                        "assets": 0,
                        "ot": 0,
                    },
                    "trend": [],
                    "sources": [],
                    "states": [],
                    "events": [],
                    "assets": [],
                    "incidents": CASES,
                    "kinds": [],
                }
            )
        if path == "/api/changes/pulse":
            return route.fulfill(json={"totals": {"unseen": 0}})
        if path == "/api/onboarding" and self.admin:
            return route.fulfill(json=SETTINGS)
        if path == "/api/advisor/catalog":
            if self.catalog == 503:
                return route.fulfill(status=503, json={"detail": "Локальный помощник не подключён."})
            return route.fulfill(status=self.catalog, json={"connection": self.admin, "rules": CATALOG})
        if path == "/api/incidents/" + CASES[0]["id"]:
            return route.fulfill(json=CASES[0])
        self.errors.append(path)
        route.abort()


def run(browser, output):
    fixtures = Fixtures()
    ctx = browser.new_context(
        locale="ru-RU",
        service_workers="block",
        color_scheme="light",
        viewport={"width": 1440, "height": 900},
    )
    ctx.route("**/*", fixtures.route)
    page = ctx.new_page()
    page.set_default_timeout(4500)
    page.on("pageerror", lambda e: fixtures.errors.append(str(e)))
    find = page.locator
    dialog = find("#advisor")
    ask, question = find("#advisor-ask"), find("#advisor-question")
    prompts, log = find("#advisor-prompts button"), find("#advisor-thread")
    top = find("#header [data-action=advisor]")

    def check_layout(label):
        page.evaluate("document.fonts.ready")
        assert page.evaluate("""() => ['#header','#advisor','#advisor-scroll','#advisor-compose']
          .every(id => {const el=document.querySelector(id);return el.scrollWidth<=el.clientWidth+1})"""), (
            label
        )
        assert page.evaluate("document.activeElement.closest('#advisor')!==null"), label
        if output:
            output.mkdir(exist_ok=True, parents=True)
            page.screenshot(path=output / (label + ".png"))

    page.goto(ORIGIN + "/#section=incidents")
    find("[data-action=incident]").first.wait_for()
    expect(find("#issue")).to_be_hidden()
    find("[data-action=incident]").first.click()
    draft = find("#edit-case [name=comment]")
    draft.fill("Черновик аналитика")
    launch = find("[data-action=advisor-case]")
    launch.click()
    expect(find("#advisor-incident select")).to_have_value(CASES[0]["id"])
    expect(find("#advisor-policy")).to_contain_text("вручную")
    check_layout("incident")
    prompts.last.click()
    expect(question).to_have_value("Что передать дежурному?")
    assert not fixtures.asks
    ask.click()
    expect(log).to_contain_text("Порядок проверки")
    assert fixtures.asks[-1] == {
        "incident_id": CASES[0]["id"],
        "question": "Что передать дежурному?",
        "previous": "none",
    }
    check_layout("answer")
    question.fill("Что ещё проверить?")
    question.press("Control+Enter")
    expect(log.locator("article")).to_have_count(2)
    assert fixtures.asks[-1]["previous"] == "opaque-context"
    page.keyboard.press("Escape")
    expect(dialog).to_be_empty()
    expect(launch).to_be_focused()
    expect(draft).to_have_value("Черновик аналитика")
    page.keyboard.press("Escape")

    top.click()
    find("#advisor-rule select").select_option("second")
    expect(find("#advisor-caption")).to_have_text("Данные <em>источника</em>")
    prompts.first.click()
    ask.click()
    expect(log).to_contain_text("<b>Только текст</b>")
    assert not dialog.locator("em, b, a").count()
    assert fixtures.asks[-1]["rule"] == "second" and fixtures.asks[-1]["previous"] == "none"
    question.fill("Проверить 192.0.2.1")
    ask.click()
    expect(find("#advisor-error")).to_contain_text("без адресов")
    assert len(fixtures.asks) == 3
    find("[data-mode=incident]").click()
    expect(log).to_be_empty()
    expect(question).to_have_value("")
    fixtures.status = "hold"
    prompts.first.click()
    with page.expect_request("**/api/advisor/ask"):
        ask.click()
    expect(ask).to_be_disabled()
    with page.expect_event("requestfailed", predicate=lambda r: r.url.endswith("/advisor/ask")):
        find("#advisor-incident select").select_option(CASES[1]["id"])
    fixtures.held.pop().fulfill(json=dict(ANSWER, title="Запоздалый ответ"))
    expect(log).to_be_empty()
    expect(question).to_have_value("")
    expect(ask).to_be_enabled()
    prompts.first.click()
    for status, text in [
        (409, "нет разбора"),
        (503, "недоступен"),
        (429, "лимит"),
        (422, "Проверьте поля"),
    ]:
        fixtures.status = status
        ask.click()
        expect(find("#advisor-error")).to_contain_text(text)
        assert fixtures.asks[-1]["incident_id"] == CASES[1]["id"]
    fixtures.status = 503
    fixtures.detail = "Помощник занят. Повторите вопрос чуть позже."
    ask.click()
    expect(find("#advisor-error")).to_contain_text("Помощник занят")
    fixtures.detail = "Untrusted error"
    fixtures.status = 200
    ask.click()
    expect(log.locator("article")).to_have_count(1)
    assert fixtures.asks[-1]["previous"] == "none"
    assert "Запоздалый ответ" not in log.inner_text()

    find("[data-mode=connection]").click()
    fields = find("#advisor-connection")
    expect(fields.locator("[name=destination]")).to_have_value("192.0.2.10")
    fields.locator("[name=channel]").select_option("windows")
    prompts.first.click()
    before = len(fixtures.asks)
    fields.locator("[name=sender]").fill("192.0.2.300")
    ask.click()
    expect(fields.locator("[name=sender]")).to_be_focused()
    assert len(fixtures.asks) == before
    fields.locator("[name=sender]").fill("192.0.2.24")
    ask.click()
    expect(log).to_contain_text("Только предложение")
    assert fixtures.asks[-1]["connection"] == {
        "channel": "windows",
        "expected": "IT",
        "sender": "192.0.2.24",
        "destination": "192.0.2.10",
        "adapter": "windows",
        "target": 1514,
        "enroll": 1515,
    }
    fields.locator("[name=channel]").select_option("tls")
    fields.locator("[name=target]").fill("1234")
    fields.locator("[name=adapter]").select_option("cisco")
    expect(log).to_be_empty()
    check_layout("connection")
    prompts.last.click()
    ask.click()
    expect(log).to_contain_text("Предложение · 6514")
    assert fixtures.asks[-1]["connection"] == {
        "channel": "tls",
        "expected": "IT",
        "sender": "192.0.2.24",
        "destination": "192.0.2.10",
        "adapter": "cisco",
        "target": 1234,
    }
    assert fixtures.asks[-1]["previous"] == "none"
    fixtures.status = 403
    prompts.first.click()
    ask.click()
    expect(dialog.get_by_role("alert")).to_contain_text("Нет доступа")
    expect(fields).to_have_count(0)
    expect(log).to_have_count(0)
    fixtures.status = 200
    find("#advisor-close").click()
    expect(dialog).to_be_empty()
    expect(top).to_be_focused()

    page.goto(ORIGIN + "/#section=network")
    find("[data-action=connect-device]").click()
    find("[data-action=advisor-connection]").click()
    expect(fields.locator("[name=target]")).to_have_value("5514")
    expect(fields.locator("[name=sender]")).to_have_value("")
    expect(log).to_be_empty()
    fields.locator("[name=sender]").fill("192.0.2.31")
    prompts.first.click()
    fixtures.status = "hold"
    with page.expect_request("**/api/advisor/ask"):
        ask.click()
    with page.expect_event("requestfailed", predicate=lambda r: r.url.endswith("/advisor/ask")):
        page.keyboard.press("Escape")
    expect(dialog).to_be_empty()
    fixtures.held.pop().fulfill(status=401, json={})
    fixtures.status = 200
    expect(find("#shell")).to_be_visible()
    page.keyboard.press("Escape")
    find("[data-action=theme]").click()
    expect(find("html")).to_have_attribute("data-theme", "dark")
    fixtures.catalog = 503
    top.click()
    expect(find("#advisor-loading")).to_contain_text("не подключён")
    fixtures.catalog = 200
    find("#advisor-retry").click()
    prompts.first.wait_for()
    for w, h in [(768, 768), (390, 844), (320, 568), (720, 360)]:
        page.set_viewport_size({"width": w, "height": h})
        check_layout(f"dark-{w}")
    page.set_viewport_size({"width": 390, "height": 844})
    question.fill("Какие журналы сверить?")
    ask.click()
    expect(log).to_contain_text("Порядок проверки")
    check_layout("mobile-answer")
    page.evaluate(
        """() => { const c=new BroadcastChannel('soc-session');c.postMessage('changed');c.close() }"""
    )
    expect(dialog).to_be_empty()
    assert page.evaluate("Object.keys(localStorage)") == ["soc-theme"]
    assert page.evaluate("sessionStorage.length") == 0
    fixtures.admin = False
    page.reload()
    top.click()
    expect(find("[data-mode=connection]")).to_be_hidden()
    expect(log).to_be_empty()
    fixtures.status = 401
    prompts.first.click()
    ask.click()
    expect(find("#login")).to_be_visible()
    expect(dialog).to_be_empty()
    assert not fixtures.errors, fixtures.errors
    ctx.close()
    print(
        "OK: isolated SOC advisor UI, CSRF, scope, context reset, cancellation, manual-only, mobile and themes"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--channel", help="Optional installed browser channel, e.g. chrome")
    parser.add_argument("--output", type=Path, help="Optional directory for synthetic screenshots")
    args = parser.parse_args()
    with sync_playwright() as pw:
        br = pw.chromium.launch(channel=args.channel, headless=True)
        try:
            run(br, args.output)
        finally:
            br.close()
