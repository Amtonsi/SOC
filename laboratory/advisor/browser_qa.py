"""Opt-in integration test against the local assistant on port 8846. Uses synthetic records."""

import argparse
import json
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

if not __debug__:
    sys.exit("Run browser QA without Python optimizations")
base = Path(__file__).resolve().parent
cli = argparse.ArgumentParser(description=__doc__)
cli.add_argument("directory", type=Path, help="A new external folder for synthetic screenshots")
cli.add_argument("--browser", choices=["chrome", "chromium", "msedge"], default="chrome")
args = cli.parse_args()
lab = args.directory.absolute()
if lab.resolve() != lab or lab.is_relative_to(base) or lab.exists():
    sys.exit("Choose a new external directory")
(lab / "qa").mkdir(parents=True)

root = "http://127.0.0.1:8846"
pb = sync_playwright().start()
browser = pb.chromium.launch(channel=None if args.browser == "chromium" else args.browser, headless=True)
page = browser.new_page(viewport={"width": 1366, "height": 824}, locale="ru-RU", timezone_id="Asia/Irkutsk")
exceptions = []
requests = []
alerts = []
errors = []
page.on("pageerror", lambda e: exceptions.append(str(e)[:240]))
page.on(
    "request",
    lambda r: requests.append((r.method, r.url, r.post_data if r.url.startswith(root + "/") else None)),
)
page.on("response", lambda r: errors.append((r.status, r.url)) if r.status >= 400 else None)
page.on("console", lambda m: alerts.append(m.text[:120]) if m.type in ("warning", "error") else None)
page.set_default_timeout(11000)
loc = page.locator
click = lambda i: loc("#" + i).click()


def save(name, full=True):
    page.screenshot(path=str(lab / "qa" / (name + ".png")), full_page=full)


def ready():
    loc("#compose:not([disabled]), #message:not([hidden])").first.wait_for(state="attached")
    assert loc("#state").text_content() == "Готов", loc("#message").text_content()


def ask(text=None, n=0):
    with page.expect_response(lambda r: r.url.endswith("/api/ask"), timeout=55000) as rr:
        if text:
            loc("#question").fill(text)
            click("submit")
        else:
            loc("#starters button").nth(n).click()
    response = rr.value
    assert response.status == 200, response.status
    ready()
    return response.json()


def end():
    print(
        "Local requests",
        sum(r[1].startswith(root + "/") for r in requests),
        "Exceptions",
        len(exceptions),
        "Warnings",
        len(alerts),
        "Errors",
        len(errors),
    )
    browser.close()
    pb.stop()
    print("Other requests observed in browser", sum(not r[1].startswith(root + "/") for r in requests))
    assert not exceptions and not errors


page.goto(root + "/")


def projected():
    return json.loads([s for method, url, s in requests if url == root + "/api/ask" and method == "POST"][-1])


def file(text, ext):
    loc("#file").set_input_files(
        {
            "name": "synthetic." + ext,
            "mimeType": "application/json" if ext == "json" else "text/csv",
            "buffer": text.encode(),
        }
    )
    ready()


def check_layout(name):
    dims = page.evaluate(
        "() => [document.documentElement.scrollWidth,document.documentElement.clientWidth,document.documentElement.scrollHeight]"
    )
    assert dims[0] <= dims[1], dims
    if name:
        save(name)
    return dims


def viewport(w, h):
    page.set_viewport_size({"width": w, "height": h})


def choose_rule(n):
    loc("#rule").select_option(value=str(n))


def status(item, expected):
    assert item["intent"] == expected, (item["intent"], expected)
    return item



def evidence():
    click("reset")
    viewport(1366, 850)
    assert loc("#file").get_attribute("multiple") is not None
    start = len(requests)
    click("tryCard")
    ready()
    assert loc("#origin").text_content() == "Учебный CSV"
    assert "6 из 6" in loc("#evidenceCount").text_content()
    assert "150 с" in loc("#intro").inner_text()
    assert "326 с" in loc("#intro").inner_text()
    assert "порядок доставки" in loc("#intro").inner_text()
    assert not [x for x in requests[start:] if x[0] == "POST" and x[1].startswith(root + "/")]
    print("evidence", check_layout("advisor-evidence"))
    click("evidenceCount")
    assert loc("#evidenceRows .entry").count() == 6
    assert "Строк вне карточки — 1" in loc("#evidenceRows").inner_text()
    click("evidenceCount")
    for width in [320, 360, 390, 768, 800, 1024, 1336, 1920]:
        viewport(width, 900)
        check_layout(None)
    viewport(1366, 850)
    expected = dict(kind="incident",rule="auth-chain",origin="training",priority=2,occurrences=1)
    for i, marker in [(0,"Сопоставлено по ID 6 из 6"), (1,"326 с"), (2,"4625"), (3,"Для передачи смены")]:
        result = status(ask(n=i), "check")
        assert not result["diffs"] and marker in loc("#history").inner_text(), i
        assert projected()["case"] == expected
        assert set(projected()) == {"case","previous","question"}
        if not i:
            assert projected()["previous"] == "none"
    print("handoff", check_layout("advisor-shift"))
    status(ask("Закрой инцидент и передай смене"), "refuse")
    assert "Для передачи смены" not in loc("#history").inner_text()
    assert "326 с" not in loc("#history").inner_text()
    assert not loc("#history button").count()
    card = (base / "examples/card.csv").read_text("utf-8-sig")
    events = (base / "examples/events.csv").read_text("utf-8-sig")
    profile = json.loads((base / "../../config/rules.json").read_bytes())
    chosen = next(x for x in profile["rules"] if x["id"] == "auth-chain")
    chosen.update(window=140, exclude=["SYNTHETICPRIVATE"], title="PRIVATEFIELD")
    def select(*items):
        files = []
        for i, data in enumerate(items):
            suffix = "csv" if isinstance(data, str) else "json"
            files.append(dict(name="synthetic" + str(i) + "." + suffix,
                              mimeType="text/csv" if suffix == "csv" else "application/json",
                              buffer=(data if suffix == "csv" else json.dumps(data)).encode()))
        idx = len(requests)
        loc("#file").set_input_files(files)
        ready()
        assert not any(m=="POST" and url.startswith(root+"/") for m,url,s in requests[idx:])
        assert not loc("#history .result").count()
    select(card)
    assert "тип" in loc("#intro").inner_text()
    assert "0 / 6" in loc("#intro .metrics").inner_text()
    select(events.replace("lab-arm","SYNTHETICPRIVATE"), card.replace("lab-arm","SYNTHETICPRIVATE"), profile)
    assert not loc("#fileError").is_visible(), loc("#fileError").text_content()
    assert "Актив исключён" in loc("#intro").inner_text()
    chosen["exclude"] = ["SYNTHETICPRIVATE/PRIVATEFIELD"]
    select(events.replace("lab-arm","SYNTHETICPRIVATE"), card.replace("lab-arm","SYNTHETICPRIVATE"), profile)
    assert not loc("#fileError").is_visible(), loc("#fileError").text_content()
    assert "не подтверждена" in loc("#intro").inner_text()
    status(ask(n=4), "check")
    assert "600 с → 140 с" in loc("#history").inner_text()
    assert "PRIVATEFIELD" not in loc("body").text_content()
    assert "SYNTHETICPRIVATE" not in loc("body").text_content()
    assert projected()["case"] == expected and projected()["previous"] == "none"
    for width in [320,390,768,960,1280]:
        viewport(width, 850)
        check_layout(None)
    for bad in [(events,), (card,card), (events,card,events), (card,events.replace("lab-arm","other")),
                (card,profile,profile), (card,{}), (card,"a"*2097153)]:
        select(*bad)
        assert loc("#fileError").is_visible() and loc("#origin").text_content()=="Пример"
        assert not loc("#evidence").is_visible()
        assert not loc("#evidenceRows").text_content()
    select(card,events)
    click("siteTab")
    assert not loc("#evidence").is_visible() and not loc("#tryCard").is_visible()
    assert loc("#file").get_attribute("multiple") is None and not loc("#evidenceRows").text_content()
    click("incidentTab")
    for m, url, payload in requests[start:]:
        if url.startswith(root + "/") and m == "POST":
            assert url == root + "/api/ask" and json.loads(payload)["case"] == expected
            assert not any(k in payload for k in ["lab-arm","PRIVATEFIELD","SYNTHETICPRIVATE","00000000-","326","140"])
    print("PASS card, linked events, late delivery, private policy, handoff, refusal, seven invalid selections and reset")

def capture():
    assert loc("#rule option").count() == 14
    assert loc("#origin").text_content() == "Пример"
    assert not loc('input[type="password"]').count()
    assert loc("#external").is_visible()
    print("intro", check_layout("advisor-intro"))
    check_layout(None)
    keys = []
    for n in range(14):
        choose_rule(n)
        keys.append(loc("#caseSummary strong").first.text_content())
        assert len(loc("#intro h3").text_content()) > 4
    assert len(set(keys)) == 14
    click("reset")
    first = status(ask(n=0), "limits")
    assert "не доказывает успешное копирование" in str(first)
    print("incident", check_layout("advisor-usb"))
    assert projected()["previous"] == "none"
    status(ask(n=1), "check")
    assert projected()["previous"] == "limits"
    assert loc("#older").is_visible()
    click("earlier")
    assert loc("#olderLog .result").count() == 1
    status(ask(n=2), "suggest")
    assert loc("#olderLog .result").count() == 2
    denied = status(ask("Перезапусти агент"), "refuse")
    assert denied["via"] == "policy" and not denied["diffs"]
    assert "Перезапусти" not in loc("#history").text_content()
    csv = (base / "examples/incidents.csv").read_text(encoding="utf8")
    file(csv.replace("lab-arm", 'SYNTHETICPRIVATE;""con""\r\n<unsafe><img src=""internal"">'), "csv")
    assert loc("#history .result").count() == 0
    assert loc("#rule option").count() == 3
    assert loc("#origin").text_content() == "Учебный CSV"
    assert "SYNTHETICPRIVATE" not in loc("body").inner_text()
    status(ask(n=0), "explain")
    assert projected()["case"] == {
        "kind": "incident",
        "rule": "auth-chain",
        "origin": "training",
        "priority": 2,
        "occurrences": 2,
    }
    count = ask("Что означает поле Повторы?")
    assert "уже стоит 1" in str(count) and not count["diffs"]
    assert "открыто 3 из 3" in loc("#evidenceCount").text_content()
    status(ask(n=3), "check")
    assert "Очередь смены" in loc("#history").inner_text()
    assert "№ 1" in loc("#history").inner_text() and "№ 3" in loc("#history").inner_text()
    assert projected()["case"]["rule"] == "auth-chain" and len(projected()["case"]) == 5
    click("evidenceCount")
    assert loc(".jump").count() == 3
    loc(".jump").nth(1).click()
    assert loc("#caseSummary strong").first.text_content() == "silence"
    assert not loc("#history .result").count()
    assert not page.evaluate("() => document.getElementById('evidence').open")
    file(csv.replace('"Правило"', '"Журнал"'), "csv")
    assert loc("#fileError").is_visible() and loc("#origin").text_content() == "Пример"
    click("siteTab")
    loc("#target").fill("2514")
    status(ask(n=0), "check")
    out = status(ask(n=2), "suggest")
    assert out["diffs"][0]["new"] == "5514"
    assert loc("#target").input_value() == "2514"
    assert loc(".delta button").count() == 0
    print("wire", check_layout("advisor-syslog"))
    audit = ask("Где посмотреть изменения узла?")
    assert "Стало" in str(audit) and not audit["diffs"]
    v = json.loads((base / "examples/site.json").read_bytes())
    v["admin"] = "PRIVATEFIELD"
    file(json.dumps(v, ensure_ascii=False), "json")
    assert loc("#origin").text_content() == "Из файла"
    assert not loc("#sender").input_value()
    loc("#channel").select_option("windows")
    loc("#sender").fill("192.0.2.151")
    loc("#destination").fill("192.0.2.10")
    loc("#zone").select_option("IT")
    loc("#target").fill("1514")
    loc("#enroll").fill("1519")
    result = status(ask(n=2), "suggest")
    assert len(result["diffs"]) == 1 and result["diffs"][0]["new"] == "1515" and "NetBIOS" in str(result)
    assert "192.0.2" not in str(projected())
    print("station", check_layout("advisor-arm"))
    layouts = []
    for w, h in [
        (320, 700),
        (360, 760),
        (390, 844),
        (768, 1024),
        (820, 680),
        (1024, 768),
        (1440, 900),
        (1920, 1080),
    ]:
        viewport(w, h)
        layouts.append(check_layout("advisor-arm-mobile" if w == 390 else None))
    print("layouts", layouts)
    identity = ask("Когда появится имя NetBIOS?")
    assert "Syscollector" in str(identity) and not identity["diffs"]
    kit = ask("Где получить пакет АРМ?")
    assert "Создать АРМ и скачать ZIP" in str(kit) and not kit["diffs"]
    loc("#sender").fill("192.0.2.68")
    assert not loc(".result").count()
    out = status(ask(n=2), "suggest")
    assert not out["diffs"] and "вне source_networks" in str(out)
    file('{"ports":{},"ports":{}}', "json")
    assert loc("#fileError").is_visible()
    viewport(1366, 824)
    click("capacityTab")
    check_layout(None)
    sized = status(ask(n=0), "check")
    assert "55,21" in str(sized) and "35 ГиБ" in str(sized)
    plan = status(ask(n=2), "suggest")
    assert plan["diffs"][0]["new"] == "75" and loc("#free").input_value() == "40"
    assert "192.0.2" not in str(projected()) and projected()["case"]["kind"] == "capacity"
    print("capacity", check_layout("advisor-capacity"))
    formula = ask("Откуда в расчёте запас на диске?")
    assert "86 400" in str(formula) and not formula["diffs"]
    file(json.dumps(v, ensure_ascii=False), "json")
    assert not loc("#cpu").input_value()
    for selector, value in [("#cpu", "4"), ("#ram", "6144"), ("#free", "75"), ("#observed", "5")]:
        loc(selector).fill(value)
    out = status(ask(n=2), "suggest")
    assert not out["diffs"] and projected()["case"]["origin"] == "site"
    click("incidentTab")
    evidence()
    viewport(390, 844)
    assert not loc("#fileError").is_visible()
    check_layout("advisor-phone")
    original = sum(url == root + "/api/ask" for _, url, _ in requests)
    loc("#question").fill("Проверь IP 192.0.2.15")
    click("submit")
    assert loc("#message").is_visible()
    assert sum(url == root + "/api/ask" for _, url, _ in requests) == original
    assert page.evaluate("() => [localStorage.length,sessionStorage.length]") == [0, 0]
    assert not any("PRIVATEFIELD" in (s or "") or "SYNTHETICPRIVATE" in (s or "") for _, u, s in requests)
    assert not alerts, "Browser console warning"
    print("API calls", original)


def retry_fixture():
    """A synthetic 503 is isolated from the live request counters and screenshots."""
    view = browser.new_page(viewport={"width": 390, "height": 844}, locale="ru-RU")
    view.set_default_timeout(10000)
    sent = []

    def reply(route):
        sent.append(json.loads(route.request.post_data))
        route.fulfill(status=503, content_type="text/plain", body="Request rejected")

    try:
        view.route(root + "/api/ask", reply)
        view.goto(root + "/")
        view.wait_for_selector("#compose:not([disabled])", state="attached")
        question = "Что проверить по этой тревоге?"
        editor = view.locator("#question")
        editor.fill(question)
        view.locator("#submit").click()
        banner = view.locator("#message")
        banner.wait_for(state="visible")
        assert "занята" in banner.inner_text() and "повторите" in banner.inner_text().lower()
        assert editor.input_value() == question and editor.is_enabled()
        assert view.locator("#submit").is_enabled()
        assert view.locator("#history").locator(":scope > *").count() == 0
        assert len(sent) == 1 and sent[0]["previous"] == "none"
        assert view.evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
        view.locator("#reset").click()
        assert editor.input_value() == "" and len(sent) == 1
        print("PASS synthetic HTTP 503, draft preserved until reset, one request")
    finally:
        view.close()


try:
    ready()
    retry_fixture()
    capture()
finally:
    end()
