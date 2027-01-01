"""Read-only advisor check for an authenticated synchronous Playwright Page.

Call run(page) on the SOC dashboard. No credentials, screenshots or free-form
server data enter the proof. The only submitted forms are advisor questions.
"""

from contextlib import suppress
from urllib.parse import urlsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import Page

WAIT = 65_000
INCIDENTS = "#section=incidents&hours=2160&limit=200"


def _ask(page, context):
    dialog = page.locator("#advisor[open]")
    question = "Что проверить сначала?"
    dialog.locator("#advisor-question").fill(question)
    with page.expect_response("**/api/advisor/ask", timeout=WAIT) as pending:
        dialog.locator("#advisor-ask").click()
    reply = pending.value
    if reply.status != 200 or reply.request.method != "POST":
        raise AssertionError
    body = reply.request.post_data_json
    if set(body) != {"question", "previous", context} or body["previous"] != "none":
        raise AssertionError
    if body["question"] != question or body[context] != dialog.locator(f"[name={context}]").input_value():
        raise AssertionError
    result = reply.json()
    via, intent = result.get("via"), result.get("intent")
    if via not in {"reference", "model", "guard"} or intent not in {"explain", "limits", "check", "suggest"}:
        raise AssertionError
    article = dialog.locator("#advisor-thread article")
    article.locator("section").first.wait_for(state="visible")
    sections = article.locator("section:not(.advisor-diff)")
    if not sections.count() or sections.count() != len(result["sections"]):
        raise AssertionError
    if not sections.evaluate_all("nodes => nodes.every(n => !!n.querySelector('li,p')?.textContent.trim())"):
        raise AssertionError
    if dialog.locator("#advisor-error").inner_text().strip() or page.locator("#issue").is_visible():
        raise AssertionError
    dialog.locator("#advisor-close").click()
    page.wait_for_function("() => !document.querySelector('#advisor[open], #advisor > *')")
    return {
        "checked": True,
        "http": reply.status,
        "via": via,
        "intent": intent,
        "rendered_sections": len(result["sections"]),
        "panel_cleared": True,
    }


def _incident(page, rules):
    rows = page.locator("#content [data-action=incident]")
    if not rows.count():
        return {"checked": False, "reason": "no_visible_incident"}
    # Select by the public rule code in the list. Never export a title or ID.
    index = rows.evaluate_all(
        """(els, rules) => els.findIndex(el => rules.includes(
            el.querySelector("small")?.textContent.split(" · ").at(-1)))""",
        rules,
    )
    if index < 0:
        return {"checked": False, "reason": "no_supported_rule_in_view"}
    with page.expect_response("**/api/incidents/*") as pending:
        rows.nth(index).click()
    reply = pending.value
    if reply.status != 200 or reply.json().get("synthetic") is not False:
        raise AssertionError
    page.locator("#drawer [data-action=advisor-case]").click()
    page.locator("#advisor-incident select").wait_for(state="visible")
    result = _ask(page, "incident_id")
    page.locator("#drawer [data-action=close]").click()
    return result


def run(page: Page) -> dict:
    """Return only validated counts, enums and flags. Fail with a fixed stage label."""
    stage = "dashboard"
    restore = None
    owns_dialog = False
    try:
        page.locator("#shell").wait_for(state="visible")
        if page.locator("dialog[open]").count():
            raise AssertionError
        stage = "catalog"
        owns_dialog = True
        with page.expect_response("**/api/advisor/catalog") as pending:
            page.locator("#header [data-action=advisor]").click()
        catalog = pending.value
        if catalog.status != 200:
            raise AssertionError
        rules = list(catalog.json()["rules"])
        page.locator("#advisor-rule select").select_option(
            "usb-access" if "usb-access" in rules else rules[0]
        )
        stage = "rule"
        rule = _ask(page, "rule")
        stage = "incidents"
        initial = page.evaluate("location.hash")
        if initial != INCIDENTS:
            restore = initial
            # Also wait for the new data when the old page was a different incident filter.
            with page.expect_response(
                lambda r: urlsplit(r.url).path == "/api/dashboard" and urlsplit(r.url).query == INCIDENTS[1:]
            ) as pending:
                page.evaluate("hash => location.replace(hash)", INCIDENTS)
            if pending.value.status != 200:
                raise AssertionError
        page.locator("#rail [data-value=incidents][aria-current=page]").wait_for(state="attached")
        page.locator("#content:not([aria-busy]) > :not(.skeleton)").first.wait_for(state="attached")
        if page.locator("#issue").is_visible():
            raise AssertionError
        stage = "incident"
        incident = _incident(page, rules)
        return {"rule": rule, "incident": incident}
    except (AssertionError, PlaywrightError, LookupError, TypeError, ValueError, AttributeError):
        raise AssertionError(f"Advisor UI check failed at {stage}") from None
    finally:
        # Do not close pre-existing forms, edit a card or change operator settings.
        if owns_dialog:
            with suppress(PlaywrightError):
                if page.locator("#advisor[open]").count():
                    page.locator("#advisor-close").click(timeout=2000)
                if page.locator("#drawer[open] [data-action=advisor-case]").count():
                    page.locator("#drawer [data-action=close]").click(timeout=2000)
                if restore is not None and page.locator("#shell").is_visible():
                    page.evaluate("hash => location.replace(hash || '#')", restore)
