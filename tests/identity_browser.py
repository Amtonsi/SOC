"""Validate NetBIOS in the deployed portal. No host names, screenshots or response bodies are saved."""

import json
from datetime import datetime, timezone

from browser import authed, goto, launch, p, page_for, ready, sync_playwright

with sync_playwright() as pw:
    br = launch(pw)
    t = page_for(br)
    errors = []
    observations = []
    t.on("pageerror", lambda _err: errors.append(True))
    try:
        authed(t)
        goto(t, "assets")
        for aid, alias in (("arm-003", "SOC-XP-QA"), ("arm-004", "SOC-W7-QA"), ("arm-005", "SOC-W10-QA")):
            expected = t.evaluate("aid=>fetch('/api/assets/'+aid).then(r=>r.json()).then(x=>x.netbios)", aid)
            assert expected and expected != alias
            for width in (1440, 390):
                t.set_viewport_size({"width": width, "height": 944})
                item = t.locator('#content button.entry[data-action=asset][data-value="' + aid + '"]').first
                item.wait_for()
                assert item.locator("span").first.inner_text() == expected
                assert alias in item.inner_text()
                item.click()
                card = t.locator('#card-netbios[data-asset="' + aid + '"]')
                card.wait_for()
                assert card.inner_text() == t.locator("#drawer-heading").inner_text() == expected
                assert alias in t.locator("#drawer").inner_text()
                assert card.evaluate(
                    "(node)=>{const box=node.getBoundingClientRect(); return box.width>0 && box.left>=0 && box.right<=innerWidth+1}"
                )
                observations.append(
                    dict(asset=aid, width=width, card=True, title=True, list=True, alias=True)
                )
                t.locator("#drawer [data-action=close]").first.click()
                ready(t)
        t.set_viewport_size({"width": 1440, "height": 944})
        t.locator("#rail [data-action=account]").click()
        t.locator("#modal [data-action=logout]").first.click()
        t.wait_for_selector("#login:visible")
        assert t.evaluate("() => fetch('/api/options').then(r=>r.status)") == 401
        assert not errors
        result = dict(
            at=datetime.now(timezone.utc).isoformat(),
            observations=observations,
            logout=401,
            browser=br.version,
        )
        (p / "netbios.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    finally:
        t.context.close()
        br.close()
