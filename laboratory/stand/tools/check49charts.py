"""UI acceptance for actual saved objects and the Zabbix frontend via the public edge."""

import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from browser import authed, launch, p, page_for, ready, snap, sync_playwright, url

SECTIONS = "overview ot incidents assets systems accounts usb network protection integrity zabbix health reports".split()
PANELS = "[data-test-subj=dashboardPanel]"


def check(value, reason):
    if not value:
        raise AssertionError(reason)


def run(br):
    t = page_for(br)
    proof = dict(start=datetime.now(timezone.utc).isoformat(), browser=br.version, sections={})
    errors = []

    def record(r):
        if r.status >= 400:
            errors.append((r.status, urlsplit(r.url).path))

    t.on("response", record)
    t.on("pageerror", lambda _: errors.append("pageerror"))
    authed(t)
    check(errors in ([], [(401, "/api/me")]), "Initial authentication " + str(errors[:3]))
    errors.clear()
    for i, k in enumerate(SECTIONS, 1):
        href = "/wazuh/app/dashboards#/view/soc-" + k + "?_g=(time:(from:now-24h,to:now))"
        t.goto(url + href, wait_until="domcontentloaded", timeout=60000)
        t.wait_for_function("s=>document.title.startsWith(s)", arg=f"SOC {i:02} · ", timeout=60000)
        t.wait_for_function(
            """sel=>{
            let panels=document.querySelectorAll(sel)
            return panels.length===8 && panels[0].querySelectorAll('a').length>=14 &&
                  /[0-9]/.test(panels[1].innerText)
        }""",
            arg=PANELS,
            timeout=40000,
        )
        t.wait_for_load_state("networkidle", timeout=30000)
        panels = t.locator(PANELS)
        nav = panels.first.locator("a").evaluate_all("(nodes)=>nodes.map(n=>n.href)")
        check(
            all(url + "/wazuh/app/dashboards#/view/soc-" + s in nav for s in SECTIONS),
            "Saved-object navigation " + k,
        )
        check(url + "/#section=" + k in nav, "Portal link " + k)
        check(not t.locator("input[type=password]").count(), "Login prompt")
        body = t.locator("body").inner_text()
        check(
            not re.search(
                r"(?i)unable to (?:find|load)|error loading|could not locate|failed to fetch|invalid query|request failed|internal server error|no permissions",
                body,
            ),
            "Panel error " + k,
        )
        raw = panels.nth(1).inner_text()
        number = re.search(r"\d[\d,. \u00a0\u202f]*", raw)
        check(number, "Missing KPI " + k)
        metric = int(re.sub(r"\D", "", number[0]))
        proof["sections"][k] = dict(panels=panels.count(), navigation=len(nav), total=metric)
        check(not errors, k + " HTTP or JS errors " + str(errors[:3]))
        panel=panels.nth(5)
        panel.scroll_into_view_if_needed()
        js=r"""node=>{
            let color=0,canvases=0,pixels=0
            for(const c of node.querySelectorAll('canvas')){
                if(!c.width||!c.height)continue
                canvases++
                const cx=c.getContext('2d')
                if(!cx)continue
                const data=cx.getImageData(0,0,c.width,c.height).data
                for(let i=0;i<data.length;i+=4){
                    if(data[i+3]<60)continue
                    pixels++
                    if(Math.max(data[i],data[i+1],data[i+2])-Math.min(data[i],data[i+1],data[i+2])>50)color++
                }
            }
            return {color,canvases,pixels,rects:node.querySelectorAll('svg rect').length, paths:node.querySelectorAll('svg path').length,width:node.clientWidth,height:node.clientHeight}
        }"""
        for attempt in range(12):
            t.wait_for_timeout(320)
            drawn=panel.evaluate(js)
            if metric==0 or drawn['color']>100 or drawn['rects']>1:break
        t.evaluate('window.scrollTo(0,0)')
        t.wait_for_timeout(650)
        proof['sections'][k].update(drawn=drawn)
        print(k,metric,drawn,flush=True)
        if k in ("overview", "network"):
            snap(t, "panels-" + k)
        print(k, metric, flush=True)
    check(proof["sections"]["overview"]["total"] and proof["sections"]["assets"]["total"], "Empty deployment")
    t.goto(url + "/zabbix/index_http.php", wait_until="domcontentloaded", timeout=60000)
    t.wait_for_function(
        "()=>document.title.includes('Dashboard') || document.title.includes('Панель')", timeout=40000
    )
    t.wait_for_load_state("networkidle", timeout=30000)
    check(
        urlsplit(t.url).path.startswith("/zabbix/") and t.locator("input[type=password]").count() == 0,
        "Zabbix SSO",
    )
    check(not errors, "SSO errors " + str(errors[:3]))
    proof["zabbix"] = True
    print("Zabbix SSO", flush=True)
    t.goto(url, wait_until="domcontentloaded")
    t.wait_for_selector("#shell:visible")
    ready(t)
    t.locator("#rail [data-action=account]").click()
    t.locator("[data-action=logout]").click()
    t.wait_for_selector("#login:visible")
    check(not errors, "Logout errors")
    t.remove_listener("response", record)
    for path in ("/wazuh/app/dashboards", "/zabbix/index_http.php"):
        resp = t.goto(url + path, wait_until="domcontentloaded")
        check(resp.status in (401, 403), "Vendor access after logout " + str(resp.status))
    proof.update(logout=True, end=datetime.now(timezone.utc).isoformat(), errors=errors)
    (p / "panels-qa.json").write_text(json.dumps(proof, indent=2) + "\n")
    print("Vendor access revoked", flush=True)


if __name__ == "__main__":
    with sync_playwright() as pw:
        br = launch(pw)
        try:
            run(br)
        finally:
            br.close()
