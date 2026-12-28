"""External HTTPS acceptance. Only run on an isolated SOC QA installation."""

import argparse
import json
import re
import secrets
import ssl
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from getpass import getpass
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pypdf import PdfReader


def clock():
    return datetime.now(timezone.utc)


def need(condition, msg):
    if not condition:
        raise AssertionError(msg)


def status(response, expected=200):
    if response.status_code != expected:
        raise AssertionError(
            "%s %s HTTP %d expected %d"
            % (response.request.method, response.request.url.path, response.status_code, expected)
        )
    return response


def strong():
    return "Aa2!" + secrets.token_hex(21)


class Lab:
    def __init__(self, url, ca, credentials, out):
        u = urlsplit(url)
        need(
            u.scheme == "https"
            and u.hostname
            and not u.username
            and not u.password
            and u.path in ("", "/")
            and not u.query
            and not u.fragment,
            "HTTPS root required",
        )
        self.url = url.rstrip("/")
        self.ctx = ssl.create_default_context(cafile=str(ca))
        self.login = credentials
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.tag = secrets.token_hex(5)
        self.next_login = 0
        self.log = []
        self.version = "unverified"

    def note(self, label, **proof):
        item = dict(at=clock().isoformat(), test=label, version=self.version, **proof)
        self.log.append(item)
        dest = self.out / ("live-" + self.tag + ".json")
        dest.write_text(json.dumps(self.log, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
        print(label, proof.get("result", "PASS"), flush=True)

    def client(self):
        return httpx.Client(
            base_url=self.url, verify=self.ctx, timeout=35, trust_env=False, follow_redirects=False
        )

    def enter(self, c, credentials=None, expected=200):
        # Respect the public gateway's rate limit even on repeated tests.
        delay = self.next_login - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        self.next_login = time.monotonic() + 5.2
        r = status(c.post("/api/login", json=credentials or self.login), expected)
        if expected != 200:
            return
        info = r.json()
        c.headers.update({"X-CSRF-Token": info["csrf"]})
        cookie = r.headers.get("set-cookie", "").lower()
        need(
            all(x in cookie for x in ("__host-soc=", "secure", "httponly", "samesite=strict", "path=/")),
            "Session cookie",
        )
        return info

    def preflight(self, c):
        for path in ("/api/me", "/wazuh/api/status", "/zabbix/index_http.php"):
            status(c.get(path), 401)
        status(c.get("/internal/authorize"), 404)
        status(c.post("/api/login", headers={"Origin": "https://other.example.test"}, json={}), 403)
        me = self.enter(c)
        self.version = me["version"]
        need(me["role"] == "admin" and me["native"], "Global QA administrator required")
        expected = {"qa-in": ("main", "IT"), "qa-out": ("main", "OT"), "qa-11": ("west", "IT")}
        data = status(c.get("/api/options")).json()
        need(len(data["sections"]) == 13, "All sections required")
        need(
            all(
                any(r["id"] == k and (r["site"], r["zone"]) == v for r in data["assets"])
                for k, v in expected.items()
            ),
            "Run only on the designated QA configuration",
        )
        status(c.post("/api/logout", headers={"X-CSRF-Token": "invalid"}), 403)
        status(c.get("/api/me"))
        self.note("access", anonymous=401, internal=404, origin=403, csrf=403, cookie=True, sections=13)

    @contextmanager
    def feed(self, c, source, asset, name):
        label = "lab-" + self.tag + "-" + name
        path = "/api/admin/feeds"
        secret = status(
            c.post(path, json=dict(label=label, source=source, asset=asset, days=1, synthetic=True))
        ).json()["token"]
        headers = {"Authorization": "Bearer " + secret}

        def send(rows):
            r = status(c.post("/api/v1/events", headers=headers, json={"records": rows})).json()
            return r["results"]

        try:
            yield send
        finally:
            status(c.delete(path + "/" + label))
            status(
                c.post("/api/v1/events", headers=headers, json={"records": [{"message": "revoked QA"}]}), 403
            )
            need(secret not in status(c.get("/api/audit")).text, "Private key in audit")

    def sample(self, c, source, asset, rows, name):
        with self.feed(c, source, asset, name) as send:
            r = send(rows)
            need(
                len(rows) == len(r) and all(x.get("status") == "accepted" for x in r),
                "Acceptance failure for " + source,
            )
            return r

    @contextmanager
    def role(self, c, role):
        name = "lab-" + self.tag + "-" + role
        pw = strong()
        data = dict(login=name, role=role, sites=["main"])
        path = "/api/admin/users"
        status(c.post(path, json=dict(data, password=pw)))
        with self.client() as u:
            try:
                profile = self.enter(u, dict(login=name, password=pw))
                need(not profile["native"] and list(profile["sites"]) == ["main"], "Role scoping " + role)
                yield u, name, pw
            finally:
                user = next(row for row in status(c.get(path)).json() if row["login"] == name)
                status(c.post(path, json=dict(data, revision=user["revision"], enabled=False)))
                status(u.get("/api/me"), 401)

    def rights(self, c):
        ts = (clock() - timedelta(minutes=1)).isoformat()

        def marker(a):
            return self.sample(c, "json", a, [dict(ts=ts, title="Стенд " + self.tag + " · " + a)], "mark-" + a)[
                0
            ]["id"]

        local, allowed, foreign = [marker(k) for k in ("qa-in", "qa-out", "qa-11")]
        record = dict(
            title="Проверка источника " + self.tag,
            event_id=allowed,
            priority=2,
            reason="Контроль назначения ответственного",
        )
        for role in ("operator", "auditor", "ot", "admin", "analyst"):
            with self.role(c, role) as (u, user, pw):
                status(u.get("/api/admin/users"), 403)
                status(u.get("/api/audit"), 200 if role in ("auditor", "admin") else 403)
                for path in ("/wazuh/api/status", "/zabbix/index_http.php"):
                    status(u.get(path), 403)
                status(u.get("/api/events/" + foreign), 404)
                status(u.get("/api/events/" + local), 404 if role == "ot" else 200)
                e = status(u.get("/api/events/" + allowed)).json()
                need(("original" in e) == (role != "operator"), "Evidence restriction")
                data = status(u.get("/api/dashboard", params={"site": "west", "synthetic": True})).json()
                need(
                    not any(data[k] for k in ("assets", "incidents", "events", "states", "sources", "zones")),
                    "Region boundary",
                )
                report = status(u.get("/api/export/event/csv", params={"synthetic": True, "q": self.tag})).text
                need(
                    foreign not in report
                    and allowed in report
                    and ((local not in report) if role == "ot" else True),
                    "Report boundary",
                )
                if role in ("auditor", "operator"):
                    status(u.post("/api/incidents", json=record), 403)
                if role == "analyst":
                    case = status(u.post("/api/incidents", json=record), 201).json()["id"]
                    self.investigate(u, case, allowed)
                    new = strong()
                    with self.client() as second:
                        creds = dict(login=user, password=pw)
                        self.enter(second, creds)
                        status(u.post("/api/password", json={"current": pw, "new": new}))
                        status(second.get("/api/me"), 401)
                        status(u.get("/api/me"), 401)
                        self.enter(second, creds, 401)
                        self.enter(u, dict(login=user, password=new))
                    audit = status(c.get("/api/audit")).text
                    need(new not in audit and pw not in audit, "Private credentials in audit")
                    self.note("password-rotation", old=401, new=200, second_session=401)
            self.note("role-" + role, offsite=404, admin_users=403, native=403, disabled=401)

    def investigate(self, c, case, eid):
        path = "/api/incidents/" + case
        row = status(c.get(path)).json()
        need(
            row["synthetic"] and row["evidence"][0]["id"] == eid and len(row["evidence"][0]["digest"]) == 64,
            "Case evidence",
        )
        edit = dict(status="investigating", version=1, comment="Проверка выполнена", priority=1)
        status(c.patch(path, json=edit))
        status(c.patch(path, json=edit), 409)
        status(c.patch(path, json=dict(version=2, status="closed")), 422)
        row = status(c.patch(path, json=dict(version=2, status="closed", comment="Причина установлена"))).json()
        need([i["action"] for i in row["timeline"]] == ["manual", "edit", "edit"], "Timeline")
        sums = {}
        for fmt in ("csv", "html", "pdf"):
            r = status(c.get(path + "/report/" + fmt))
            content = r.content
            if fmt == "pdf":
                doc = PdfReader(BytesIO(content))
                body = " ".join(page.extract_text() for page in doc.pages)
            else:
                body = r.text
            compact = re.sub(r"\s", "", body)
            need("Причинаустановлена" in compact and eid in compact, "Case " + fmt)
            (self.out / ("report-" + self.tag + "." + fmt)).write_bytes(content)
            sums[fmt] = sha256(content).hexdigest()
        self.note(
            "incident",
            case=case,
            synthetic=True,
            event=eid,
            timeline=3,
            old_revision=409,
            empty_close=422,
            report_sha256=sums,
        )

    def sources(self, c):
        """Replay a marked set across the public API, query the UI model and read back evidence."""
        from tools.policy import extract

        anchor = clock().replace(microsecond=0) - timedelta(minutes=10)

        def stamp(n):
            return (anchor + timedelta(seconds=n)).isoformat()

        asset = "qa-fixture-" + self.tag
        device = "LAB-" + self.tag
        ip = "198.18." + str(int(self.tag[0:2], 16)) + "." + str(int(self.tag[2:4], 16) % 250 + 1)
        body = dict(
            id=asset,
            name="Синтетика " + self.tag,
            site="main",
            zone="OT",
            segment="QA",
            object="Стенд приёмки",
            network="198.18.0.0/15",
            vlan=190,
            address=ip,
            kaspersky=device,
            kind="Лабораторный узел",
            criticality=2,
        )
        status(c.post("/api/assets", json=body))
        ids = []
        sources = {}

        def push(source, rows, target=None):
            result = self.sample(c, source, target or asset, rows, "src-" + source)
            sources[source] = [x["kind"] for x in result]
            ids.extend(x["id"] for x in result)
            return result

        push(
            "windows",
            [dict(ts=stamp(i), eventid=4625, targetusername="Ученик") for i in range(5)]
            + [
                dict(ts=stamp(12), eventid=4624, targetusername="Ученик"),
                dict(ts=stamp(14), eventid=4732, targetsid="S-1-5-32-544", targetusername="Администраторы"),
                dict(ts=stamp(31), eventid=4663, objectname="E:\\Макет.txt"),
                dict(ts=stamp(70), eventid=1102),
            ],
        )
        push("linux", [dict(ts=stamp(22), message="systemd[1]: Started SOC fixture")])
        push(
            "usb",
            [
                dict(observed_at=stamp(n), action=act, device_id=device, drives=["E:"], serial="ТЕСТ")
                for n, act in ((28, "connected"), (50, "disconnected"))
            ],
        )
        push(
            "cisco",
            [
                dict(
                    ts=stamp(15),
                    message=f'%ASA-4-106023: Deny tcp src inside:{ip}/7001 dst outside:192.0.2.4/443 by access-group "SOC_TEST"',
                ),
                dict(
                    ts=stamp(16),
                    message="%LINK-3-UPDOWN: Interface GigabitEthernet1/0/7, changed state to down",
                ),
            ],
            "qa-fw",
        )
        push(
            "kaspersky",
            [
                f'<14>1 {stamp(5)} lab.example.test KES|12.0 - QA [event@23668 et="STATUS" etdn="Состояние" hdn="{device}" protection="enabled"] Синтетика',
                f"CEF:0|Kaspersky|KICS for Nodes|3|THREAT_DETECTED|Тест|6|deviceExternalId={device} cs1Label=ThreatName cs1=Тест rt={stamp(8)}",
                f"LEEF:1.0|Kaspersky|KICS for Networks|4|LAB|device_id={device}\tact=quarantine\tdevTime={stamp(40)}",
                dict(
                    ts=stamp(60),
                    product="KSC",
                    device_id=device,
                    agent_id="test",
                    code="STATUS",
                    protection="enabled",
                    action="review",
                ),
            ],
            "qa-fw",
        )
        push(
            "integrity",
            [
                dict(ts=stamp(35), path="/lab/model.conf", event="modified", sha256_after="b" * 64),
                dict(ts=stamp(36), cve="CVE-2099-10000", status="detected"),
                dict(ts=stamp(86), cve="CVE-2099-10000", status="resolved"),
            ],
        )
        push(
            "zabbix",
            [
                dict(ts=stamp(37), hostid="fixture", name="Тестовый сигнал", available=False),
                dict(ts=stamp(72), hostid="fixture", name="Тестовый сигнал", available=True),
            ],
        )
        push(
            "ot",
            [
                dict(
                    ts=stamp(38),
                    protocol="Modbus/TCP",
                    sensor="fixture",
                    alarm=True,
                    message="Воспроизведение на стенде",
                )
            ],
        )
        push(
            "json", [dict(ts=stamp(39), title="Контрольная запись " + self.tag, message="Только для испытаний")]
        )
        base = dict(run_id=self.tag, observed_at_utc=stamp(42), collection_status="ok")
        push(
            "password",
            [
                dict(
                    base,
                    kind="user",
                    sid="S-1-5-21-112-113-114-1028",
                    username="Тест",
                    age_seconds=75 * 86400,
                    never_expires=False,
                    locked=False,
                    enabled=True,
                ),
                dict(
                    base,
                    kind="summary",
                    identity_complete=True,
                    enumeration_complete=True,
                    expected_user_count=1,
                    emitted_user_count=1,
                    unknown_count=0,
                    policy_read_status="ok",
                    policy_max_age_unlimited=False,
                    policy_max_age_seconds=90 * 86400,
                ),
            ],
        )
        path = Path(__file__).parent / "samples/PasswordPolicy_Example_Report.html"
        push(
            "policy",
            [
                extract(
                    path.read_bytes(),
                    change="QA-" + self.tag,
                    approver="Согласующий",
                    operator="Инженер",
                    action="review",
                    ts=stamp(44),
                    synthetic=True,
                )
            ],
        )
        with self.feed(c, "json", asset, "bad") as submit:
            fixed = dict(ts=stamp(68), title="Повтор " + self.tag, uid="dup-" + self.tag)
            challenge = submit([fixed, fixed, dict(ts=stamp(69), title="Забраковано", secret="fixture-no-key")])
            need(
                [x["status"] for x in challenge] == ["accepted", "duplicate", "rejected"],
                "Duplicate/forbidden data handling",
            )
            ids.append(challenge[0]["id"])

        def data(**k):
            return status(
                c.get("/api/dashboard", params=dict(dict(asset=asset, synthetic=True, limit=200), **k))
            ).json()

        need(not data(synthetic=False)["events"], "Fixture leaked")
        deadline = time.monotonic() + 90
        pending = set(ids)
        while pending:
            for entry in list(pending):
                e = status(c.get("/api/events/" + entry)).json()
                need(e["synthetic"] and len(e["original"]["digest"]) == 64, "Event provenance")
                if e["indexed"]:
                    pending.remove(entry)
            if pending and time.monotonic() > deadline:
                raise AssertionError("Index timeout")
            if pending:
                time.sleep(0.5)
        snap = data()
        rule_ids = {item["rule"]: item["id"] for item in snap["incidents"]}
        required = {
            "auth-chain",
            "admin-change",
            "log-cleared",
            "usb-access",
            "malware",
            "protection-chain",
            "ot-alert",
            "availability",
            "vulnerability",
        }
        need(required <= rule_ids.keys(), "Missing cases " + str(sorted(required - rule_ids.keys())))
        for rule in required:
            row = status(c.get("/api/incidents/" + rule_ids[rule])).json()
            need(
                row["synthetic"] and row["evidence"] and {e["id"] for e in row["evidence"]} <= set(ids),
                "Evidence " + rule,
            )
        need(data(section="accounts")["states"][0]["data"]["exceeded"] == 1, "Age threshold")
        need(data(section="usb")["sessions"][0]["seconds"] == 22, "USB duration")
        need(data(section="protection")["states"][0]["data"]["protection"] == "enabled", "Status projection")
        for k in (
            "assets",
            "incidents",
            "systems",
            "accounts",
            "usb",
            "network",
            "protection",
            "integrity",
            "zabbix",
            "reports",
            "ot",
        ):
            need(bool(data(section=k)["events"]), "Dashboard query " + k)
        self.note(
            "sources",
            synthetic=True,
            asset=asset,
            sources=sources,
            event_ids=ids,
            rules=rule_ids,
            indexed=len(ids),
            duplicate=1,
            quarantine=1,
        )

    def load(self, c):
        """Bounded input rate for the minimal single-node profile. Synthetic only."""
        import statistics

        batch = 20
        n = 60
        label = "load-" + self.tag
        with self.feed(c, "json", "qa-out", "volume") as send:
            latency = []
            first = clock().isoformat()
            started = time.monotonic()
            for i in range(n):
                delay = started + i - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                t = clock().isoformat()
                rows = [
                    dict(
                        ts=t,
                        uid=self.tag + "-" + str(i * batch + j),
                        subject=label,
                        title="Контроль потока " + label,
                        message="Приёмка API SOC · " + str(i * batch + j),
                        synthetic=True,
                    )
                    for j in range(batch)
                ]
                begin = time.monotonic()
                result = send(rows)
                latency.append(time.monotonic() - begin)
                need(len(result) == batch and all(r.get("status") == "accepted" for r in result), "Load frame")
            elapsed = time.monotonic() - started
            submitted = clock().isoformat()
            duration = max(elapsed, n)
            self.note(
                "load",
                synthetic=True,
                subject=label,
                first=first,
                submitted=submitted,
                target_eps=batch,
                total=batch * n,
                seconds=round(elapsed, 3),
                accepted_eps=round(batch * n / duration, 2),
                median_http_ms=round(1000 * statistics.median(latency), 2),
                worst_http_ms=round(1000 * max(latency), 2),
            )
            params = dict(section="reports", asset="qa-out", source="json", synthetic=True, q=label)
            d = status(c.get("/api/dashboard", params=params)).json()
            need(d["counts"]["events"] == batch * n, "Volume dashboard")
            r = status(c.get("/api/export/event/csv", params=params))
            need(r.text.count(label) >= batch * n, "Volume export")
            self.note(
                "load-export",
                synthetic=True,
                bytes=len(r.content),
                rows=batch * n,
                sha256=sha256(r.content).hexdigest(),
            )

    def run(self, work):
        try:
            with self.client() as c:
                self.preflight(c)
                try:
                    for item in work:
                        getattr(self, item)(c)
                finally:
                    status(c.post("/api/logout"))
                status(c.get("/api/me"), 401)
                self.note("logout", after=401, completed=list(work))
        except Exception as exc:
            self.note("error", result="FAIL", error=type(exc).__name__)
            raise


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--lab-url", required=True)
    p.add_argument("--ca", type=Path, required=True)
    p.add_argument("--admin", required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("tests", nargs="+", choices=["rights", "sources", "load"])
    args = p.parse_args()
    lab = Lab(args.lab_url, args.ca, {"login": args.admin, "password": getpass("SOC > ")}, args.output)
    lab.run(args.tests)


if __name__ == "__main__":
    main()
