"""Test harness uses the public REST endpoints and generated per-run credentials."""

import asyncio
import unittest
from contextlib import AbstractContextManager
from datetime import datetime, timedelta, timezone
from secrets import token_hex

import httpx

from soc.api import app
from soc.settings import key, site


class Session(AbstractContextManager):
    """Keep cookies and a single ASGI event loop for each test identity."""

    def __init__(self):
        self.loop = asyncio.Runner()
        self.session = httpx.AsyncClient(
            base_url="https://soc.example.test",
            transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        )
        self.headers = self.session.headers
        self.cookies = self.session.cookies

    def request(self, method, url, **kwargs):
        return self.loop.run(self.session.request(method, url, **kwargs))

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self.request("POST", url, **kwargs)

    def patch(self, url, **kwargs):
        return self.request("PATCH", url, **kwargs)

    def delete(self, url, **kwargs):
        return self.request("DELETE", url, **kwargs)

    def close(self):
        if not self.session.is_closed:
            self.loop.run(self.session.aclose())
            self.loop.close()

    def __exit__(self, *exc):
        self.close()


def client():
    return Session()


def login(c, username=None, password=None):
    result = c.post(
        "/api/login", json={"login": username or site()["admin"], "password": password or key("portal")}
    )
    if result.status_code != 200:
        raise AssertionError("Login HTTP " + str(result.status_code))
    c.headers.update({"X-CSRF-Token": result.json()["csrf"]})


class Portal(unittest.TestCase):
    def setUp(self):
        self.c = client()
        self.addCleanup(self.c.close)
        login(self.c)
        self.start = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=75)
        self.uid = token_hex(5)
        self.feeds = {}
        self.primary = self.asset("a", zone="OT")

    def check(self, r, code=200):
        self.assertEqual(r.status_code, code, str(r.url))
        return r.json()

    def asset(self, name, *, site="main", zone="IT", **kwargs):
        aid = name + "-" + self.uid
        data = dict(id=aid, name="Стенд " + aid, segment="Входная сеть", zone=zone, site=site, **kwargs)
        return self.check(self.c.post("/api/assets", json=data))["id"]

    def time(self, t):
        return (self.start + timedelta(seconds=t)).isoformat()

    def send(self, source, records, aid=None, *, synthetic=True):
        aid = aid or self.primary
        k = (aid, source, synthetic)
        if k not in self.feeds:
            label = "fixture-" + token_hex(10)
            data = dict(label=label, days=1, asset=aid, source=source, synthetic=synthetic)
            self.feeds[k] = self.check(self.c.post("/api/admin/feeds", json=data))["token"]
        r = self.c.post(
            "/api/v1/events", headers={"Authorization": "Bearer " + self.feeds[k]}, json={"records": records}
        )
        return self.check(r)["results"]

    def put(self, source, t, aid=None, **fields):
        result = self.send(source, [dict(ts=self.time(t), **fields)], aid)[0]
        self.assertEqual(result["status"], "accepted", result)
        return result["id"]

    def dashboard(self, **filters):
        args = dict(asset=self.primary, synthetic="true", limit=200)
        args.update(filters)
        return self.check(self.c.get("/api/dashboard", params=args))

    def cases(self, rule, **filters):
        return self.dashboard(section="incidents", rule=rule, **filters)["incidents"]

    def detail(self, row):
        return self.check(self.c.get("/api/incidents/" + row["id"]))
