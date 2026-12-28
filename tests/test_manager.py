"""Exercise Wazuh role verification with a deterministic in-memory HTTP transport."""

import unittest
from unittest.mock import patch

import httpx

from soc import setup


class ManagerAccess(unittest.TestCase):
    def setUp(self):
        self.seen = []
        self.rejected_once = False
        self.elevated = False
        self.refreshes = 0
        self.permanent = False

    def api(self, login="soc-reader", secret="agentreader"):
        if login == "soc-reader":
            self.refreshes += 1

        def reply(req):
            path = req.url.path
            self.seen.append((login, req.method, path))
            if login == "soc-reader":
                if self.permanent or not self.rejected_once:
                    self.rejected_once = True
                    return httpx.Response(401)
                if path in ("/security/users", "/manager/configuration"):
                    return httpx.Response(200 if self.elevated else 403)
            rows = {
                "/security/users": [
                    {"id": 1, "username": "wazuh"},
                    {"id": 100, "username": "soc-reader", "roles": [22]},
                ],
                "/security/roles": [
                    {"id": 22, "name": "agents_readonly"},
                    {"id": 33, "name": "soc_inventory_reader", "policies": [44]},
                ],
                "/security/policies": [
                    {
                        "id": 44,
                        "name": "syscollector_read_syscollector",
                        "policy": {"actions": ["syscollector:read"]},
                    }
                ],
            }
            return httpx.Response(200, json={"data": {"affected_items": rows.get(path, [])}})

        return httpx.Client(base_url="https://manager.example.test", transport=httpx.MockTransport(reply))

    def test_new_reader_reauthenticates_after_grant_without_replaying_the_write(self):
        with patch.object(setup.wazuh, "api", self.api), patch.object(setup.time, "sleep"):
            setup.manager()
        self.assertEqual(self.refreshes, 2)
        self.assertEqual(
            [x for x in self.seen if x[1] != "GET"], [("wazuh-wui", "POST", "/security/users/100/roles")]
        )
        self.assertEqual(
            [x[2] for x in self.seen if x[0] == "soc-reader"][-4:],
            ["/agents", "/syscollector/000/packages", "/security/users", "/manager/configuration"],
        )

    def test_repeated_authentication_error_does_not_publish_the_service(self):
        self.permanent = True
        with patch.object(setup.wazuh, "api", self.api), patch.object(setup.time, "sleep") as delay:
            with self.assertRaises(httpx.HTTPStatusError):
                setup.manager()
        self.assertEqual(self.refreshes, 4)
        self.assertEqual(delay.call_count, 3)
        self.assertEqual(sum(method == "POST" for _, method, _ in self.seen), 1)

    def test_excess_permission_still_fails_closed(self):
        self.elevated = True
        self.rejected_once = True
        with patch.object(setup.wazuh, "api", self.api), patch.object(setup.time, "sleep"):
            with self.assertRaises(ValueError):
                setup.manager()
        self.assertEqual(self.refreshes, 1)
