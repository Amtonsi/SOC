"""Real TLS on loopback inside the temporary, internal Docker network. All records are fixtures."""

import json
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from unittest.mock import patch

from soc.db import connect
from soc.settings import site
from soc.worker import notices
from tests.portal import Portal


class Notifications(Portal):
    def setUp(self):
        super().setUp()
        self.calls = []
        log = self.calls

        class Channel(BaseHTTPRequestHandler):
            def do_POST(self):
                request = json.loads(self.rfile.read(int(self.headers["content-length"])))
                log.append((self.path, self.headers["Idempotency-Key"], request))
                self.send_response(307 if len(log) == 1 else 204)
                if len(log) == 1:
                    self.send_header("Location", "/unexpected")
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), Channel)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain("/run/keys/qa.crt", "/run/keys/qa.key")
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        Thread(target=srv.serve_forever, daemon=True).start()
        self.channel = dict(
            type="webhook", url="https://127.0.0.1:" + str(srv.server_port) + "/test", priority=2
        )
        self.enterContext(patch("soc.worker.CA", "/run/keys/qa.crt"))
        self.enterContext(patch.dict(site(), notifications=[self.channel]))

    def now(self):
        with connect() as db:
            db.execute(
                "UPDATE notice SET next_at=now()-interval '5 seconds' WHERE channel=%s", (self.channel["url"],)
            )

    def test_priority_change_retry_privacy_and_synthetic_exclusion(self):
        self.put("windows", 0, eventid=1102)
        self.assertFalse(notices()["sent"])
        self.assertFalse(self.calls)
        eid = self.send("json", [dict(title="Внутренний текст", ts=self.time(1))], synthetic=False)[0]["id"]
        body = dict(event_id=eid, reason="Конфиденциальная запись", title="Внеплановая проверка", priority=2)
        case = self.check(self.c.post("/api/incidents", json=body), 201)["id"]
        self.assertEqual(notices()["sent"], 0)
        self.assertEqual(len(self.calls), 1)
        path, token, info = self.calls[0]
        self.assertEqual(path, "/test")
        self.assertEqual(token, case)
        self.assertEqual(info, dict(incident=case, priority="2", site="main", status="new", rule="manual"))
        self.assertEqual(notices()["sent"], 0)
        self.assertEqual(len(self.calls), 1)
        self.channel.update(priority=1)
        self.now()
        self.assertEqual(notices()["sent"], 0)
        self.assertEqual(len(self.calls), 1)
        self.channel.update(priority=2)
        self.now()
        self.assertEqual(notices()["sent"], 1)
        self.assertEqual(self.calls, [self.calls[0]] * 2)
        self.assertEqual(notices()["sent"], 0)
        self.assertEqual(len(self.calls), 2)
