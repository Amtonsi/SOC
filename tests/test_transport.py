"""Only fabricated frames on the isolated test database and a disposable SQLite queue."""

import base64
import hashlib
import json
import tempfile
from pathlib import Path

from soc.db import connect
from soc.receiver import Server, deliver
from soc.settings import utc
from soc.spool import Spool
from tests.portal import Portal


class Receiver(Portal):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "queue"
        self.q = Spool(self.path, 1, 4)
        self.addCleanup(self.q.close)
        self.server = Server(self.q)
        self.route = dict(asset=self.primary, source="json", transport="tls", relay="192.0.2.5", synthetic=True)

    def relay(self, ident, payload, ip="192.0.2.5"):
        frame = dict(id=ident, device=ip, at=utc().isoformat(), b64=base64.b64encode(payload).decode())
        return self.server.add(b"SOC1 " + json.dumps(frame).encode(), self.route, "192.0.2.10", "tls", False)

    def test_durable_reject_does_not_pin_relay_or_persist_private_payload(self):
        refused = b'{"secret":"rejected-test-value"}'
        self.assertEqual(self.relay("a" * 32, refused), "a" * 32)
        self.assertEqual(self.relay("b" * 32, b"\xff"), "b" * 32)
        self.assertEqual(self.relay("c" * 32, b'{"message":"normal"}'), "c" * 32)
        self.q.close()
        q = Spool(self.path, 1, 4)
        self.addCleanup(q.close)
        rows = q.peek(10)
        self.assertEqual(len(rows), 3)
        self.assertNotIn("rejected-test-value", str(rows))
        self.assertEqual(deliver(rows), 0)
        with connect() as db:
            rejects = db.execute("SELECT digest FROM quarantine WHERE asset=%s", (self.primary,)).fetchall()
        self.assertEqual(
            {r["digest"] for r in rejects}, {hashlib.sha256(x).hexdigest() for x in (refused, b"\xff")}
        )
        self.assertEqual(len(self.dashboard(source="json")["events"]), 1)
        self.assertFalse(self.dashboard(source="json", synthetic="false")["events"])

    def test_backpressure_rejects_invalid_envelopes_without_ack_and_supports_redelivery(self):
        self.assertIsNone(self.relay("d" * 32, b"other", "192.0.2.11"))
        self.assertIsNone(self.relay("z" * 32, b"bad-id"))
        self.assertEqual(self.q.stats()["depth"], 0)
        for s in "3456":
            self.assertEqual(self.relay(s * 32, b"fixture"), s * 32)
        self.assertIsNone(self.relay("7" * 32, b"pending"))
        self.assertEqual(self.q.stats()["dropped"], 0)
        self.assertFalse(self.q.add({"too": "many"}))
        self.assertEqual(self.q.stats()["dropped"], 1)
        rows = self.q.peek(4)
        deliver(rows)
        deliver(rows)
        self.q.ack(rows[-1][0])
        self.assertEqual(self.relay("7" * 32, b"pending"), "7" * 32)
        self.assertEqual(len(self.dashboard(source="json")["events"]), 4)

    def test_cyrillic_and_framing(self):
        import asyncio

        from soc.receiver import frame

        async def decode():
            reader = asyncio.StreamReader()
            reader.feed_data(b"5 ab\ncdnext\n0 ")
            self.assertEqual(await frame(reader), b"ab\ncd")
            self.assertEqual(await frame(reader), b"next")
            with self.assertRaises(ValueError):
                await frame(reader)

        asyncio.run(decode())
        route = dict(asset=self.primary, source="json", transport="tcp", encoding="cp1251", synthetic=True)
        for enc in ("utf8", "cp1251"):
            self.assertTrue(self.server.add("Оператор".encode(enc), route, "192.0.2.10", "tcp", True))
        deliver(self.q.peek(5))
        self.assertEqual([r["title"] for r in self.dashboard(source="json")["events"]], ["Оператор"] * 2)

    def test_authenticated_route_is_authoritative_for_synthetic_class(self):
        body = b' {"message":"text","synthetic":false}'
        self.assertTrue(self.relay("8" * 32, body))
        deliver(self.q.peek())
        self.assertFalse(self.dashboard(source="json")["events"])
        self.assertFalse(self.dashboard(source="json", synthetic="false")["events"])
