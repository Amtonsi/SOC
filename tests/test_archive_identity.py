"""An archive ID can be shared by distinct Wazuh rows, including in the same millisecond."""

import json
from uuid import uuid4

from soc.db import canonical, connect, sha
from soc.settings import utc
from soc.wazuh import archive_record
from tests.portal import Portal


class ArchiveIdentity(Portal):
    def test_wazuh_shared_id_preserves_distinct_rows_and_rejects_replay(self):
        tag = str(uuid4())
        base = dict(id=tag, timestamp=utc().isoformat(), agent={"id": "90101"}, location="journald")
        items = [
            {**base, "full_log": text}
            for text in (
                "systemd-logind: New session for test user",
                "sshd: Accepted publickey for test from 192.0.2.1",
                "systemd-logind: Closed session for test user",
            )
        ]
        ids = {"90101": self.primary}
        with connect() as db:

            def send(row, *, pretty=False):
                data = json.dumps(row, indent=2 if pretty else None, sort_keys=pretty)
                return archive_record(db, data.encode(), ids, xp=set())

            for row in items:
                self.assertEqual(send(row), "accepted")
                self.assertEqual(send(row, pretty=True), "duplicate")
            matches = db.execute(
                """SELECT id, kind, raw_event.digest
                   FROM event JOIN raw_event ON event_id=id
                   WHERE asset=%s AND payload->>'id'=%s""",
                (self.primary, tag),
            ).fetchall()
            self.assertCountEqual([m["kind"] for m in matches], ["linux.log", "auth.success", "linux.log"])
            self.assertEqual({m["digest"] for m in matches}, {sha(canonical(item)) for item in items})
            # Simulate the old per-agent fingerprint without changing stored evidence.
            legacy = sha(canonical([self.primary, "linux", tag, False]))
            db.execute("UPDATE event SET fingerprint=%s WHERE id=%s", (legacy, matches[0]["id"]))
            for row in items:
                self.assertEqual(send(row), "duplicate")
            more = {**base, "full_log": "systemd-logind: User exited"}
            self.assertEqual(send(more), "accepted")
            self.assertEqual(send(more), "duplicate")
            db.rollback()
