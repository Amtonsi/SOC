"""Exercise the transactional outbox. OpenSearch visibility is checked separately in verify_index."""

from unittest.mock import patch

from soc import indexer
from tests.portal import Portal


class Projection(Portal):
    def test_inventory_object_is_published_for_all_three_saved_object_patterns(self):
        obj = "Цех основной"
        aid = self.asset("item", object=obj)
        self.put("windows", 1, aid, eventid=1102, object="Неверный объект")
        docs = []
        with (
            patch.object(indexer, "client"),
            patch.object(indexer, "multi", side_effect=lambda _, d: docs.extend(d)),
        ):
            while indexer.publish():
                pass
            indexer.states()
        rows = [(idx, doc.get("object")) for idx, _, doc in docs if doc["asset"] == aid]
        self.assertEqual(len(rows), 3)
        self.assertTrue(all(v == obj for _, v in rows), rows)

    def test_non_numeric_telemetry_does_not_break_a_bulk_batch(self):
        inputs = [("65536", "9" * 30), ("²", "１６"), ("443", "82"), (0, 0), ("1.3", -1)]
        for i, (port, age) in enumerate(inputs):
            self.put("json", i, title="Строка " + str(i), dport=port, age_days=age)
        docs = []
        with (
            patch.object(indexer, "client"),
            patch.object(indexer, "multi", side_effect=lambda _, d: docs.extend(d)),
        ):
            while indexer.publish():
                pass
        items = sorted(
            [d for idx, k, d in docs if idx.startswith("soc-events-") and d["asset"] == self.primary],
            key=lambda d: d["title"],
        )
        self.assertEqual(len(items), len(inputs))
        self.assertEqual([(d["data"]["dport"], d["data"]["age_days"]) for d in items], inputs)
        self.assertEqual(
            [(d.get("dport"), d.get("age_days")) for d in items],
            [(None, None), (None, None), (443, 82), (0, 0), (None, None)],
        )
