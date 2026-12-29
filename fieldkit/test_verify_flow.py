"""Keep delivery counts independent from per-record identity checks."""

import unittest

from fieldkit.verify_flow import document_hash, names, unpack_hits, verify_one


class Evidence(unittest.TestCase):
    def test_labels_are_distinct_and_bounded(self):
        inputs = ["load-7968bb0123", "load-bdbf0123af"]
        self.assertEqual(names(inputs), inputs)
        for invalid in (
            [],
            ["ordinary user"],
            inputs * 2,
            [f"load-{n:010x}" for n in range(361)],
            inputs[0],
        ):
            with self.assertRaises(ValueError):
                names(invalid)

    @staticmethod
    def reply(ids):
        return {
            "timed_out": False,
            "_shards": {"total": 1, "successful": 1, "failed": 0},
            "hits": {
                "total": {"relation": "eq", "value": len(ids)},
                "hits": [{"_id": v} for v in ids],
            },
        }

    def test_ids_are_compared_even_when_counts_match(self):
        ids = [f"00000000-1111-2222-3333-{i:012x}" for i in range(1200)]
        sql = {
            "subject": "load-7968bb0123",
            "received": 1200,
            "indexed": 1200,
            "raw": 1200,
            "uids": 1200,
            "id_sha256": document_hash(ids),
            "negative": 0,
        }
        self.assertTrue(verify_one(sql, self.reply(ids[::-1]))["ok"])
        self.assertFalse(verify_one(sql, self.reply(ids[1:] + [ids[-1]]))["ok"])
        self.assertFalse(verify_one(sql, self.reply(ids[:-1]))["ok"])
        for k in ("raw", "uids", "indexed", "negative"):
            self.assertFalse(verify_one({**sql, k: 2}, self.reply(ids))["ok"])

    def test_partial_search_is_not_confirmed(self):
        for key, val in (
            ("timed_out", True),
            ("_shards", {"failed": 1}),
            ("hits", {"total": {"relation": "gte", "value": 500}, "hits": []}),
        ):
            with self.assertRaises(ValueError):
                unpack_hits({**self.reply([]), key: val})
