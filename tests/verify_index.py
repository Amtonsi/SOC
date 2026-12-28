"""Read-only cross-check of the acceptance record directly against Wazuh Indexer."""

import json
import sys
from collections import Counter

from soc import indexer


def verify(report):
    summary = next(item for item in report if item["test"] == "sources")
    result = {}
    with indexer.client() as c:
        for index, documents, label in (
            ("soc-events-*", summary["event_ids"], "events"),
            ("soc-incidents-v1", list(summary["rules"].values()), "incidents"),
        ):
            body = {
                "size": len(documents),
                "_source": ["source", "rule", "synthetic", "asset", "object"],
                "query": {"ids": {"values": documents}},
            }
            response = indexer.expect(c.post("/" + index + "/_search", json=body))["hits"]["hits"]
            if {row["_id"] for row in response} != set(documents) or any(
                not row["_source"]["synthetic"] for row in response
            ):
                raise AssertionError("Mismatch in " + index)
            matched = [row["_source"] for row in response if row["_source"]["asset"] == summary["asset"]]
            if not matched or any(doc.get("object") != "Стенд приёмки" for doc in matched):
                raise AssertionError("Inventory projection in " + index)
            result[label] = dict(
                total=len(response),
                object_bound=len(matched),
                counts=Counter(row["_source"].get("rule") or row["_source"]["source"] for row in response),
            )
    return result


if __name__ == "__main__":
    print(json.dumps(verify(json.load(sys.stdin)), sort_keys=True))
