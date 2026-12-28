"""Run inside setup, with the test scripts mounted read only. Expects a load-test subject."""

import json
import re
import sys
import time

from soc import indexer
from soc.db import connect


def measure(subject, n=1200):
    if not re.fullmatch("load-[a-f0-9]{10}", subject):
        raise ValueError("Generated load label required")
    deadline = time.monotonic() + 120
    with connect() as db, indexer.client() as c:
        while True:
            row = db.execute(
                """SELECT count(*) AS received,count(indexed) AS indexed,
                 round(extract(epoch FROM max(indexed)-min(received))::numeric,3) AS elapsed_s,
                 percentile_cont(ARRAY[.50,.95,.99,1.0]) WITHIN GROUP
                 (ORDER BY extract(epoch FROM indexed-received)*1000) AS latency_ms
                 FROM event WHERE synthetic AND asset='qa-out' AND source='json' AND subject=%s""",
                (subject,),
            ).fetchone()
            db.commit()
            value = indexer.expect(
                c.post(
                    "/soc-events-*/_count",
                    json={
                        "query": {
                            "bool": {
                                "filter": [
                                    {"term": {"subject": subject}},
                                    {"term": {"synthetic": True}},
                                    {"term": {"asset": "qa-out"}},
                                    {"term": {"source": "json"}},
                                ]
                            }
                        }
                    },
                )
            )
            if row["received"] == row["indexed"] == value["count"] == n:
                break
            if time.monotonic() > deadline:
                raise AssertionError("Indexed count failed")
            time.sleep(1)
    secs = float(row["elapsed_s"])
    return dict(
        subject=subject,
        received=n,
        found=value["count"],
        seconds=secs,
        end_to_end_eps=round(n / secs, 2),
        ack_ms=dict(zip(["p50", "p95", "p99", "max"], [round(x, 2) for x in row["latency_ms"]])),
    )


if __name__ == "__main__":
    print(json.dumps(measure(sys.argv[1])))
