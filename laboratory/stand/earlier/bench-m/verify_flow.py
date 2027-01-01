"""Inside the pinned setup container. Read only the requested synthetic QA series."""

import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

SQL = r"""
SELECT e.subject, count(*) AS received, count(e.indexed) AS indexed,
       count(r.event_id) AS raw,
       count(DISTINCT r.payload->>'uid') FILTER (
           WHERE r.payload->>'uid' ~ ('^'||right(e.subject,10)||'-(0|[1-9][0-9]{0,2}|1[01][0-9]{2})$')
           AND r.payload->'synthetic'='true'::jsonb AND r.payload->>'subject'=e.subject
           AND r.transport='api') AS uids,
       count(*) FILTER (WHERE e.indexed<e.received) AS negative,
       percentile_cont(ARRAY[.50,.95,.99,1.0]) WITHIN GROUP (
           ORDER BY extract(epoch FROM e.indexed-e.received)*1000) AS latency,
       min(e.received) AS started, max(e.indexed) AS finished,
       encode(sha256(convert_to(string_agg(e.id::text,E'\n' ORDER BY e.id),'UTF8')), 'hex') AS id_sha256
FROM event e LEFT JOIN raw_event r ON r.event_id=e.id
WHERE e.subject=ANY(%s::text[]) AND e.synthetic AND e.source='json' AND e.asset='qa-out'
GROUP BY GROUPING SETS ((e.subject),())
"""
MISMATCH = """SELECT count(*) AS n FROM event WHERE subject=ANY(%s::text[])
AND NOT (synthetic AND source='json' AND asset='qa-out')"""


def names(subjects):
    if (
        not isinstance(subjects, list)
        or not 1 <= len(subjects) <= 360
        or not all(
            isinstance(v, str) and re.fullmatch("load-[0-9a-f]{10}", v)
            for v in subjects
        )
        or len(set(subjects)) != len(subjects)
    ):
        raise ValueError("Supply distinct generated test labels")
    return subjects


def document_hash(ids):
    if not all(
        re.fullmatch("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", v) for v in ids
    ):
        raise ValueError("Invalid event identifier")
    return hashlib.sha256("\n".join(sorted(ids)).encode("ascii")).hexdigest()


def unpack_hits(value):
    shards = value["_shards"]
    page = value["hits"]
    if (
        value["timed_out"] is not False
        or shards["failed"] != 0
        or shards["total"] <= 0
        or shards["successful"] != shards["total"]
        or page["total"]["relation"] != "eq"
    ):
        raise ValueError("Partial search")
    return page["total"]["value"], [item["_id"] for item in page["hits"]]


def verify_one(row, value):
    count, ids = unpack_hits(value)
    h = document_hash(ids)
    ok = (
        row["received"]
        == row["indexed"]
        == row["raw"]
        == row["uids"]
        == count
        == len(ids)
        == len(set(ids))
        == 1200
        and row["negative"] == 0
        and h == row["id_sha256"]
    )
    return {**row, "found": count, "index_id_sha256": h, "ok": ok}


def summarize(row):
    for key in ("started", "finished"):
        if row[key] is not None:
            row[key] = row[key].isoformat()
    times = row.pop("latency")
    row["ack_ms"] = (
        dict(
            zip(("p50", "p95", "p99", "max"), [round(v, 3) for v in times], strict=True)
        )
        if times
        else None
    )
    return row


def search_one(c, subject):
    from soc import indexer

    request = {
        "size": 1200,
        "_source": False,
        "sort": ["_doc"],
        "track_total_hits": True,
        "query": {
            "bool": {
                "filter": [
                    {"term": {"subject": subject}},
                    {"term": {"source": "json"}},
                    {"term": {"synthetic": True}},
                    {"term": {"asset": "qa-out"}},
                ]
            }
        },
    }
    return indexer.expect(c.post("/soc-events-*/_search", json=request))


def measure(subjects):
    from soc import indexer
    from soc.db import connect
    from soc.settings import site

    subjects = names(subjects)
    cfg = site()
    if (
        cfg["profile"] != "standard"
        or cfg["expected_eps"] != 20
        or Path("/app/VERSION").read_text().strip() != "0.1.6"
    ):
        raise ValueError("Expected a dedicated standard 0.1.6 host at 20 EPS")
    start = dt.datetime.now(dt.UTC)
    with connect() as db:
        db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        db.execute("SET LOCAL statement_timeout = '120s'")
        other = db.execute(MISMATCH, (subjects,)).fetchone()["n"]
        rows = {
            item["subject"]: summarize(item)
            for item in db.execute(SQL, (subjects,)).fetchall()
        }
    total = rows.pop(None)
    summary = []
    with indexer.client() as c:
        for label in subjects:
            row = rows.get(
                label,
                {
                    "subject": label,
                    "received": 0,
                    "indexed": 0,
                    "raw": 0,
                    "uids": 0,
                    "negative": 0,
                    "id_sha256": None,
                },
            )
            summary.append(verify_one(row, search_one(c, label)))
    ok = bool(
        all(i["ok"] for i in summary)
        and not other
        and total["received"] == len(subjects) * 1200
    )
    return {
        "status": "PASS" if ok else "FAIL",
        "started": start.isoformat(),
        "finished": dt.datetime.now(dt.UTC).isoformat(),
        "outside_scope": other,
        "total": total,
        "series": summary,
    }


if __name__ == "__main__":
    print(json.dumps(measure(sys.argv[1:]), separators=(",", ":")))
