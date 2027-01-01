"""Read-only accounting for a separate interrupted run, after the uninterrupted test is sealed."""
import json
import hashlib
import sys
from pathlib import Path

lab = Path(__file__).resolve().parent
host = lab / "private/soc59"
root = host / "duration-standard2h-interrupted-k1"
complete = host / "duration-standard2h"
bench = host / "bench"
sys.path.insert(0, str(bench))
from fieldkit import standard
from soc59guest import connect

payload = b"""
labels = names(sys.argv[1:])
assert len(labels) == 23
from soc import indexer
from soc.db import connect
from soc.settings import site
cfg = site()
assert cfg["profile"] == "standard" and cfg["expected_eps"] == 20
assert Path("/app/VERSION").read_text().strip() == "0.1.6"
with connect() as db:
    db.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
    db.execute("SET LOCAL statement_timeout = '60s'")
    assert db.execute(MISMATCH, (labels,)).fetchone()["n"] == 0
    out = {row["subject"]: summarize(row) for row in db.execute(SQL, (labels,)).fetchall()}
total = out.pop(None)
assert len(out) == 23
audit = []
with indexer.client() as client:
    for n, label in enumerate(labels):
        row = out[label]
        expected = 640 if n == 22 else 1200
        hits, documents = unpack_hits(search_one(client, label))
        assert row["received"] == row["indexed"] == row["raw"] == row["uids"] == expected
        assert hits == expected == len(documents) == len(set(documents))
        assert document_hash(documents) == row["id_sha256"]
        audit.append(dict(minute=n+1, subject=label, events=hits, id_sha256=row["id_sha256"]))
assert total["received"] == sum(x["events"] for x in audit) == 27040
print(json.dumps(dict(checked=dt.datetime.now(dt.UTC).isoformat(), rows=audit, total=total)))
"""


def get(file):
    return json.loads(file.read_bytes())


def main():
    previous = get(root / "run.json")
    retry = get(complete / "start.json")
    assert previous["state"] == "INTERRUPTED" and previous["synthetic"]
    assert previous["release_sha256"] == retry["release_sha256"] and previous["version"] == "0.1.6"
    assert get(complete / "result-after-reboot.json")["status"] == "PASS"
    rows = [json.loads(line) for line in (root / "minutes.jsonl").read_bytes().splitlines()]
    current = [json.loads(line)["subject"] for line in (complete / "minutes.jsonl").read_bytes().splitlines()]
    trial = get(root / "interrupted.json")
    assert trial["minute"] == 23 and trial["sent"] == 640 and trial["accepted"] == 620
    labels = standard.names([x["subject"] for x in rows] + [trial["subject"]])
    assert len(labels) == 23 and len(current) == 120 and set(labels).isdisjoint(current)
    src = (bench / "fieldkit/verify_flow.py").read_bytes()
    assert hashlib.sha256(src).hexdigest() == "0150c4281af97937da5e1fcf369ea9c900538ba11917673bf7fb8a5bb8236510"
    src = src[:src.index(b'if __name__ == "__main__":')] + payload
    with connect() as conn:
        assert standard.preflight(conn, "soc59", "https://10.77.40.59", 120) == previous["site"]
        cmd = standard.DC + " run --rm --no-deps -T setup python - " + " ".join(labels)
        check = json.loads(standard.execute(conn, cmd, data=src, timeout=180))
    assert check["total"]["received"] == 27040
    check.update(release=retry["release_sha256"], synthetic=True, disjoint=True, state="INTERRUPTED")
    target = root / "post-reboot-interruption.json"
    with target.open("x", encoding="utf8", newline="\n") as f:
        json.dump(check, f, indent=2)
    print("Separate interrupted run", len(labels), "groups,", check["total"]["received"], "matched IDs. No overlap.")


if __name__ == "__main__":
    main()
