#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc || exit 3
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6 || exit 3
v4=$(ip -4 route show default) || exit 3
v6=$(ip -6 route show default) || exit 3
test -z "$v4" && test -z "$v6" || exit 3
test "$(getenforce)" = Enforcing || exit 3
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }


# Exercise the aggregate on in-memory SQL fixtures. No rows are inserted or changed.
dc exec -T worker python -I -B - <<'PY'
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from soc.db import connect
def validate(rows):
    valid=len(rows)==2 and all(
        r["has_run"] and r["details"]==r["emitted"]==r["expected"]==r["identities"] and
        r["details"]>0 and r["complete"]==r["summaries"]==1 and r["ok"]==r["indexed"]==r["details"]+1
        for r in rows
    )
    return valid
query="""
    WITH event AS (
        SELECT * FROM jsonb_to_recordset(%s::jsonb)
            AS x (asset text, synthetic boolean, kind text, data jsonb, quality text, received int, indexed int)
    )
        SELECT count(*) FILTER (WHERE kind='password.user') AS details,
               count(DISTINCT data->>'sid') FILTER (
                   WHERE kind='password.user' AND data->>'sid' ~ '^S-[0-9]+(-[0-9]+){2,}$'
               ) AS identities,
               count(*) FILTER (WHERE kind='password.summary') AS summaries,
               max((data->>'emitted_user_count')::integer) FILTER (WHERE kind='password.summary') AS emitted,
               max((data->>'expected_user_count')::integer) FILTER (WHERE kind='password.summary') AS expected,
               count(*) FILTER (WHERE kind='password.summary' AND data->>'collection_status'='ok'
                   AND data->>'policy_read_status'='ok' AND data->>'enumeration_complete'='true'
                   AND data->>'identity_complete'='true') AS complete,
               count(indexed) AS indexed, count(*) FILTER (WHERE quality='ok') AS ok,
               min(received) AS first, max(received) AS last, max(indexed) AS last_index,
               bool_and(coalesce(data->>'run_id','') ~ '[^[:space:]]') AS has_run
        FROM event
        WHERE asset=%s AND NOT synthetic AND kind IN ('password.user','password.summary')
        GROUP BY data->>'run_id' ORDER BY min(received) DESC, data->>'run_id' LIMIT 2
"""
def sample(case):
    for i in (1,2):
        rid="run-"+str(i) if case!="spaces" or i==1 else "  \t "
        base=dict(asset='arm-000',synthetic=False,received=i,indexed=i,quality='ok')
        for j in (1,2):
            sid='S-1-5-21-'+str(j)
            if i==2 and j==2:
                if case=="empty":sid=""
                if case=="invalid":sid="invalid"
                if case=="duplicate":sid='S-1-5-21-1'
                if case=="missing":continue
            yield dict(base,kind="password.user",data=dict(sid=sid,run_id=rid))
        summary=dict(run_id=rid,emitted_user_count=2,expected_user_count=2,collection_status='ok',
                     policy_read_status='ok',enumeration_complete=True,identity_complete=True)
        if i==2:
            if case=="missing-summary":continue
            if case=="unindexed":base.update(indexed=None)
            if case=="quality":base.update(quality='partial')
            if case=="policy":summary.update(policy_read_status="partial")
            if case=="synthetic":base.update(synthetic=True)
            if case=="wrong-count":summary.update(expected_user_count=3)
            if case=="extra-summary":yield dict(base,kind="password.summary",data=summary)
        yield dict(base,kind="password.summary",data=summary)
cases="valid spaces empty invalid duplicate missing missing-summary unindexed quality policy synthetic wrong-count extra-summary".split()
with connect() as db:
    db.execute("SET TRANSACTION READ ONLY")
    for case in cases:
        rows=db.execute(query,(json.dumps(list(sample(case))),'arm-000')).fetchall()
        if validate(rows)!=(case=='valid'):
            raise RuntimeError(case)
print("Verified synthetic reports", len(cases), "rejected",len(cases)-1)
PY
