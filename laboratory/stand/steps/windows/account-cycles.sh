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

if [ "$#" -ne 1 ] || ! [[ "$1" =~ ^arm-[0-9]{3,8}$ ]]; then
  echo 'Usage: bash account-cycles.sh arm-004' >&2
  exit 2
fi
dc exec -T worker python -I -B - "$1" <<'PY'
import json
import sys
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from soc.db import connect
with connect() as db:
    db.execute("SET TRANSACTION READ ONLY")
    rows=db.execute("""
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
    """,(sys.argv[1],)).fetchall()
valid=len(rows)==2 and all(
    r["has_run"] and r["details"]==r["emitted"]==r["expected"]==r["identities"] and
    r["details"]>0 and r["complete"]==r["summaries"]==1 and r["ok"]==r["indexed"]==r["details"]+1
    for r in rows
)
print(json.dumps({"reports":rows,"verified":valid},default=str))
if not valid:
    sys.exit("Two complete indexed reports required")
PY
