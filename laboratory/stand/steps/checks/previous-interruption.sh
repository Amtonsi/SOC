#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

test "$(hostname)" = soc59
sq <<'SQL'
BEGIN READ ONLY;
SET LOCAL statement_timeout = '5s';
WITH captured AS (
 SELECT e.id, e.indexed, r.event_id, (r.payload->>'uid') AS uid
 FROM event e LEFT JOIN raw_event r ON r.event_id=e.id
 WHERE e.synthetic AND e.asset='qa-out' AND e.source='json' AND e.subject='load-93b697b811'
)
SELECT 'prior_interrupted_batch', COUNT(*), COUNT(indexed), COUNT(event_id), COUNT(DISTINCT uid),
COUNT(*) FILTER(WHERE uid IN (SELECT '93b697b811-' || n FROM generate_series(0,619)n)),
COUNT(*) FILTER(WHERE uid IN (SELECT '93b697b811-' || n FROM generate_series(620,639)n)) FROM captured;
ROLLBACK;
SQL
