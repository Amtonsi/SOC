#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }

if [[ ! ${1:-} =~ ^[0-9:T.Z+-]+$ ]]; then echo 'UTC cutoff is required' >&2; exit 2;fi
sq -v start="$1" <<'SQL'
BEGIN READ ONLY;
SELECT coalesce(json_agg(t),'[]'::json)::text FROM (select id,kind,data->>'device_id' device,data->>'reason' reason,data->'drives' drives,data->>'serial' serial,data->>'model' model,ts,received,indexed,quality,synthetic from event where asset='arm-003' and source='usb' and received>=:'start' order by ts,received) as t;
ROLLBACK;
SQL
