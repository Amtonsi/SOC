#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
date -u -Iseconds
dc exec -T worker python -B - <<'PY'
from soc import netbios
from soc.db import connect
import json
with connect()as db:
    agents=("arm-001","arm-002")
    found=db.execute("""SELECT a.id, a.agent, a.os, b.family, b.platform, a.created, (i.netbios IS NULL) AS empty FROM asset a
      JOIN device_binding b ON a.id=b.asset LEFT JOIN asset_netbios i ON i.asset=a.id
      WHERE a.id IN ('arm-001','arm-002') AND a.enabled AND NOT b.synthetic ORDER BY a.id""").fetchall()
    assert tuple(x["id"] for x in found)==agents and all(x["empty"]and x["os"]=="CentOS Stream 10" for x in found)
    excluded={r['id'] for r in netbios.candidates(db)}
    assert not excluded.intersection(agents)
    print(json.dumps({"rows":found,"both_excluded":True},default=str))
PY
