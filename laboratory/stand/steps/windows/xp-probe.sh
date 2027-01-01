#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
d=$(dc ps -q wazuh.manager)
p=$(docker inspect -f '{{.State.Pid}}' "$d")
date -u -Iseconds
nsenter -t "$p" -n ss -ntip state established '( sport = :1514 and dst 10.77.40.146 )' | awk '{for(i=1;i<=NF;i++)if($i ~ /^bytes_(sent|received):/)print $i}'
