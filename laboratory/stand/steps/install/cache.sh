#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
python3 -I -B fieldkit/offline_cache.py server verify
python3 -I -B fieldkit/offline_cache.py server apply
systemctl show -p Result -p ExecMainStatus dnf-makecache
systemctl is-active dnf-makecache.timer
test -z "$(systemctl --failed --no-legend)"
