#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
a=/var/lib/soc/wetc/shared/default/merged.mg
b=/etc/soc/agent-media/default-xp-4.14.12.mg
cmp "$a" "$b"
s=$(sha256sum "$a" |cut -d' ' -f1)
test "$s" = 2b3a4ea671f5708e57c5a858c6ea686764f6477bbfa75cf4812952e5c3bb77ef
sha256sum "$a" "$b"
stat -c '%s %a %n' "$a" "$b"
echo 'Manager media pair matched'
