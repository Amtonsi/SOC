#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
cd /opt/soc
overlay=/etc/soc/networks.json
localdir=/root/soc-qa-016/asa
test -d /root/soc-qa-016 && test -e "$overlay"
extra(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f "$overlay" -f "$localdir/listen.json" "$@"; }
labtag(){ nft list table inet soc016_asa ; }
verify_only(){ d=$(dc ps -q receiver); docker inspect --format '{{.State.Running}} {{json .NetworkSettings.Ports}}' "$d"; }
test -s "$localdir/base"
labtag
dc up -d --no-deps receiver
sleep 8
verify_only
if verify_only|grep -q '10.77.40.20';then exit 1;fi
verify_only|grep -q '10.77.40.52'
ip addr del 10.77.40.20/32 dev ens160
nft delete table inet soc016_asa
test "$(ip -4 -o addr show dev ens160 | awk '{print $4}')" = '10.77.40.52/24'
! nft list table inet soc016_asa >/dev/null 2>&1
sha256sum -c "$localdir/before"
dc ps --format '{{.Service}} {{.ID}}' | sort > "$localdir/out"
cmp <(grep -v '^receiver ' "$localdir/base") <(grep -v '^receiver ' "$localdir/out")
./healthcheck.sh --wait 125|tail -3
echo 'Temporary lab listener removed. Site file and 10 other containers retained.'
