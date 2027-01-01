#!/usr/bin/env bash
set -euo pipefail
cd /opt/soc
export PYTHONDONTWRITEBYTECODE=1
test "$(cat VERSION)" = 0.1.6
test -z "$(ip -4 route show default; ip -6 route show default)"
test "$(getenforce)" = Enforcing
dc(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f /etc/soc/networks.json "$@"; }
sq(){ dc exec -T db psql -v ON_ERROR_STOP=1 -U pgmaint -d soc -X -At "$@"; }
umask 077
test "$(hostname)" = soc52
test "$(ip -4 -o addr show dev ens160 | awk '{print $4}')" = '10.77.40.52/24'
test -f /root/lab.json && test -f /root/lab.keys
test -n "$(grep -F '10.77.40.52' /root/lab.json)"
test "$(dc ps --status running -q | wc -l)" = 11
test "$(sha256sum ../SOC-0.1.6.tar.gz|awk '{print $1}')" = a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3
sha256sum -c --quiet SHA256SUMS
dir=/root/soc-qa-016
install -d -m0700 "$dir"
ids(){ dc ps --format '{{.Service}} {{.ID}}'|sort; }
ids > "$dir/ids-before"
./install.sh --config /root/lab.json --assets /root/assets-test.json --secrets-file /root/lab.keys --media /opt/offline --yes >"$dir/repeat.log" 2>&1
grep -F 'Установка уже выполнена' "$dir/repeat.log"
ids > "$dir/ids-after"
cmp "$dir/ids-before" "$dir/ids-after"
echo 'All 11 IDs preserved'
./healthcheck.sh --wait 180 | tail -4
