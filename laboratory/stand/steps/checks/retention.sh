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
dc run --rm --no-deps -T -v "$PWD/tests:/app/tests:ro,z" setup python -B -m tests.index_retention
sysctl net.core.rmem_max
