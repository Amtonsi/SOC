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
test "$(hostname)" = soc49
test "$(docker ps -q|wc -l)" = 11
test "$(readlink -f /opt/soc)" = /opt/soc
echo "a20f87150eb1e35ad59a0c8ef2109aba526dbfbed1064f1b23f2acaa85e1dce3  /opt/soc-016-a20f87150eb1/SOC-0.1.6.tar.gz"|sha256sum -c -
sha256sum -c --quiet SHA256SUMS
test "$(df -Pm /var/backups |awk 'NR==2 {print $4}')" -gt 8192
./healthcheck.sh --wait 180|tail -2
dir=/root/soc-qa-016
install -d -m0700 "$dir"
ids(){ dc ps --format '{{.Service}} {{.ID}}'|sort; }
test ! -e "$dir/final-49-backup.log"
./backup.sh > "$dir/final-49-backup.log" 2>&1
grep '^Резервная копия' "$dir/final-49-backup.log"
read -r sha file < <(awk '/^Резервная копия /{print $NF, $3}' "$dir/final-49-backup.log")
test -f "$file"
test "$(dirname "$file")" = /var/backups/soc
(cd /var/backups/soc;sha256sum -c "$file.sha256")
for f in "$file" "$file.sha256";do
test "$(stat -c '%u:%a' "$f")" = 0:600;stat -c '%n %a %s %U' "$f";done
test "$(sha256sum "$file" | cut -d' ' -f1)" = "$sha"
./healthcheck.sh --wait 180 |tail -4
