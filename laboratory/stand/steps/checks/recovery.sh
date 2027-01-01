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
test ! -e "$dir/restore.log"
read -r sha file < <(awk '/^Резервная копия /{print $NF, $3}' "$dir/backup.log")
test -f "$file" && test "$(dirname "$file")" = /var/backups/soc
test "$(stat -c '%u:%a' "$file")" = 0:600
cd /var/backups/soc; sha256sum -c "$file.sha256"
cd /opt/soc
test "$(sha256sum "$file" | cut -d' ' -f1)" = "$sha"
echo "Verified $sha"
sq -c "insert into checkpoint(name,value) values('qa016-after-copy','true'::jsonb)" >/dev/null
marker(){ sq -c "select count(*) from checkpoint where name='qa016-after-copy'"; }
test "$(marker)" = 1
if ./restore.sh "$file" --sha256 "$(printf '%064d' 0)" --media /opt/offline --yes > "$dir/wrongsha.log" 2>&1;then exit 13;fi
grep -F 'Проверьте SHA-256 резервной копии' "$dir/wrongsha.log"
test "$(marker)" = 1
echo 'Live marker present after wrong digest'
./restore.sh "$file" --sha256 "$sha" --media /opt/offline --yes >"$dir/restore.log" 2>&1 || {
grep -E 'ValueError|RuntimeError|error|не удалось' "$dir/restore.log" | grep -Eiv 'token|secret|key|credential|pass|парол|ключ'|tail -5 || :;exit 2; }
grep -F 'Проверено восстановление' "$dir/restore.log"
test "$(marker)" = 0
echo 'Post-backup marker absent'
./healthcheck.sh --wait 240|tail -5
