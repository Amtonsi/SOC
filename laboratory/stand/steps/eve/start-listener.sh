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
cd /opt/soc
overlay=/etc/soc/networks.json
localdir=/root/soc-qa-016/asa
test -d /root/soc-qa-016 && test -e "$overlay"
extra(){ docker compose --env-file /etc/soc/compose.env -f compose.yaml -f "$overlay" -f "$localdir/listen.json" "$@"; }
labtag(){ nft list table inet soc016_asa ; }
verify_only(){ d=$(dc ps -q receiver); docker inspect --format '{{.State.Running}} {{json .NetworkSettings.Ports}}' "$d"; }
test ! -e "$localdir"
if nft list table inet soc016_asa >/dev/null 2>&1;then echo 'Alias filter already exists';exit 1;fi
if ip addr | grep -q '10.77.40.20/';then echo 'Alias already present';exit 1;fi
install -d -m 0700 "$localdir"
ids > "$localdir/base"
sha256sum /etc/soc/config/site.json > "$localdir/before"
cat >"$localdir/listen.json" <<'JSON'
{"services":{"receiver":{"ports":["10.77.40.20:514:5514/udp"]}}}
JSON
extra config --quiet
cat >"$localdir/only-asa.nft" <<'TABLE'
table inet soc016_asa {
 chain gate {
  type filter hook prerouting priority -310; policy accept;
  ip daddr 10.77.40.20 iifname "ens160" ip saddr 10.77.40.30 udp dport 514 counter accept
  ip daddr 10.77.40.20 counter drop
 }
}
TABLE
nft --check -f "$localdir/only-asa.nft"
nft -f "$localdir/only-asa.nft"
ip address add 10.77.40.20/32 dev ens160 label ens160:socqa
extra up -d --no-deps receiver
sleep 8
verify_only
verify_only |grep -q '10.77.40.20'
verify_only |grep -q '10.77.40.52'
ids > "$localdir/in"
cmp <(grep -v '^receiver ' "$localdir/base") <(grep -v '^receiver ' "$localdir/in")
sha256sum --check "$localdir/before"
labtag
echo 'Second lab address restricted to one known sender. No asset mapping added.'
