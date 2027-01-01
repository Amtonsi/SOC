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
systemctl is-active docker firewalld vmtoolsd soc-ingress
ip -br a show dev ens160
test -z "$(systemctl --failed --no-legend)"
test "$(dc ps --status running -q|wc -l)" = 11
./healthcheck.sh > /run/verify-release-016.log 2>&1 || { grep -E 'Ожидание|не готовы|[Нн]едоступ|Error|ошиб' /run/verify-release-016.log|grep -ivE 'auth|token|login|password|private|key|secret'|cut -c1-169|tail -6 || :;exit 1; }
grep -vEi 'auth|token|login|password|private|key|secret' /run/verify-release-016.log |tail -8
dc ps --format '{{.Service}} {{.State}} {{.Health}}'|sort
dc exec -T db psql -U pgmaint -d soc -X -Atc 'select version()'
dc exec -T zabbix zabbix_server -V|sed -n '1p'
dc exec -T agent zabbix_agent2 -V|sed -n '1p'
dc exec -T wazuh.manager /var/ossec/bin/wazuh-control info -v
cat /etc/centos-release; rpm -q docker-ce docker-compose-plugin open-vm-tools
python3 -Es -B - <<'PY'
from ops.common import state,release_image
from ops.checks import changes,code_id,fingerprints
s=state()
assert s["ready"] and s["version"]=="0.1.6" and s["image"]==release_image() and s["deployment"]==code_id()
assert not changes(s["files"],fingerprints())
print(s["version"],s["image"],s["deployment"])
PY
getenforce
free -m;df -m / | tail -1
date -u -Iseconds;cat /proc/sys/kernel/random/boot_id
